"""Each group keeps one reported bug from coming back."""

import time

import pytest

from core import check_email, check_message, check_phone, check_url
from core.checks import Checker
from core.message_model import has_apk_link, model_text
from core.phishing_checker import mentioned


@pytest.fixture
def checker(tmp_path):
    checker = Checker(tmp_path, online=False)
    checker.model = None
    return checker


# Long hostile text must not freeze a check.


@pytest.mark.parametrize(
    "piece",
    ["a-", "a@", "http://a/", "http://a.co/x ", "<a href=http://a.co>", ".apk"],
)
@pytest.mark.parametrize("kind", ["email", "phone", "message"])
def test_long_text_is_quick(tmp_path, kind, piece):
    text = piece * (60_000 // len(piece))
    fields = {
        "email": {"sender": "desk@example.test", "body": text},
        "phone": {"number": "56767", "message": text},
        "message": {"text": text},
    }[kind]
    checker = Checker(tmp_path, online=False)
    start = time.perf_counter()
    checker.check(kind, fields)
    # About 0.3 seconds here. The old patterns needed 20 seconds or more.
    assert time.perf_counter() - start < 5


def test_faster_patterns_read_text_the_same_way():
    assert model_text("Mail (Desk.One@example.test), ok") == "mail ( address ), ok"
    assert model_text("no address @ here") == "no address @ here"
    assert has_apk_link("Get https://example.test/a/demo.apk.")
    assert has_apk_link('<a href="https://example.test/demo.apk?x=1">')
    assert not has_apk_link("https://example.test/demo.apk.txt demo.apk")


# A listed phishing page is always High.


def test_listed_page_is_high(checker):
    checker.cache.update(
        "OpenPhish", ["https://example.test/listed", "http://whole-site.test/"]
    )
    for url in (
        "https://example.test/listed",
        "http://example.test/listed",
        "example.test/listed",
        "https://whole-site.test/any/page",
    ):
        r = checker.check("url", {"url": url})
        assert (r["score"], r["band"]) == (60, "High"), url
    other = checker.check("url", {"url": "https://example.test/other"})
    assert (other["score"], other["band"]) == (40, "Medium")


@pytest.mark.parametrize(
    "kind,fields",
    [
        ("message", {"text": "See https://example.test/listed"}),
        ("phone", {"number": "56767", "message": "See https://example.test/listed"}),
        (
            "email",
            {"sender": "desk@example.test", "body": "See https://example.test/listed"},
        ),
    ],
)
def test_text_with_a_listed_page_is_high(checker, kind, fields):
    checker.cache.update("OpenPhish", ["https://example.test/listed"])
    r = checker.check(kind, fields)
    assert r["band"] == "High"
    assert "A link in this text is a known phishing page." in r["reasons"]


# The score must describe the site a browser opens.


@pytest.mark.parametrize(
    "url",
    [
        "https://www.paypal.com@evil.test/",
        "www.paypal.com@evil.test/login",
        "https://www.paypal.com:pay@evil.test/",
        "https://evil.test\\@www.google.com/",
        "https://evil.test\\.google.com/",
        "https:\\\\evil.test\\@www.google.com",
        "https:/www.paypal.com@evil.test/",
    ],
)
def test_disguised_address_is_high(url):
    r = check_url(url)
    assert r["band"] == "High"
    assert any("It really opens evil.test." in s for s in r["reasons"])


def test_disguised_address_matches_the_feed(checker):
    checker.cache.update("OpenPhish", ["https://evil.test/@www.google.com/"])
    r = checker.check("url", {"url": "https://evil.test\\@www.google.com/"})
    assert "URL is in the OpenPhish feed" in r["reasons"]


def test_ordinary_at_signs():
    assert check_url("https://www.youtube.com/@name")["score"] == 0
    assert check_url("desk@example.test")["score"] == 25
    assert check_url("https://example.test/?u=desk@example.test")["score"] == 25


# Genuine bank sender IDs are not look-alikes.

OFF_SENDER = "Sender name looks like a bank but is slightly off."


@pytest.mark.parametrize("sender", ["VM-HDFCBK-S", "AX-AXISBK", "ad-sbibnk-t"])
def test_genuine_sender_id(sender):
    assert check_phone(sender, "Class at nine")["reasons"] == []


@pytest.mark.parametrize("sender", ["HDFCBK-56767", "VM-ICICBK-S", "AXISBK 123"])
def test_odd_sender_id(sender):
    assert OFF_SENDER in check_phone(sender, "Class at nine")["reasons"]


# Official sites are not flagged. Copies still are.


@pytest.mark.parametrize(
    "url",
    [
        "https://www.sbi.co.in",
        "https://sbi.bank.in",
        "https://netbanking.hdfc.bank.in/login",
        "https://accounts.google.com/signin",
        "https://account.microsoft.com",
        "https://web.whatsapp.com",
        "https://www.amazon.co.uk",
        "https://www.bing.com",
        "https://www.ajio.com",
        "https://www.axios.com",
    ],
)
def test_official_site_is_low(url):
    assert check_url(url)["score"] <= 10


@pytest.mark.parametrize(
    "url",
    [
        "https://sbi.co.in.example.test/login",
        "https://hdfc.bank.in.example.test/login",
        "https://accounts.google.com.example.test/",
        "https://google-login.example.test/",
        "https://hdcf.com",
        "https://appel.com",
        "https://whatsap.com",
    ],
)
def test_copy_of_an_official_site_is_not_low(url):
    assert check_url(url)["band"] != "Low"


def test_real_bank_email():
    r = check_email("alerts@sbi.co.in", "SBI Bank", "Statement", "It is ready.")
    assert r["score"] == 0
    r = check_email("alerts@sbi.co.in", "", "Hi", "Reply", "x@other.co.in")
    assert "different domain" in r["reasons"][0]


# Brand names inside ordinary words do not count.


@pytest.mark.parametrize(
    "text",
    [
        "Scholarship form closes on Friday",
        "Bring chocolate and pineapple",
        "Taxis wait outside the station",
        "Solar panels and granola",
    ],
)
def test_ordinary_words_are_not_brands(text):
    assert mentioned(text) == []
    assert check_message(text)["score"] == 0
    assert check_email("nicola@example.test", "Nicola", "Hi", text)["score"] == 0
    assert check_phone("9876543210", text)["score"] == 0


@pytest.mark.parametrize(
    "text,brand",
    [
        ("Apple ID locked", "apple"),
        ("AxisBank notice", "axis"),
        ("Ola's refund", "ola"),
        ("UberEats order", "uber"),
        ("OnlineSBI login", "sbi"),
        ("SBIYono points", "sbi"),
        ("Your netbanking is off", "bank"),
        ("PayPal", "paypal"),
    ],
)
def test_real_brand_mentions(text, brand):
    assert brand in mentioned(text)
