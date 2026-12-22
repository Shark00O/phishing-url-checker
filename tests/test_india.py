"""Indian scams must be caught and genuine Indian messages must be left alone."""

from pathlib import Path

import pytest

from core import check_email, check_message, check_phone, check_url
from core.checks import MAX_LINKS, Checker
from core.phishing_checker import extract_links, plain_text, requested_secrets
from core.phone_checker import number_kind

MESSAGES = Path(__file__).parent / "messages"


def rows(name):
    lines = (MESSAGES / name).read_text(encoding="utf-8").splitlines()
    return [line.split("|", 2)[1:] for line in lines if not line.startswith("#")]


@pytest.mark.parametrize("sender,text", rows("scams.txt"))
def test_scam_is_flagged(sender, text):
    assert check_phone(sender, text)["band"] != "Low"
    assert check_message(text)["band"] != "Low"


@pytest.mark.parametrize("sender,text", rows("genuine.txt"))
def test_genuine_message_stays_low(sender, text):
    sms, chat = check_phone(sender, text), check_message(text)
    assert sms["is_valid"] and sms["band"] == "Low", sms["reasons"]
    assert chat["band"] == "Low", chat["reasons"]


@pytest.mark.parametrize(
    "text",
    [
        "Enter your 𝐎𝐓𝐏 now",
        "Send me the O.T.P",
        "Send your О\u0422Р",  # Cyrillic letters
        "Share the O\u200bTP",
        "OTP bhejo",
        "Apna OTP batao",
        "OTP bhej do na",
        "ओटीपी भेजें",
        "अपना ओटीपी बताएं",
    ],
)
def test_otp_request_in_any_spelling(text):
    assert "otp" in requested_secrets(plain_text(text))


@pytest.mark.parametrize(
    "text",
    [
        "OTP kisi ko na batayein",
        "Apna OTP share mat karo",
        "किसी को अपना ओटीपी न बताएं",
        "Share OTP 1234 with the delivery agent",
        "123456 is your OTP. Do not share it.",
        "Send your address with pin code",
    ],
)
def test_otp_warning_or_delivery_code_is_not_a_request(text):
    assert not requested_secrets(plain_text(text)) & {"otp", "upi pin"}


@pytest.mark.parametrize(
    "number,kind",
    [
        ("9876543210", "indian"),
        ("09876543210", "indian"),
        ("+91 98765 43210", "indian"),
        ("0091 98765 43210", "indian"),
        ("0836 221 2345", "indian"),
        ("९८७६५४३२१०", "indian"),
        ("1800 1234", "service"),
        ("1800 000 0001", "service"),
        ("1860 000 0000", "service"),
        ("1600 123 456", "service"),
        ("+44 20 1234 5678", "foreign"),
        ("0044 20 1234 5678", "foreign"),
        ("+98 76543210", "foreign"),
        ("56767", "short"),
        ("VM-HDFCBK-S", "short"),
        ("HDFCBK", "short"),
        ("VK-650020-P", "short"),
        ("JX-I4CMHA-G", "short"),
        ("not-a-number", "invalid"),
    ],
)
def test_number_kind(number, kind):
    assert number_kind(plain_text(number)) == kind


def test_bank_call_from_the_1600_series_is_low():
    assert check_phone("1600123456", "HDFC Bank service call")["score"] == 0


@pytest.mark.parametrize(
    "url",
    [
        "https://hdfcbank-netbanking.in",
        "https://sbi-yono-rewards.online/apk",
        "https://indiapost-gov.top/in",
        "https://irctc-refund.in",
        "https://sites.google.com/view/sbi-kyc-update",
        "https://sbi-kyc.vercel.app",
        "https://verification-data-center.vercel.app",
        "https://example.test/RTO-challan.apk",
        "http://0x7f.0x0.0x0.0x1/a",
        "http://3232235777/login",
    ],
)
def test_fake_link_is_not_low(url):
    assert check_url(url)["band"] != "Low"


@pytest.mark.parametrize(
    "url",
    [
        "https://www.icicibank.com/personal-banking/cards/fastag",
        "https://echallan.parivahan.gov.in/index/accused-challan",
        "https://retail.onlinesbi.sbi/retail/login.htm",
        "https://www.sbicard.com/en/personal/credit-cards.page",
        "https://play.google.com/store/apps/details?id=com.phonepe.app",
        "https://www.ndtv.com/business/paytm-payments-bank-rbi-kyc-update-news-5012345",
        "https://docs.google.com/forms/d/e/1FAIpQLSd_abcdef/viewform",
        "https://my-portfolio.vercel.app",
        "https://food-blog.blogspot.com/2026/12/girmit.html",
        "https://www.wonderla.com",
        "https://kotaku.com",
    ],
)
def test_genuine_link_is_low(url):
    result = check_url(url)
    assert result["band"] == "Low", result["reasons"]


@pytest.mark.parametrize(
    "text", ["Hello there. How are you", "Pay at http://a.test now"]
)
def test_a_message_is_not_a_url(text):
    result = check_url(text)
    assert not result["is_valid"]
    assert "Message tab" in result["reasons"][0]


@pytest.mark.parametrize(
    "text,links",
    [
        ("Update PAN at sbi-kyc.xyz/login today", ["sbi-kyc.xyz/login"]),
        ("Visit HDFCBANK-KYC.XYZ now", ["HDFCBANK-KYC.XYZ"]),
        ("Get it (https://example.test/a.exe).", ["https://example.test/a.exe"]),
        ("See https://en.wikipedia.org/wiki/Hubli_(city)", None),
        ("I am home.In the evening we go. ok.so what", []),
        ("Send notes.zip and main.py to desk@example.com", []),
    ],
)
def test_links_in_text(text, links):
    found = [href for _, href in extract_links(text)]
    assert found == (
        ["https://en.wikipedia.org/wiki/Hubli_(city)"] if links is None else links
    )


def test_reader_sees_no_style_or_script_words():
    body = "<style>.blocked{}</style><p>See you tomorrow</p><script>login()</script>"
    assert check_email("desk@example.test", "", "Hi", body)["score"] == 0


@pytest.mark.parametrize(
    "sender,name,subject,body",
    [
        ("info@hdfcbank-alerts.example", "", "Notice", "Your statement is ready"),
        ("care@irctc-refunds.com", "", "Notice", "Your ticket"),
    ],
)
def test_sender_on_an_unofficial_domain(sender, name, subject, body):
    reasons = check_email(sender, name, subject, body)["reasons"]
    assert any("official domains" in reason for reason in reasons)


def test_genuine_bank_email_is_low():
    body = (
        "Rs.500.00 has been debited from account 1234 to VPA shop@upi. If you did not "
        "authorize this, call 18000000001 or SMS BLOCK UPI to 7300000000."
    )
    for sender in ("alerts@hdfcbank.net", "alerts@hdfcbank.bank.in"):
        assert check_email(sender, "HDFC Bank", "UPI txn", body)["band"] == "Low"


def test_only_the_first_links_are_checked(tmp_path):
    checker = Checker(tmp_path, online=False)
    text = " ".join(f"https://a{i}.example.test/x" for i in range(MAX_LINKS + 5))
    result = checker.check("message", {"text": text})
    assert f"Only the first {MAX_LINKS} links were checked." in result["info"]


def test_broken_characters_do_not_crash(tmp_path):
    checker = Checker(tmp_path, online=False)
    checker.cache.update("OpenPhish", ["https://listed.test/a"])
    assert checker.check("url", {"url": "https://a.test/\ud800"})["is_valid"]
    assert checker.check("message", {"text": "\ud800 http://a.test/\ud800"})["is_valid"]
