import pytest

from core import check_email, check_message, check_phone, check_url
from core.phishing_checker import (
    check_text_links,
    edit_distance_at_most,
    extract_links,
    is_close_to_brand,
)


def email(text):
    return check_email("desk@example.test", "", "", text)


def sms(text):
    return check_phone("56767", text)


@pytest.mark.parametrize(
    "url",
    ["https://www.google.com", "https://www.amazon.com", "https://www.wikipedia.org"],
)
def test_clean_sites(url):
    result = check_url(url)
    assert (result["is_valid"], result["score"], result["band"]) == (True, 0, "Low")


@pytest.mark.parametrize("checker", [email, sms, check_message])
def test_clean_note(checker):
    result = checker("Class starts at nine tomorrow.")
    assert (result["is_valid"], result["score"], result["band"]) == (True, 0, "Low")


def test_two_edits_and_digit_substitutions_are_separate():
    assert not edit_distance_at_most("aazo", "amazon", 1)
    assert is_close_to_brand("aazo", ["amazon"])
    assert not edit_distance_at_most("g00g13", "google", 2)
    assert is_close_to_brand("g00g13", ["google"])
    assert not is_close_to_brand("g99g99", ["google"])


def test_www_keeps_the_same_typo_score():
    for url in ("https://amazom.test", "https://www.amazom.test"):
        r = check_url(url)
        assert (r["score"], r["band"]) == (30, "Medium")
        assert r["reasons"] == ["Domain is a close typo of a real brand name."]


@pytest.mark.parametrize("quote", ["'", '"'])
def test_email_scores_the_anchor_destination(quote):
    target = "http://192.0.2.8/report.exe"
    shown = "https://example.test/notes"
    body = f"<a href={quote}{target}{quote}><b>{shown}</b></a>"
    assert extract_links(body) == [(shown, target)]
    assert [r["url"] for r in check_text_links(body)] == [target]
    r = email(body)
    assert "A link in this email looks risky." in r["reasons"]
    assert "The link text shows one site but it goes to another." in r["reasons"]


def test_email_compares_hosts_without_paths_or_queries():
    r = email(
        'Delivery notes <a href="https://example.test/read?file=one.pdf">'
        "https://example.test/notes</a>"
    )
    assert r["score"] == 0


def test_brand_and_action_in_a_sender_subdomain():
    r = check_email("desk@paypal-support.example.test", "", "", "Team notes")
    assert r["score"] == 25
    assert r["reasons"] == [
        "The sender domain uses a brand name with login, verify or secure words."
    ]


@pytest.mark.parametrize("checker", [email, sms, check_message])
def test_brand_and_action_use_the_host_not_the_link_path(checker):
    reason = "A link uses a brand name with login, verify or secure words."
    assert reason in checker("See https://paypal-support.example.test/notes")["reasons"]
    assert reason not in checker("See https://example.test/paypal-support")["reasons"]


def test_message_scores_the_worst_link_in_either_order():
    medium = "https://192.0.2.8/notes"
    high = "http://192.0.2.8/report.exe"
    assert check_url(medium)["band"] == "Medium"
    assert check_url(high)["band"] == "High"
    assert check_message(medium)["band"] == "Medium"
    assert check_message(high)["band"] == "High"
    for text in (medium + " " + high, high + " " + medium):
        r = check_message(text)
        assert r["score"] == 75  # 60 for the worst link and 15 for two links
        assert r["reasons"].count("A link in this message looks risky.") == 1


@pytest.mark.parametrize("checker", [email, sms, check_message])
@pytest.mark.parametrize("word", ["KYC", "PAN", "Aadhaar", "UPI", "OTP"])
def test_indian_terms_trigger_the_pressure_rule_once(checker, word):
    r = checker(f"{word} notice. {word} notice.")
    assert sum("push you to" in reason for reason in r["reasons"]) == 1
    assert not any("Real banks never ask" in reason for reason in r["reasons"])


@pytest.mark.parametrize("checker", [email, sms, check_message])
def test_pan_inside_an_unrelated_word_is_not_pressure(checker):
    assert checker("The panel meets tomorrow.")["score"] == 0


def test_url_pressure_term_boundaries():
    assert check_url("https://example.test/panel")["score"] == 0
    assert check_url("https://example.test/PAN")["score"] == 10


def test_url_combo_needs_three_independent_signs():
    for url in (
        "https://example.test/otp",
        "https://example.test/urgent/otp",
        "http://example.test/otp",
    ):
        assert not any("all together" in s for s in check_url(url)["reasons"])
    r = check_url("http://example.test/urgent/otp")
    assert r["score"] == 40  # 15 for HTTP, 10 for pressure, 15 for the combo
    assert sum("all together" in s for s in r["reasons"]) == 1


@pytest.mark.parametrize("checker", [email, sms, check_message])
def test_secret_warning_and_genuine_request(checker):
    text = "Urgent. Never share your OTP. See https://192.0.2.8/notes"
    r = checker(text)
    assert not any(
        "Real banks never ask" in s or "all together" in s for s in r["reasons"]
    )
    asked = checker(text + ". Enter your OTP.")
    assert any("Real banks never ask" in s for s in asked["reasons"])
    assert sum("all together" in s for s in asked["reasons"]) == 1
    assert asked["score"] - r["score"] == 45


@pytest.mark.parametrize("checker", [email, sms, check_message])
def test_contact_combo_needs_a_request(checker):
    notice = "HDFC notice for PAN. See https://example.test/notes."
    assert not any(
        "brand name, a link or number" in s for s in checker(notice)["reasons"]
    )
    r = checker(notice + " Send your PAN.")
    assert sum("brand name, a link or number" in s for s in r["reasons"]) == 1
    assert r["score"] - checker(notice)["score"] == 10


def test_email_combo_accepts_a_mismatched_link():
    body = 'Act now. Enter your OTP. <a href="https://other.test/">https://example.test/</a>'
    assert any("all together" in s for s in email(body)["reasons"])


@pytest.mark.parametrize("checker", [sms, check_message])
def test_plain_instructions_do_not_prove_a_hidden_destination(checker):
    reason = "Link is hidden behind plain words."
    assert reason not in checker("Click here to see the update")["reasons"]
    assert (
        reason in checker('<a href="https://example.test/">Click here</a>')["reasons"]
    )
    assert (
        reason
        not in checker(
            '<a href="https://example.test/">Click here: https://example.test/</a>'
        )["reasons"]
    )


@pytest.mark.parametrize("checker", [sms, check_message])
def test_shortener_is_a_hostname(checker):
    reason = "It uses a short link, so the real site is hidden."
    assert reason in checker("See bit.ly/example")["reasons"]
    assert (
        reason
        not in checker("See https://example.test/notes/bit.ly/example")["reasons"]
    )


@pytest.mark.parametrize("checker", [sms, check_message])
def test_order_number_is_not_a_callback(checker):
    assert checker("Your order reference is 123456789.")["score"] == 0
    r = checker("Please call back on 2025550142.")
    assert len(r["reasons"]) == 1
    assert "different number" in r["reasons"][0]


def test_local_and_country_code_forms_of_sender_are_the_same():
    r = check_phone("+91 9876543210", "Please call back on 9876543210.")
    assert r["score"] == 0


def test_repeating_one_link_does_not_claim_two_destinations():
    r = check_message("https://example.test/notes https://example.test/notes")
    assert r["score"] == 0
