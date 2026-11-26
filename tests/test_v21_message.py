from core.message_checker import check_message


def has_reason(result, text):
    return any(text in r for r in result["reasons"])


def test_message_brand_plus_action_link():
    r = check_message("See https://paypal-login-secure.xyz/account for details")
    assert has_reason(r, "brand name with login, verify or secure words")


def test_message_indian_pressure_words():
    r = check_message("Your KYC is deactivated, send PAN and Aadhaar now")
    assert has_reason(r, "push you to act fast")


def test_message_second_combo():
    r = check_message("HDFC bank: enter your otp at http://example.com/otp today")
    assert has_reason(r, "brand name, a link or number, and asks for a secret")


def test_message_clean_still_low():
    r = check_message("Class notes are on the shared drive")
    assert r["band"] == "Low"
