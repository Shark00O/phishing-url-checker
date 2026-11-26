from core.email_checker import check_email


def has_reason(result, text):
    return any(text in r for r in result["reasons"])


def test_email_edit_distance_typo():
    r = check_email("security@paypaa.com", "", "Hi", "Your account")
    assert has_reason(r, "close typo of a real brand")
    assert r["score"] >= 30


def test_email_brand_plus_action_domain():
    r = check_email("security@paypal-login-secure.xyz", "", "Hi", "Your account")
    assert has_reason(r, "brand name with login, verify or secure words")


def test_email_indian_pressure_words():
    r = check_email(
        "user@random-site.com", "", "Hi", "Your KYC and Aadhaar need update now"
    )
    assert has_reason(r, "push you to log in or verify an account")


def test_email_second_combo():
    body = "Your HDFC bank otp is needed, see http://example.com/otp"
    r = check_email("user@random-site.com", "", "Hi", body)
    assert has_reason(r, "brand name, a link or number, and asks for a secret")


def test_email_clean_still_low():
    r = check_email("friend@gmail.com", "", "Hi", "See you tomorrow")
    assert r["band"] == "Low"
