from core.phone_checker import check_phone


def has_reason(result, text):
    return any(text in r for r in result["reasons"])


def test_phone_brand_plus_action_link():
    r = check_phone("+91 9876543210", "See https://paypal-login-secure.xyz/account now")
    assert has_reason(r, "brand name with login, verify or secure words")


def test_phone_indian_pressure_words():
    r = check_phone("+91 9876543210", "Your KYC is pending, PAN and Aadhaar needed")
    assert has_reason(r, "KYC, blocked account, delivery or prize")


def test_phone_second_combo():
    r = check_phone(
        "+91 9876543210",
        "HDFC bank: enter your otp at http://example.com/otp to keep your account",
    )
    assert has_reason(r, "brand name, a link or number, and asks for a secret")


def test_phone_clean_still_low():
    r = check_phone("+91 9876543210", "Hi, call me when you are free")
    assert r["band"] == "Low"
