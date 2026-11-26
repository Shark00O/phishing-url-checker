from core.phishing_checker import check_url, is_close_to_brand


def has_reason(result, text):
    return any(text in r for r in result["reasons"])


def test_edit_distance_helper_basic():
    assert is_close_to_brand("paypa1") is True
    assert is_close_to_brand("paypa1l") is False  # strips back to paypal, exact
    assert is_close_to_brand("paypal") is False


def test_edit_distance_two_letters():
    assert is_close_to_brand("paypaa") is True
    assert is_close_to_brand("paypbl") is True


def test_digit_swap():
    assert is_close_to_brand("g00gle") is True
    assert is_close_to_brand("goog1e") is True


def test_unrelated_word_not_flagged():
    assert is_close_to_brand("bookshop") is False
    assert is_close_to_brand("mystore") is False


def test_short_label_not_flagged():
    assert is_close_to_brand("ubi") is False


def test_new_url_typo_check():
    r = check_url("https://paypaa.com/login")
    assert has_reason(r, "close typo of a real brand")
    assert r["score"] >= 30


def test_exact_brand_not_flagged():
    r = check_url("https://www.paypal.com")
    assert not has_reason(r, "misspelled brand")
    assert not has_reason(r, "close typo")


def test_brand_plus_action_word():
    r = check_url("https://paypal-login-secure.xyz/account")
    assert has_reason(r, "brand name with login, verify or secure words")


def test_real_brand_domain_not_flagged_by_action_check():
    r = check_url("https://www.paypal.com/signin")
    assert not has_reason(r, "brand name with login, verify or secure words")


def test_expanded_tld_list():
    r = check_url("https://something.buzz/login")
    assert has_reason(r, "spam links")


def test_expanded_shortener_list():
    r = check_url("https://cutt.ly/abc123")
    assert has_reason(r, "URL shortener")


def test_indian_pressure_words():
    r = check_url("https://example-kyc-update.com/aadhaar")
    assert has_reason(r, "push you to log in or verify an account")
