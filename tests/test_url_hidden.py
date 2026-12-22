from core.phishing_checker import check_url


def has_reason(result, text):
    return any(text in r for r in result["reasons"])


def test_hidden_lookalike_letters():
    r = check_url("https://www.g\u043e\u043egle.com/login")
    assert has_reason(r, "look-alike letters")


def test_hidden_invisible_characters():
    r = check_url("https://example.com/acc\u200bout")
    assert has_reason(r, "hidden characters")


def test_hidden_real_domain_at_far_right():
    r = check_url("https://paypal.com.security-check.example.com/login")
    assert has_reason(r, "hidden at the end of a long address")


def test_hidden_double_extension():
    r = check_url("https://example.com/invoice.pdf.exe")
    assert has_reason(r, "file that can run a program")


def test_hidden_close_typo():
    r = check_url("https://amazom.com/deals")
    assert has_reason(r, "close typo of a real brand")


def test_brand_with_unusual_ending():
    r = check_url("https://amazon.cm/deals")
    assert has_reason(r, "real brand name with an unusual ending")


def test_hidden_port_number():
    r = check_url("http://example.com:8080/login")
    assert has_reason(r, "port or login trick")


def test_v1_check_points_unchanged():
    # the v1 checks keep their exact points
    assert check_url("https://paypa1.com")["score"] == 30
    assert check_url("http://example.com")["score"] == 15
    assert check_url("https://example.com/account/verify")["score"] == 10
    assert check_url("https://something.top")["score"] == 10
