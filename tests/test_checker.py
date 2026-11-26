from core.phishing_checker import check_url, get_band


def band_of(url):
    return check_url(url)["band"]


def score_of(url):
    return check_url(url)["score"]


def test_clean_url_scores_low():
    r = check_url("https://www.google.com")
    assert r["is_valid"] is True
    assert r["score"] <= 29
    assert r["band"] == "Low"


def test_suspicious_example_scores_high():
    r = check_url("http://paypa1-login-verify.example-login.xyz/account/update")
    assert r["score"] >= 60
    assert r["band"] == "High"


def test_empty_string_is_invalid():
    r = check_url("   ")
    assert r["is_valid"] is False
    assert r["score"] == 0


def test_not_a_url_does_not_crash():
    r = check_url("hello world this is not a url")
    assert r["is_valid"] is False
    assert r["score"] == 0


def test_no_scheme_does_not_crash():
    r = check_url("www.google.com")
    assert r["is_valid"] is True


def test_score_never_above_100():
    r = check_url(
        "http://paypa1-secure-login-verify.account-update.example-login.xyz/login?next=//12345/@"
        + "a" * 80
    )
    assert r["score"] <= 100


def test_band_edges():
    assert get_band(29) == "Low"
    assert get_band(30) == "Medium"
    assert get_band(59) == "Medium"
    assert get_band(60) == "High"


def test_ip_address_scores_high_risk_sign():
    r = check_url("http://192.168.0.1/login")
    assert "Uses an IP address instead of a domain name." in r["reasons"]
    assert score_of("http://192.168.0.1/") >= 30


def test_punycode_sign():
    r = check_url("https://xn--80ak6aa92e.com/")
    assert "Domain uses punycode or look-alike characters." in r["reasons"]


def test_at_symbol_sign():
    r = check_url("https://example.com@evil-site.net/")
    assert "Has an @ symbol, which can hide the real site." in r["reasons"]


def test_brand_outside_main_domain_sign():
    r = check_url("https://example.com/paypal/login")
    assert "A brand or bank name appears outside the main domain." in r["reasons"]


def test_misspelled_brand_sign():
    r = check_url("https://paypa1.com/")
    assert "Domain looks like a misspelled brand name." in r["reasons"]
    assert score_of("https://paypa1.com/") == 30


def test_many_subdomains_sign():
    r = check_url("https://a.b.c.d.example.com/")
    assert "Has a lot of subdomains." in r["reasons"]


def test_shortener_sign():
    r = check_url("https://bit.ly/abc")
    assert "Uses a URL shortener, so the real site is hidden." in r["reasons"]


def test_http_sign():
    r = check_url("http://example.com/")
    assert "Uses http, not https." in r["reasons"]
    assert score_of("http://example.com/") == 15


def test_long_url_sign():
    r = check_url("https://example.com/" + "a" * 120)
    assert "URL is very long." in r["reasons"]


def test_many_hyphens_sign():
    r = check_url("https://my-online-shop-store-site.com/")
    assert (
        "Domain uses a lot of hyphens or numbers to look like a brand." in r["reasons"]
    )


def test_pressure_words_sign():
    r = check_url("https://example.com/account/verify?confirm=yes&suspended=1")
    assert "Uses words that push you to log in or verify an account." in r["reasons"]
    assert score_of("https://example.com/account/verify") == 10


def test_encoding_redirect_sign():
    r = check_url("https://example.com/redirect?url=%2F%2Fother.example")
    assert "URL has encoding or redirect tricks." in r["reasons"]


def test_suspicious_tld_sign():
    r = check_url("https://something.top/")
    assert "Uses a top level domain often seen in spam links." in r["reasons"]
    assert score_of("https://something.top/") == 10


def test_clean_url_has_safety_note():
    r = check_url("https://www.wikipedia.org/")
    assert any("does not prove the site is safe" in x for x in r["reasons"])
