from core.phone_checker import check_phone


def has_reason(result, text):
    return any(text in r for r in result["reasons"])


def test_clean_message_scores_low():
    r = check_phone("+91 9876543210", "Hi, this is Ravi. Call me when you are free.")
    assert r["is_valid"] is True
    assert r["score"] <= 29
    assert r["band"] == "Low"


def test_asks_for_otp():
    r = check_phone("+91 9876543210", "Your account needs the otp to continue")
    assert has_reason(r, "Real banks never ask")
    assert r["score"] >= 30


def test_download_app_ask():
    r = check_phone("+91 9876543210", "Download the app from this link to fix it")
    assert has_reason(r, "download an app from a link")


def test_foreign_number_indian_claim():
    r = check_phone("+44 20 1234 5678", "Your HDFC bank account needs attention")
    assert has_reason(r, "not Indian, but the message claims to be from India")


def test_short_link():
    r = check_phone("+91 9876543210", "See http://bit.ly/abc123 for details")
    assert has_reason(r, "short link")


def test_risky_link():
    r = check_phone("+91 9876543210", "Update at http://paypa1.com/login now")
    assert has_reason(r, "link in the message looks risky")


def test_call_back_different_number():
    r = check_phone("+91 9876543210", "Please call back on +91 9123456780 right away")
    assert has_reason(r, "call a different number")


def test_blocked_kyc_wording():
    r = check_phone("+91 9876543210", "Your KYC is pending, account will stop")
    assert has_reason(r, "KYC, blocked account, delivery or prize")


def test_normal_mobile_for_bank_message():
    r = check_phone("+91 9876543210", "This is your bank support team, reply here")
    assert has_reason(r, "normal mobile number is used for a bank")


def test_pressure_word_counted_once():
    r = check_phone("+91 9876543210", "Act now, urgent update needed, click now")
    matches = [x for x in r["reasons"] if "push you to click now" in x]
    assert len(matches) == 1


def test_invalid_number_letters():
    r = check_phone("not-a-number", "Hello")
    assert r["is_valid"] is False
    assert has_reason(r, "letters where a phone number needs digits")


def test_number_too_short():
    r = check_phone("123", "Hello")
    assert r["is_valid"] is False
    assert has_reason(r, "too short to be a phone number")


def test_clean_short_code_not_flagged():
    r = check_phone("56767", "Meeting at 5pm today")
    assert r["is_valid"] is True
    assert not has_reason(r, "not Indian")


def test_hidden_sender_id_off():
    r = check_phone("HDFCBK-56767", "Your account update is ready")
    assert has_reason(r, "looks like a bank but is slightly off")


def test_hidden_official_bypass():
    r = check_phone("+91 9876543210", "Do not call the official number, call this one")
    assert has_reason(r, "not to use the official")


def test_hidden_plain_words_link():
    r = check_phone(
        "56767", '<a href="https://example.test/">Click here</a> to verify your account'
    )
    assert has_reason(r, "hidden behind plain words")


def test_combo_check():
    r = check_phone(
        "+91 9876543210",
        "Act now, enter the otp at http://paypa1.com/login immediately",
    )
    assert has_reason(r, "all together")


def test_score_never_above_100():
    r = check_phone(
        "+91 9876543210",
        "KYC blocked, act now, download the app from http://bit.ly/x, "
        "enter your otp, call +91 9123456780, click here",
    )
    assert r["score"] <= 100
