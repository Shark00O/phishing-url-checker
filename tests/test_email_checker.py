from core.email_checker import check_email


def has_reason(result, text):
    return any(text in r for r in result["reasons"])


def test_clean_email_scores_low():
    r = check_email("friend@gmail.com", "", "Lunch tomorrow?", "See you at 1pm")
    assert r["is_valid"] is True
    assert r["score"] <= 29
    assert r["band"] == "Low"


def test_misspelled_brand_in_sender():
    r = check_email("security@paypa1.com", "", "Hi", "Your account")
    assert has_reason(r, "misspelled brand name")
    assert r["score"] >= 30


def test_display_name_brand_mismatch():
    r = check_email("user@random-site.com", "PayPal Support", "Hi", "Your account")
    assert has_reason(r, "display name shows a brand")


def test_free_email_for_bank_message():
    r = check_email("alerts@gmail.com", "", "Hi", "Your HDFC bank statement is ready")
    assert has_reason(r, "free email address")


def test_reply_to_different_domain():
    r = check_email(
        "security@paypal.com", "", "Hi", "Your account", "no-reply@evil-site.net"
    )
    assert has_reason(r, "reply-to address goes to a different domain")
    r2 = check_email("security@paypal.com", "", "Hi", "Your account")
    assert not has_reason(r2, "reply-to")


def test_link_text_shows_one_site_but_goes_to_another():
    body = 'Click <a href="http://evil-site.xyz/login">http://paypal.com/login</a> now'
    r = check_email("user@random-site.com", "", "Hi", body)
    assert has_reason(r, "shows one site but it goes to another")


def test_body_link_scores_risky():
    body = "See http://paypa1.com/login for details"
    r = check_email("user@random-site.com", "", "Hi", body)
    assert has_reason(r, "link in this email looks risky")


def test_pressure_word_counted_once():
    body = "Please login now and verify your account immediately"
    r = check_email("user@random-site.com", "", "Hi", body)
    matches = [x for x in r["reasons"] if "push you to log in" in x]
    assert len(matches) == 1


def test_asks_for_otp():
    r = check_email("user@random-site.com", "", "Hi", "Enter the otp we sent")
    assert has_reason(r, "Real banks never ask")


def test_attachment_trick():
    r = check_email("user@random-site.com", "", "Hi", "Open invoice.exe attached")
    assert has_reason(r, "attachment that can run a program")


def test_subject_pretends_to_be_invoice():
    r = check_email("user@random-site.com", "", "Invoice 123 attached", "See attached")
    assert has_reason(r, "reply, invoice, refund or prize")


def test_hidden_lookalike_letters():
    r = check_email("user@m\u0430il.ru", "", "Hi", "Hello")
    assert has_reason(r, "look-alike letters")


def test_hidden_body_link_differs_from_sender():
    body = "Delivery update, see http://tracking-example.com/status"
    r = check_email("info@dhl-delivery.com", "", "Hi", body)
    assert has_reason(r, "different place than the sender")


def test_hidden_qr_ask():
    r = check_email("user@random-site.com", "", "Hi", "Scan this qr code to log in")
    assert has_reason(r, "scan a QR code")


def test_hidden_double_extension():
    r = check_email("user@random-site.com", "", "Hi", "Open invoice.pdf.exe attached")
    assert has_reason(r, "hides a program file")


def test_hidden_official_bypass():
    r = check_email(
        "user@random-site.com", "", "Hi", "Do not call the official number, call us"
    )
    assert has_reason(r, "not to use the official")


def test_combo_check():
    body = "Act now. Enter your otp at http://paypa1.com/login immediately"
    r = check_email("user@random-site.com", "", "Hi", body)
    assert has_reason(r, "all together")


def test_score_never_above_100():
    r = check_email(
        "security@paypa1.com",
        "PayPal",
        "Invoice prize won",
        "Enter your otp at <a href='http://evil.xyz/x'>http://paypal.com</a>, "
        "open invoice.pdf.exe, scan the qr code, do not use the official app, act now",
    )
    assert r["score"] <= 100
