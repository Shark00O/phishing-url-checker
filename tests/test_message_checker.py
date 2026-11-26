from core.message_checker import check_message


def has_reason(result, text):
    return any(text in r for r in result["reasons"])


def test_clean_message_scores_low():
    r = check_message("Reminder: class starts at 9am tomorrow in room 4")
    assert r["is_valid"] is True
    assert r["score"] <= 29
    assert r["band"] == "Low"


def test_medium_risky_link():
    r = check_message("Update your account at http://paypa1.com/login")
    assert has_reason(r, "link in this message looks risky")


def test_high_risky_link():
    r = check_message(
        "See http://paypa1.secure-login.xyz/account/verify for your login check"
    )
    assert has_reason(r, "link in this message looks risky")


def test_asks_for_otp():
    r = check_message("Share the otp to complete your order")
    assert has_reason(r, "Real banks never ask")


def test_fee_ask():
    r = check_message("You won, pay a small fee to release your reward")
    assert has_reason(r, "pay a fee to get a prize")


def test_claims_bank_or_office():
    r = check_message("Your bank account needs verification")
    assert has_reason(r, "bank, delivery company, job or government office")


def test_short_link():
    r = check_message("Track it at http://bit.ly/abc123 today")
    assert has_reason(r, "short link")


def test_contact_different_number():
    r = check_message("For help call +91 9123456780 now")
    assert has_reason(r, "different number or link")


def test_pressure_word_counted_once():
    r = check_message("Account blocked, kyc pending, verify now, act fast")
    matches = [x for x in r["reasons"] if "push you to act fast" in x]
    assert len(matches) == 1


def test_free_prize_no_sender():
    r = check_message("You won a prize! Claim it today")
    assert has_reason(r, "free gift, prize or job with no clear sender")


def test_forward_ask():
    r = check_message("Forward this message to 5 friends to claim")
    assert has_reason(r, "forward it to claim")


def test_spelling_and_generic_greeting():
    r = check_message("Dear customer, we recieved your documents, plese verify")
    assert has_reason(r, "spelling mistakes and no real name")


def test_clean_spelling_with_name():
    r = check_message("Hi Ravi, see you tomorrow at class")
    assert not has_reason(r, "spelling mistakes")


def test_hidden_official_bypass():
    r = check_message("Do not use the official app, install this one")
    assert has_reason(r, "not to use the official")


def test_hidden_plain_words_link():
    r = check_message(
        '<a href="https://example.test/">Click here</a> to see the update'
    )
    assert has_reason(r, "hidden behind plain words")


def test_combo_check():
    r = check_message("Act now, enter the otp at http://paypa1.com/login, verify now")
    assert has_reason(r, "all together")


def test_empty_input_is_invalid():
    r = check_message("")
    assert r["is_valid"] is False


def test_score_never_above_100():
    r = check_message(
        "Dear customer you won a prize, kyc blocked, act fast, forward this, "
        "enter your otp at http://bit.ly/x, pay a small fee, click here, "
        "call +91 9123456780, plese"
    )
    assert r["score"] <= 100
