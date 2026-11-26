import pytest

from core.checks import Checker
from core.email_auth import auth_evidence, mail_fields, mismatches
from core.email_checker import check_email


@pytest.mark.parametrize(
    "spf,dmarc,records,points",
    [
        ("pass", "pass", (True, True), 0),
        ("fail", "pass", (True, True), 25),
        ("softfail", "pass", (True, True), 10),
        ("neutral", "pass", (True, True), 10),
        ("pass", "fail", (True, True), 20),
        ("pass", "none", (True, False), 10),
        ("fail", "fail", None, 0),
    ],
)
def test_auth_results(spf, dmarc, records, points):
    r = {"score": 0, "reasons": [], "info": []}
    header = f"Authentication-Results: receiver.test; spf={spf}; dmarc={dmarc} header.from=example.test"
    auth_evidence(r, "example.test", header, lambda *a: records)
    assert r["score"] == points
    if records is None:
        assert any("offline" in s for s in r["info"])


def test_dns_policy_is_not_a_message_pass():
    r = {"score": 0, "reasons": [], "info": []}
    auth_evidence(r, "example.test", "", lambda *a: (True, True))
    assert r["score"] == 0 and "SPF message result: unknown." in r["info"]


@pytest.mark.parametrize("visible", ["paypal.com", "PayPal"])
def test_visible_label_and_target(visible):
    body = f'<a href="https://other.example.test/notes">{visible}</a>'
    details = mismatches(body)
    r = check_email("desk@example.test", "", "", body, mismatch_details=details)
    assert r["score"] == 25
    assert any(visible in s and "other.example.test" in s for s in r["reasons"])


def test_eml_parsing():
    mail = b"From: Example Desk <desk@example.test>\r\nReply-To: replies@example.test\r\nSubject: Notes\r\nContent-Type: text/plain\r\n\r\nSee you tomorrow."
    fields = mail_fields(mail)
    assert (
        fields["sender"] == "desk@example.test"
        and fields["body"] == "See you tomorrow."
    )
    assert fields["subject"] == "Notes" and fields["reply_to"] == "replies@example.test"


def test_pasted_header_and_existing_link_rule_together(tmp_path, monkeypatch):
    checker = Checker(tmp_path, online=True)
    monkeypatch.setattr("core.checks.policies", lambda *a: (True, True))
    monkeypatch.setattr("core.checks.age_days", lambda *a: None)
    headers = "From: desk@example.test\nAuthentication-Results: mx.example.test; spf=fail; dmarc=pass"
    body = '<a href="https://other.test/notes">https://shown.test/notes</a>'
    r = checker.check("email", {"headers": headers, "body": body})
    assert r["score"] == 55
    assert "SPF check failed" in r["reasons"]
    assert (
        "link text does not match the real link: shown.test points to other.test"
        in r["reasons"]
    )
