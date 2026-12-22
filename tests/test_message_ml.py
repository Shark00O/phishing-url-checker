from pathlib import Path

import numpy as np
import pytest

from core.checks import Checker
from core.message_checker import check_message
from core.message_model import load_model, message_evidence

MODEL = Path(__file__).resolve().parents[1] / "models/sms_spam_model.pkl"


def scored(text):
    r = check_message(text)
    r["info"] = []
    message_evidence(r, text, load_model(MODEL))
    return r


@pytest.mark.parametrize(
    "text,high",
    [
        ("Class starts at nine tomorrow.", False),
        ("HDFC KYC suspended. Share OTP immediately at http://192.0.2.8/notice.", True),
        ("Urgent UPI refund. Enter your UPI PIN at http://192.0.2.8/refund.", True),
    ],
)
def test_offline_model_with_rules(text, high):
    r = scored(text)
    assert r["score"] >= 60 if high else r["score"] < 30
    assert any(s.startswith("Spam model probability: ") for s in r["info"])


def test_missing_model_keeps_apk_rule(tmp_path):
    r = {"info": [], "score": 0, "reasons": []}
    message_evidence(
        r, "See https://example.test/mobile.apk", load_model(tmp_path / "missing.pkl")
    )
    assert r["score"] == 25 and "APK download link" in r["reasons"]
    assert r["info"] == []


def test_model_is_off_unless_asked_for(tmp_path, monkeypatch):
    assert Checker(tmp_path, online=False).model is None
    monkeypatch.setenv("PHISHING_CHECKER_SPAM_MODEL", "1")
    assert Checker(tmp_path, online=False).model is not None


def test_model_skips_text_it_cannot_read():
    r = {"info": [], "score": 0, "reasons": []}
    message_evidence(r, "कल सुबह कक्षा है", object())
    assert r["score"] == 0
    assert r["info"] == ["Spam model reads English only, so it was not used."]


@pytest.mark.parametrize(
    "probability,points", [(0.59, 0), (0.6, 15), (0.799, 15), (0.8, 30)]
)
def test_model_thresholds(probability, points):
    class Model:
        def predict_proba(self, rows):
            return np.array([[1 - probability, probability]])

    r = {"info": [], "score": 0, "reasons": []}
    message_evidence(r, "Example", Model())
    assert r["score"] == points


def test_apk_sms_counts_once_and_chat_ignores_a_text_file(tmp_path):
    checker = Checker(tmp_path, online=False)
    checker.model = None
    r = checker.check(
        "phone", {"number": "56767", "message": "See https://example.test/demo.apk"}
    )
    # 20 for the risky link and 25 for the app download, each once.
    assert r["score"] == 45
    assert r["reasons"] == ["A link in the message looks risky.", "APK download link"]
    r = checker.check("message", {"text": "See https://example.test/demo.apk.txt"})
    assert "APK download link" not in r["reasons"]


def test_bank_sender_id_mismatch(tmp_path):
    checker = Checker(tmp_path, online=False)
    checker.model = None
    r = checker.check("phone", {"number": "AX-SBIDES", "message": "HDFC branch hours."})
    assert r["is_valid"] and r["score"] == 20
    assert r["reasons"] == ["sender ID and claimed bank name differ"]
