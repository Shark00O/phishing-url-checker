import re
from functools import lru_cache

import joblib


def model_text(text):
    text = re.sub(r"(?:https?://|www\.)\S+", " link ", text.lower())
    text = re.sub(r"\b[^\s@]+@[^\s@]+\b", " address ", text)
    return " ".join(re.sub(r"\d+", " num ", text).split())


@lru_cache(maxsize=2)
def load_model(path):
    try:
        return joblib.load(path)
    except (OSError, EOFError, ValueError, ImportError, KeyError):
        return None


APK_LINK = re.compile(
    r"https?://[^\s/<>\"'?#]+/[^\s<>\"'?#]*\.apk(?=[?#\s<>\"']|[.,;!)]*(?:\s|$))",
    re.IGNORECASE,
)


def message_evidence(result, text, model):
    if APK_LINK.search(text):
        old = "It asks you to download an app from a link."
        if old in result["reasons"]:
            result["reasons"].remove(old)
        else:
            result["score"] += 25
        result["reasons"].append("APK download link")
    if model is None:
        result["info"].append("Spam model not loaded, using text checks only.")
    elif text.strip():
        probability = float(model.predict_proba([model_text(text)])[0, 1])
        result["info"].append(f"Spam model probability: {probability:.2f}")
        if probability >= 0.6:
            result["score"] += 30 if probability >= 0.8 else 15
            result["reasons"].append(
                "spam model says likely spam"
                if probability >= 0.8
                else "spam model found some spam wording"
            )
