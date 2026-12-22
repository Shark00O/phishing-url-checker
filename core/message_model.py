import re
from functools import lru_cache

# Each run of text is scanned once. A pattern that can restart at every word boundary
# takes minutes on a long line such as a-a-a-a.
ADDRESS = re.compile(r"(?<![^\s@])([^\w\s@]*)\w[^\s@]*@[^\s@]*\w")


def model_text(text):
    text = re.sub(r"(?:https?://|www\.)\S+", " link ", text.lower())
    text = ADDRESS.sub(r"\1 address ", text)
    return " ".join(re.sub(r"\d+", " num ", text).split())


@lru_cache(maxsize=2)
def load_model(path):
    try:
        import joblib

        return joblib.load(path)
    except (OSError, EOFError, ValueError, ImportError, KeyError):
        return None


LINK_TEXT = re.compile(r"[^\s<>\"'?#]+")
LINK_START = re.compile(r"https?://[^/]+/", re.IGNORECASE)
APK_END = re.compile(r"\.apk(?=[?#\s<>\"']|[.,;!)]*(?:\s|$))", re.IGNORECASE)


def has_apk_link(text):
    return any(
        (start := LINK_START.search(text, run.start(), run.end()))
        and APK_END.search(text, start.end(), run.end())
        for run in LINK_TEXT.finditer(text)
    )


def message_evidence(result, text, model):
    if has_apk_link(text):
        old = "It asks you to download an app from a link."
        if old in result["reasons"]:
            result["reasons"].remove(old)
        else:
            result["score"] += 25
        result["reasons"].append("APK download link")
    if model is None:
        return
    letters = [c for c in text if c.isalpha()]
    if sum(c.isascii() for c in letters) * 2 < len(letters):
        result["info"].append("Spam model reads English only, so it was not used.")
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
