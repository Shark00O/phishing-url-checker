"""Train on UCI SMS messages. Use the validation split to select the classifier."""

import argparse
import hashlib
import io
import sys
import zipfile
from pathlib import Path

import joblib
import requests
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split
from sklearn.naive_bayes import MultinomialNB
from sklearn.pipeline import make_pipeline

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from core.message_model import model_text

URL = "https://archive.ics.uci.edu/static/public/228/sms+spam+collection.zip"
SHA256 = "1587ea43e58e82b14ff1f5425c88e17f8496bfcdb67a583dbff9eefaf9963ce3"

# Fictional training examples. These are added only to the training split.
FAKE_SPAM = [
    "Fake KYC notice: share OTP immediately to keep your account.",
    "KYC suspended. Send your password today to restart payments.",
    "Update KYC now by sharing your bank login with this desk.",
    "UPI refund waiting. Enter your UPI PIN to receive the money.",
    "Urgent UPI refund. Give your OTP to claim it.",
    "Pay a processing fee to collect your UPI refund today.",
    "Electricity will cut tonight. Pay the fee through this message.",
    "Power disconnect notice. Send your PIN to avoid disconnection.",
    "Final notice for your electricity bill. Install our APK now.",
    "Parcel held. Pay a small fee to release the delivery.",
    "Your courier parcel is held. Share OTP to arrange delivery.",
    "Delivery failed. Install the tracking APK to reschedule today.",
    "Bank account blocked. Submit your bank login right away.",
    "Your account will close today. Share your OTP to stop it.",
    "Account suspended. Give your password to the verification desk.",
    "PAN blocked. Reply with your PAN and OTP immediately.",
    "Your PAN needs verification. Download the attached APK today.",
    "PAN registration expired. Pay a small fee to reactivate.",
    "Aadhaar link pending. Send Aadhaar and OTP here today.",
    "Link Aadhaar now or lose access. Share your UPI PIN.",
    "Aadhaar update failed. Give the verification desk your password.",
    "Claim prize now. Pay a fee to release the reward.",
    "You won a prize. Send your OTP to confirm your claim.",
    "Final prize notice. Install the reward APK and enter your PIN.",
]


def train(raw, output):
    if hashlib.sha256(raw).hexdigest() != SHA256:
        raise ValueError(
            "The UCI archive changed. Review the new dataset before training."
        )
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        lines = z.read("SMSSpamCollection").decode("utf-8").splitlines()
    unique = {}
    conflicts = set()
    for line in lines:
        label, text = line.split("\t", 1)
        text = model_text(text)
        target = int(label == "spam")
        if text in unique and unique[text] != target:
            conflicts.add(text)
        unique[text] = target
    for key in conflicts:
        unique.pop(key)
    x, x_test, y, y_test = train_test_split(
        list(unique),
        list(unique.values()),
        test_size=0.15,
        stratify=list(unique.values()),
        random_state=42,
    )
    x, x_val, y, y_val = train_test_split(
        x, y, test_size=0.15 / 0.85, stratify=y, random_state=42
    )
    x.extend(model_text(s) for s in FAKE_SPAM)
    y.extend([1] * len(FAKE_SPAM))
    best_f1 = -1
    for classifier in (
        LogisticRegression(class_weight="balanced", max_iter=500, random_state=42),
        MultinomialNB(alpha=0.2),
    ):
        model = make_pipeline(
            TfidfVectorizer(ngram_range=(1, 2), max_features=6000, min_df=2), classifier
        )
        model.fit(x, y)
        f1 = f1_score(y_val, model.predict(x_val))
        print(f"{type(classifier).__name__} validation F1 {f1:.4f}")
        if f1 > best_f1:
            best_f1 = f1
            best = model
    pred = best.predict(x_test)
    print(
        f"Winner {type(best.steps[-1][1]).__name__}; train {len(x)}, validation {len(x_val)}, test {len(x_test)}"
    )
    print(
        f"Held-out accuracy {accuracy_score(y_test,pred):.4f}, precision {precision_score(y_test,pred):.4f}, recall {recall_score(y_test,pred):.4f}"
    )
    output.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(best, output, compress=3)
    print(f"Model {output.stat().st_size} bytes")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--archive", type=Path, help="Reuse the original UCI ZIP when offline."
    )
    args = parser.parse_args()
    if args.archive:
        raw = args.archive.read_bytes()
    else:
        response = requests.get(URL, timeout=30)
        response.raise_for_status()
        raw = response.content
    train(raw, ROOT / "models/sms_spam_model.pkl")
