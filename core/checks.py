"""The web and desktop entry points share this assessment and its resources."""

import os
import re
import threading
import time
from pathlib import Path

from .domain_check import age_days, assess_url
from .email_auth import auth_evidence, mail_fields, mismatches, policies
from .email_checker import check_email
from .feed_check import FeedCache, expand_short_url
from .message_checker import check_message
from .message_model import load_model, message_evidence
from .phishing_checker import get_band
from .phone_blocklist import phone_evidence
from .phone_checker import check_phone

ROOT = Path(__file__).resolve().parents[1]


# Enough for any real email. More would let one request tie up the server.
MAX_LINKS = 100
# Online lookups can be slow, so each check gets a few seconds and only some run at once.
LOOKUP_SECONDS = 8
LOOKUPS_AT_ONCE = 8
# How often to see whether the feed is due, so a failed download is retried soon.
FEED_CHECK_SECONDS = 1800


def storable(value):
    # Pasted text can hold half of a broken emoji, which cannot be saved or sent.
    if isinstance(value, str):
        return value.encode("utf-8", "replace").decode()
    return value


class Checker:
    def __init__(self, data_dir=None, online=None, personal=False):
        default_dir = (
            Path(
                os.environ.get("LOCALAPPDATA")
                or os.environ.get("XDG_DATA_HOME")
                or Path.home() / ".local/share"
            )
            / "PhishingChecker"
            / "data"
        )
        self.data = Path(
            data_dir or os.environ.get("PHISHING_CHECKER_DATA") or default_dir
        ).resolve()
        self.online = (
            (os.environ.get("PHISHING_CHECKER_OFFLINE") != "1")
            if online is None
            else online
        )
        self.cache = FeedCache(self.data / "feeds_cache.db")
        self.personal = self.data / "my_blocklist.db" if personal else None
        self.seed = ROOT / "data/spam_numbers.db"
        # The bundled model learned from old UK and Singapore texts. On Indian messages it
        # scored genuine bank alerts as high as scams, so it stays off unless asked for.
        self.model = (
            load_model(ROOT / "models/sms_spam_model.pkl")
            if os.environ.get("PHISHING_CHECKER_SPAM_MODEL") == "1"
            else None
        )
        self.stop = threading.Event()
        self.lookups = threading.BoundedSemaphore(LOOKUPS_AT_ONCE)

    def start(self):
        if not self.online:
            return

        def refresh():
            while not self.stop.is_set():
                self.cache.refresh(self.data / "urlhaus.txt")
                self.stop.wait(FEED_CHECK_SECONDS)

        threading.Thread(target=refresh, daemon=True, name="feed-refresh").start()

    def check(self, kind, fields):
        # When every slot is taken the check still runs, using the text and saved feeds.
        live = self.online and self.lookups.acquire(blocking=False)
        try:
            return self._check(kind, fields, live)
        finally:
            if live:
                self.lookups.release()

    def _check(self, kind, fields, live):
        deadline = time.monotonic() + LOOKUP_SECONDS
        fields = {key: storable(value) for key, value in fields.items()}
        checked = {}
        skipped = []

        def url_score(value):
            if value not in checked:
                if len(checked) >= MAX_LINKS:
                    skipped.append(value)
                    return {"score": 0, "reasons": [], "info": []}
                look_up = (
                    live
                    and len(checked) < 4
                    and len(value) <= 8192
                    and time.monotonic() < deadline
                )
                r = assess_url(
                    value,
                    self.cache,
                    age_days if look_up else lambda _: None,
                    expand_short_url if look_up else lambda _: None,
                )
                checked[value] = r
            return checked[value]

        if kind == "url":
            return url_score(fields["url"])
        info = []
        if kind == "email":
            values = {
                k: fields.get(k) or ""
                for k in ("sender", "subject", "reply_to", "display_name", "body")
            }
            raw = fields.get("headers") or ""
            if raw:
                try:
                    parsed = mail_fields(raw)
                    for key, current in values.items():
                        values[key] = parsed[key] or current
                    raw = parsed["headers"]
                except (ValueError, IndexError, TypeError, UnicodeError):
                    info.append("Could not read the pasted headers.")
                    raw = ""
            details = mismatches(values["body"])
            r = check_email(**values, url_checker=url_score, mismatch_details=details)
            r["info"] = info
            if r["is_valid"]:
                r["sender"] = values["sender"]
                domain = values["sender"].rsplit("@", 1)[-1].strip().lower().rstrip(".")
                auth_evidence(r, domain, raw, policies if live else lambda *a: None)
                info.extend(details)
        elif kind == "phone":
            number = fields.get("number", "")
            message = fields.get("message", "")
            r = check_phone(number, message, url_checker=url_score)
            r["info"] = info
            if r["is_valid"]:
                phone_evidence(
                    r,
                    number,
                    self.seed,
                    self.personal,
                    fields.get("personal_match", False),
                )
                banks = ("hdfc", "sbi", "icici", "axis", "kotak")
                sender = number.lower()
                claimed = {
                    b
                    for b in banks
                    if re.search(r"\b" + b + r"\b", message, re.IGNORECASE)
                }
                ids = {b for b in banks if b in sender}
                already_flagged = (
                    "Sender name looks like a bank but is slightly off." in r["reasons"]
                )
                if ids and claimed and ids.isdisjoint(claimed) and not already_flagged:
                    r["score"] += 20
                    r["reasons"].append("sender ID and claimed bank name differ")
                message_evidence(r, message, self.model)
        elif kind == "message":
            r = check_message(fields["text"], url_checker=url_score)
            r["info"] = info
            if r["is_valid"]:
                message_evidence(r, fields["text"], self.model)
        else:
            raise ValueError("Unknown check type")
        for i, link in enumerate(checked.values(), 1):
            for line in link.get("info", []):
                if line not in info:
                    info.append(line if len(checked) == 1 else f"Link {i}: {line}")
            info.extend(
                f"Link {i}: {s}" for s in link["reasons"] if s.endswith(" feed")
            )
        if skipped:
            info.append(f"Only the first {MAX_LINKS} links were checked.")
        if any(link.get("listed") for link in checked.values()):
            r["score"] = max(r["score"], 60)
            r["reasons"].append("A link in this text is a known phishing page.")
        r["score"] = min(100, r["score"])
        r["band"] = get_band(r["score"])
        return r
