"""Offline number metadata and device-owned blocklist entries."""

import re
import sqlite3
from contextlib import closing

import phonenumbers as pn
from phonenumbers import carrier

from .phone_checker import number_kind


def local_key(number):
    raw = number.strip()
    if not re.fullmatch(r"[+0-9() .-]+", raw):
        return ""
    digits = re.sub(r"\D", "", raw)
    if raw.startswith("+"):
        return "+" + digits if 5 <= len(digits) <= 15 else ""
    if digits.startswith("00"):
        return "+" + digits[2:] if 5 <= len(digits[2:]) <= 15 else ""
    if len(digits) == 11 and digits.startswith("0"):
        digits = digits[1:]
    if len(digits) == 10:
        return "+91" + digits
    if len(digits) == 12 and digits.startswith("91"):
        return "+" + digits
    return digits if 5 <= len(digits) <= 15 else ""


def listed(path, key):
    if not path or not key or not path.is_file():
        return False
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        return (
            db.execute("SELECT 1 FROM numbers WHERE number=?", (key,)).fetchone()
            is not None
        )


def edit_personal(path, number, add):
    key = local_key(number)
    if not key:
        raise ValueError("Enter a phone number first.")
    path.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS numbers(number TEXT PRIMARY KEY)")
        if add:
            db.execute("INSERT OR IGNORE INTO numbers VALUES (?)", (key,))
        else:
            db.execute("DELETE FROM numbers WHERE number=?", (key,))


def phone_evidence(result, number, seed, personal=None, browser_match=False):
    key = local_key(number)
    if number_kind(number) == "short" and not number.strip().startswith("+"):
        result["info"].append(
            "SMS sender ID or short code. Carrier and region are unavailable."
        )
    else:
        try:
            parsed = pn.parse(key or number, "IN")
        except pn.NumberParseException:
            parsed = None
        if parsed is None or not pn.is_possible_number(parsed):
            result["score"] += 20
            result["reasons"].append("number format looks invalid")
        elif not pn.is_valid_number(parsed):
            result["score"] += 15
            result["reasons"].append(
                "number is possible but not valid for this numbering plan"
            )
        if parsed:
            result["info"].extend(
                [
                    "Carrier: " + (carrier.name_for_number(parsed, "en") or "unknown"),
                    "Region: " + (pn.region_code_for_number(parsed) or "unknown"),
                    "Type: "
                    + pn.PhoneNumberType.to_string(pn.number_type(parsed))
                    .lower()
                    .replace("_", " "),
                ]
            )
    try:
        mine = browser_match or listed(personal, key)
        if mine or listed(seed, key):
            result["score"] += 40
            result["reasons"].append("number is in the local spam blocklist")
            if mine:
                result["info"].append("Added by you.")
    except (OSError, sqlite3.Error):
        result["info"].append("Could not read the local blocklist.")
