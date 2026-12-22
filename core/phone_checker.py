import re

from .india_scams import add_scam_scripts
from .phishing_checker import (
    CONTACT_NUMBER,
    CREDENTIALS,
    OFFICIAL_BYPASS,
    SERVICE_NUMBER,
    add_text_combos,
    analyze_links,
    callback_numbers,
    get_band,
    has_brand_action_link,
    has_hidden_link,
    has_pressure,
    has_short_link,
    is_close_to_brand,
    mentioned,
    plain_text,
    requested_secrets,
)

BLOCK_WORDS = [
    "kyc",
    "account blocked",
    "blocked",
    "suspended",
    "delivery failed",
    "prize won",
    "you won",
]
DOWNLOAD_WORDS = [
    "download the app",
    "download our app",
    "install the app",
    "download the apk",
    ".apk",
]
# IDs the banks really use, in the format Indian operators deliver: VM-HDFCBK-S.
GENUINE_SENDER = re.compile(
    r"(?:[a-z]{2}-)?(?:hdfcbk|hdfcbn|axisbk|sbibnk)(?:-[a-z])?", re.IGNORECASE
)
# HDFCBK56767, VK-650020-P, VM-HDFCBK-S, JX-I4CMHA-G or a bare HDFCBK.
SENDER_ID = re.compile(
    r"[A-Za-z]{2,10}[- ]?\d{3,8}(?:-[A-Za-z])?"
    r"|(?:[A-Za-z]{2}-)?(?=\d*[A-Za-z])[A-Za-z0-9]{3,11}(?:-[A-Za-z])?"
)
# The same letters in any other format, such as HDFCBK-56767, are not a real ID.
OFF_SENDER_IDS = ["hdfcbk", "sbibnk", "icicbk", "axisbk"]
INDIAN_CLAIMS = [
    "bank",
    "hdfc",
    "sbi",
    "icici",
    "axis",
    "kotak",
    "delivery",
    "india post",
    "income tax",
    "gst",
    "kyc",
]
COMPANY_CLAIMS = [
    "bank",
    "hdfc",
    "sbi",
    "icici",
    "axis",
    "kotak",
    "company",
    "delivery",
    "support team",
]


def digits_of(number):
    return re.sub(r"\D", "", number)


def comparison_number(digits):
    if len(digits) == 12 and digits.startswith("91"):
        return digits[2:]
    return digits


def number_kind(number):
    # returns "invalid", "short", "service", "indian" or "foreign"
    number = number.strip()
    if re.search(r"[a-zA-Z]", number):
        return "short" if SENDER_ID.fullmatch(number) else "invalid"
    digits = digits_of(number)
    if len(digits) < 5:
        return "invalid"
    if number.startswith("+") or digits.startswith("00"):
        digits = digits.removeprefix("00")
        if not digits.startswith("91"):
            return "foreign"
        digits = digits[2:]
    elif len(digits) in [5, 6]:
        return "short"
    elif len(digits) == 12 and digits.startswith("91"):
        digits = digits[2:]
    if SERVICE_NUMBER.fullmatch(digits):
        return "service"
    # Indian phones show a foreign caller with + or 00, so the rest are local.
    return "indian" if len(digits.removeprefix("0")) <= 10 else "foreign"


def mentions_phone_digits(text):
    # phone-like sequences in the message, for the call back check
    found = []
    for match in CONTACT_NUMBER.findall(text):
        digits = digits_of(match)
        if 8 <= len(digits) <= 13:
            found.append(digits)
    return found


def check_phone(number, message, *, url_checker=None):
    number = plain_text(number).strip()
    message = message or ""

    result = {
        "number": number,
        "score": 0,
        "band": "Low",
        "reasons": [],
        "is_valid": True,
    }

    kind = number_kind(number)
    if not number:
        result["is_valid"] = False
        result["reasons"] = ["No phone number entered."]
        return result
    if kind == "invalid":
        result["is_valid"] = False
        if re.search(r"[a-zA-Z]", number.strip().lstrip("+")):
            result["reasons"] = ["This has letters where a phone number needs digits."]
        else:
            result["reasons"] = ["This is too short to be a phone number."]
        return result

    links, link_results = analyze_links(message, url_checker)
    message = plain_text(message)
    lower = message.lower()

    asked = requested_secrets(message)
    if asked & CREDENTIALS:
        result["score"] += 30
        result["reasons"].append(
            "It asks for an OTP, password or PIN. Real banks never ask for these."
        )

    for word in DOWNLOAD_WORDS:
        if word in lower:
            result["score"] += 25
            result["reasons"].append("It asks you to download an app from a link.")
            break

    if kind == "foreign" and mentioned(message, INDIAN_CLAIMS):
        result["score"] += 25
        result["reasons"].append(
            "The number is not Indian, but the message claims to be from India."
        )

    short_link = has_short_link(links)
    if short_link:
        result["score"] += 20
        result["reasons"].append("It uses a short link, so the real site is hidden.")

    worst_score = max((r["score"] for r in link_results), default=0)
    if worst_score >= 30:
        # An SMS is never rated lower than the worst link inside it.
        result["score"] += 60 if worst_score >= 60 else 30
        result["reasons"].append("A link in the message looks risky.")

    if has_brand_action_link(links):
        result["score"] += 25
        result["reasons"].append(
            "A link uses a brand name with login, verify or secure words."
        )

    sender_digits = comparison_number(digits_of(number))
    for other in callback_numbers(message):
        # Nobody can call a sender ID back, so a real one may give an office landline.
        office = kind == "short" and re.fullmatch(r"0\d{10}", other)
        if comparison_number(other) != sender_digits and not office:
            result["score"] += 15
            result["reasons"].append("It asks you to call a different number.")
            break

    for word in BLOCK_WORDS:
        if word in lower:
            result["score"] += 15
            result["reasons"].append(
                "It uses KYC, blocked account, delivery or prize wording to push you."
            )
            break

    if kind in ("indian", "foreign") and mentioned(message, COMPANY_CLAIMS):
        result["score"] += 15
        result["reasons"].append(
            "A normal mobile number is used for a bank or company message."
        )

    if has_pressure(message):
        result["score"] += 10
        result["reasons"].append("It uses words that push you to click now.")

    # hidden check 11: sender id that looks like a bank but is slightly off
    if re.search(r"[a-zA-Z]{4,}", number) and not GENUINE_SENDER.fullmatch(number):
        name = re.sub(r"[^a-z]", "", number.lower())
        if any(off in name for off in OFF_SENDER_IDS) or is_close_to_brand(name):
            result["score"] += 20
            result["reasons"].append(
                "Sender name looks like a bank but is slightly off."
            )

    # hidden check 12: told not to use the official number
    if any(word in lower for word in OFFICIAL_BYPASS):
        result["score"] += 20
        result["reasons"].append("It tells you not to use the official number.")

    # hidden check 13: link hidden behind plain words
    if has_hidden_link(links):
        result["score"] += 15
        result["reasons"].append("Link is hidden behind plain words.")

    risky_link = short_link or worst_score >= 30
    # Indian operators deliver VM-HDFCBK-S only for registered senders.
    registered = bool(re.fullmatch(r"[A-Za-z]{2}-[A-Za-z0-9]{3,9}-[STGstg]", number))
    add_scam_scripts(result, message, links, worst_score >= 30, known_sender=registered)
    add_text_combos(
        result,
        message,
        asked,
        risky_link,
        bool(links or mentions_phone_digits(message)),
    )

    result["score"] = min(result["score"], 100)
    result["band"] = get_band(result["score"])
    return result
