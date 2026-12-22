from .india_scams import add_scam_scripts
from .phishing_checker import (
    CONTACT_NUMBER,
    CREDENTIALS,
    OFFICIAL_BYPASS,
    SPELLING_MISTAKES,
    add_text_combos,
    analyze_links,
    callback_numbers,
    get_band,
    has_brand_action_link,
    has_hidden_link,
    has_pressure,
    has_short_link,
    mentioned,
    plain_text,
    requested_secrets,
)

FEE_WORDS = [
    "pay a small fee",
    "processing fee",
    "pay the fee",
    "pay a fee",
    "nominal fee",
]
CLAIM_WORDS = [
    "prize",
    "gift",
    "job offer",
    "you have been selected",
    "lottery",
]
FORWARD_WORDS = ["forward this", "share this", "send this to", "forward it to"]
GENERIC_GREETINGS = ["dear customer", "dear user", "dear sir", "dear madam"]


def generic_greeting(text):
    lower = text.lower()
    return any(g in lower for g in GENERIC_GREETINGS)


def check_message(text, *, url_checker=None):
    text = text.strip()

    result = {
        "text": text,
        "score": 0,
        "band": "Low",
        "reasons": [],
        "is_valid": True,
    }

    if not text:
        result["is_valid"] = False
        result["reasons"] = ["No message entered."]
        return result

    links, link_results = analyze_links(text, url_checker)
    text = plain_text(text)
    lower = text.lower()
    worst_score = max((r["score"] for r in link_results), default=0)
    if worst_score >= 30:
        # A message is never rated lower than the worst link inside it.
        result["score"] += 60 if worst_score >= 60 else 30
        result["reasons"].append("A link in this message looks risky.")

    if has_brand_action_link(links):
        result["score"] += 25
        result["reasons"].append(
            "A link uses a brand name with login, verify or secure words."
        )

    asked = requested_secrets(text)
    if asked & CREDENTIALS:
        result["score"] += 30
        result["reasons"].append(
            "It asks for an OTP, password or PIN. Real banks never ask for these."
        )

    for word in FEE_WORDS:
        if word in lower:
            result["score"] += 25
            result["reasons"].append(
                "It asks you to pay a fee to get a prize, job or refund."
            )
            break

    if mentioned(text) or any(w in lower for w in ("delivery", "government", "govt")):
        result["score"] += 10
        result["reasons"].append(
            "It names a bank, delivery company, job or government office. Scammers often "
            "copy them."
        )

    short_link = has_short_link(links)
    if short_link:
        result["score"] += 15
        result["reasons"].append("It uses a short link, so the real site is hidden.")

    has_number = bool(CONTACT_NUMBER.search(text))
    if any(callback_numbers(text)) or len({href for _, href in links}) > 1:
        result["score"] += 15
        result["reasons"].append("It asks you to contact a different number or link.")

    if has_pressure(text):
        result["score"] += 10
        result["reasons"].append("It uses words that push you to act fast.")

    for word in CLAIM_WORDS:
        if word in lower:
            result["score"] += 10
            result["reasons"].append(
                "It offers a free gift, prize or job with no clear sender."
            )
            break

    for word in FORWARD_WORDS:
        if word in lower:
            result["score"] += 15
            result["reasons"].append("It asks you to forward it to claim something.")
            break

    if generic_greeting(text) and any(word in lower for word in SPELLING_MISTAKES):
        result["score"] += 10
        result["reasons"].append("It has spelling mistakes and no real name.")

    # hidden check 12: told not to use the official number
    if any(word in lower for word in OFFICIAL_BYPASS):
        result["score"] += 20
        result["reasons"].append("It tells you not to use the official number.")

    # hidden check 13: link hidden behind plain words
    if has_hidden_link(links):
        result["score"] += 15
        result["reasons"].append("Link is hidden behind plain words.")

    add_scam_scripts(result, text, links, worst_score >= 30)
    add_text_combos(
        result, text, asked, short_link or worst_score >= 30, bool(links or has_number)
    )

    result["score"] = min(result["score"], 100)
    result["band"] = get_band(result["score"])
    return result
