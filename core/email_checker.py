import re

from .india_scams import add_scam_scripts
from .phishing_checker import (
    CONTACT_NUMBER,
    CREDENTIALS,
    MISSPELLINGS,
    OFFICIAL_BYPASS,
    add_text_combos,
    brand_plus_action,
    check_url,
    copied_brand,
    get_band,
    has_brand_action_link,
    has_pressure,
    has_short_link,
    is_close_to_brand,
    is_official,
    link_host,
    mentioned,
    plain_text,
    read_markup,
    requested_secrets,
    site_name,
)

# free email providers
FREE_EMAILS = ["gmail.com", "yahoo.com", "hotmail.com", "outlook.com", "rediffmail.com"]

ATTACHMENT_ENDS = [".exe", ".scr", ".bat", ".js", ".zip"]
QR_WORDS = ["scan the qr", "scan this qr", "qr code"]


def main_domain(address):
    # the registered site, so brand checks do not fire on subdomains
    return site_name(address.rsplit("@", 1)[-1].lower().rstrip("."))


def has_lookalike_letters(text):
    return any("\u0370" <= c <= "\u04ff" for c in text)


def claims_company(text):
    # the message names a bank, company or delivery firm the user may trust
    return bool(mentioned(text)) or "delivery" in text.lower()


def check_email(
    sender,
    display_name,
    subject,
    body,
    reply_to=None,
    *,
    url_checker=None,
    mismatch_details=None,
):
    sender = sender.strip()
    display_name = (display_name or "").strip()
    subject = (subject or "").strip()
    body = body or ""
    reply_to = (reply_to or "").strip()

    result = {
        "sender": sender,
        "score": 0,
        "band": "Low",
        "reasons": [],
        "is_valid": True,
    }

    if not sender:
        result["is_valid"] = False
        result["reasons"] = ["No sender address entered."]
        return result
    if sender.count("@") != 1 or not sender.split("@")[1]:
        result["is_valid"] = False
        result["reasons"] = ["The sender address has no proper domain."]
        return result

    sender_domain = sender.split("@")[1].lower()
    sender_main = main_domain(sender_domain)
    names = display_name + " " + sender
    links, body = read_markup(body)
    link_results = [(url_checker or check_url)(href) for _, href in links]
    display_name, subject, body = map(plain_text, (display_name, subject, body))
    combined = subject + " " + body

    official = is_official(sender_domain)
    for fake in MISSPELLINGS:
        if fake in sender_domain and not official:
            result["score"] += 30
            result["reasons"].append("The sender address uses a misspelled brand name.")
            break
    else:
        sender_label = sender_main.split(".")[0]
        if not official and is_close_to_brand(sender_label):
            result["score"] += 30
            result["reasons"].append(
                "The sender address is a close typo of a real brand."
            )

    if brand_plus_action(sender_domain):
        result["score"] += 25
        result["reasons"].append(
            "The sender domain uses a brand name with login, verify or secure words."
        )

    copied = copied_brand(sender_domain)
    if copied:
        result["score"] += 30
        result["reasons"].append(
            f"The sender uses the name {copied} but not one of its official domains I know."
        )

    for word in mentioned(display_name):
        # Real bank domains such as sbi.co.in do not need the word bank.
        if word not in sender_main and not (official and word == "bank"):
            result["score"] += 30
            result["reasons"].append(
                "The display name shows a brand the sender address does not use."
            )
            break

    if sender_main in FREE_EMAILS and claims_company(combined):
        result["score"] += 25
        result["reasons"].append(
            "A free email address is used for a bank or company message."
        )

    if reply_to:
        if reply_to.count("@") != 1 or not reply_to.split("@")[1]:
            result["score"] += 20
            result["reasons"].append("The reply-to address has no proper domain.")
        elif main_domain(reply_to) != sender_main:
            result["score"] += 20
            result["reasons"].append(
                "The reply-to address goes to a different domain than the sender."
            )

    mismatched = False
    for link_shown, href in links:
        if link_shown and re.match(r"(?:https?://|www\.)", link_shown, re.IGNORECASE):
            shown_domain = main_domain(link_host(link_shown))
            href_domain = main_domain(link_host(href))
            if shown_domain and href_domain and shown_domain != href_domain:
                mismatched = True
                result["score"] += 30
                result["reasons"].append(
                    "The link text shows one site but it goes to another."
                )
                break

    if mismatch_details:
        if not mismatched:
            result["score"] += 25
            mismatched = True
        if "The link text shows one site but it goes to another." in result["reasons"]:
            result["reasons"].remove(
                "The link text shows one site but it goes to another."
            )
        result["reasons"].append(
            "link text does not match the real link: " + mismatch_details[0]
        )

    for link_result in link_results:
        if link_result["score"] >= 30:
            result["score"] += 20
            result["reasons"].append("A link in this email looks risky.")
            break

    if has_brand_action_link(links):
        result["score"] += 25
        result["reasons"].append(
            "A link uses a brand name with login, verify or secure words."
        )

    if has_pressure(combined):
        result["score"] += 10
        result["reasons"].append(
            "It uses words that push you to log in or verify an account."
        )

    asked = requested_secrets(combined)
    if asked & CREDENTIALS:
        result["score"] += 30
        result["reasons"].append(
            "It asks for a password, OTP or PIN. Real banks never ask for these."
        )

    for end in ATTACHMENT_ENDS:
        if end in body.lower():
            result["score"] += 20
            result["reasons"].append(
                "The email mentions an attachment that can run a program."
            )
            break

    for word in ["invoice", "refund", "prize", "won", "winner"]:
        if word in subject.lower():
            result["score"] += 15
            result["reasons"].append(
                "The subject pretends to be a reply, invoice, refund or prize."
            )
            break

    # hidden check 13: look-alike letters in the names
    if has_lookalike_letters(names):
        result["score"] += 25
        result["reasons"].append("The sender name uses look-alike letters.")

    # hidden check 14: a body link goes somewhere other than the sender domain
    company_claim = claims_company(combined)
    for _shown, href in links:
        target = link_host(href)
        if company_claim and target and main_domain(target) != sender_main:
            result["score"] += 20
            result["reasons"].append(
                "A link in the email goes to a different place than the sender."
            )
            break

    # hidden check 15: QR code ask
    if any(word in combined.lower() for word in QR_WORDS):
        result["score"] += 20
        result["reasons"].append("It asks you to scan a QR code to log in or pay.")

    # hidden check 16: attachment with a double extension
    if re.search(r"\.\w{2,4}\.(exe|scr|bat|js)\b", body.lower()):
        result["score"] += 20
        result["reasons"].append("Attachment name hides a program file.")

    # hidden check 17: told not to use the official number or app
    if any(word in body.lower() for word in OFFICIAL_BYPASS):
        result["score"] += 20
        result["reasons"].append("It tells you not to use the official number or app.")

    risky_link = (
        mismatched
        or has_short_link(links)
        or any(r["score"] >= 30 for r in link_results)
    )
    risky = any(r["score"] >= 30 for r in link_results)
    add_scam_scripts(result, display_name + " " + combined, links, risky, sender_main)
    add_text_combos(
        result, combined, asked, risky_link, bool(links or CONTACT_NUMBER.search(body))
    )

    result["score"] = min(result["score"], 100)
    result["band"] = get_band(result["score"])
    return result
