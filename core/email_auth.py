import re
import time
from email import policy
from email.parser import BytesParser, Parser
from email.utils import parseaddr
from functools import lru_cache

import dns.resolver
from bs4 import BeautifulSoup
from checkdmarc.utils import get_base_domain

from .domain_check import public_domain
from .phishing_checker import BRAND_WORDS, link_host


def mail_fields(raw):
    msg = (
        BytesParser(policy=policy.default).parsebytes(raw)
        if isinstance(raw, bytes)
        else Parser(policy=policy.default).parsestr(raw)
    )
    name, address = parseaddr(str(msg.get("From", "")))
    part = msg.get_body(preferencelist=("html", "plain"))
    body = ""
    if part:
        try:
            body = part.get_content()
        except (LookupError, UnicodeError):
            body = (part.get_payload(decode=True) or b"").decode("utf-8", "replace")
    auth = msg.get_all("Authentication-Results", [])
    return {
        "sender": address,
        "display_name": name,
        "reply_to": parseaddr(str(msg.get("Reply-To", "")))[1],
        "subject": str(msg.get("Subject", "")),
        "body": body,
        "headers": "Authentication-Results: " + str(auth[0]) if auth else "",
    }


def mismatches(body):
    if not re.search(r"<a\b", body, re.IGNORECASE):
        return []
    findings = []
    for a in BeautifulSoup(body, "html.parser").find_all("a", href=True):
        shown = a.get_text(" ", strip=True)
        href = a["href"].strip()
        if not href.startswith(("http://", "https://", "//")):
            continue
        dest = link_host(href)
        if not dest:
            continue
        shown_host = (
            link_host(shown)
            if re.fullmatch(
                r"(?:https?://)?[\w.-]+\.[\w-]+(?:[/:?#][^\s]*)?", shown, re.IGNORECASE
            )
            else ""
        )
        if shown_host and get_base_domain(shown_host) != get_base_domain(dest):
            detail = f"{shown_host} points to {dest}"
        elif shown.lower() in BRAND_WORDS and shown.lower() != "bank":
            domain = get_base_domain(dest).split(".")[0]
            names = {
                shown.lower(),
                {
                    "hdfc": "hdfcbank",
                    "icici": "icicibank",
                    "axis": "axisbank",
                    "sbi": "onlinesbi",
                }.get(shown.lower()),
            }
            if domain in names:
                continue
            detail = f"{shown} points to {dest}"
        else:
            continue
        if detail not in findings:
            findings.append(detail)
    return findings


@lru_cache(maxsize=256)
def policies(domain, hour):
    if not public_domain(domain):
        return None
    deadline = time.monotonic() + 5
    try:
        resolver = dns.resolver.Resolver()

        def txt(name):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError()
            try:
                answer = resolver.resolve(
                    name + ".", "TXT", lifetime=remaining, search=False
                )
                return [
                    b"".join(item.strings).decode("ascii", "replace") for item in answer
                ]
            except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
                return []

        spf = any(re.match(r"^v=spf1(?:\s|$)", s, re.IGNORECASE) for s in txt(domain))
        # Start at the sender, then check its organizational domain for inheritance.
        dmarc = False
        for host in dict.fromkeys((domain, get_base_domain(domain))):
            if any(
                re.match(r"^v=DMARC1\s*;", s, re.IGNORECASE)
                for s in txt("_dmarc." + host)
            ):
                dmarc = True
                break
        return spf, dmarc
    except (dns.exception.DNSException, OSError, ValueError):
        return None


def auth_evidence(result, domain, headers, lookup=policies):
    result["info"].append("Sender domain: " + domain)
    records = lookup(domain, int(time.time() // 3600))
    if records is None:
        result["info"].append("Could not check SPF and DMARC, offline.")
        return
    spf_record, dmarc_record = records
    result["info"].append("SPF policy: " + ("found." if spf_record else "not found."))
    result["info"].append(
        "DMARC policy: " + ("found." if dmarc_record else "not found.")
    )
    report = str(
        Parser(policy=policy.default)
        .parsestr(headers, headersonly=True)
        .get("Authentication-Results", "")
    )
    verdicts = {}
    for clause in report.split(";")[1:]:
        match = re.match(
            r"\s*(spf|dmarc)\s*=\s*(pass|fail|softfail|neutral)\b",
            clause,
            re.IGNORECASE,
        )
        if match:
            method, value = (v.lower() for v in match.groups())
            alignment = re.search(r"\bheader\.from=([^\s;()]+)", clause, re.IGNORECASE)
            if (
                method == "dmarc"
                and alignment
                and alignment[1].strip('"').lower().rstrip(".") != domain
            ):
                continue
            verdicts.setdefault(method, value)
    for method in ("spf", "dmarc"):
        verdict = verdicts.get(method)
        result["info"].append(
            method.upper()
            + (
                " reported in pasted headers: " + verdict + " (unverified)."
                if verdict
                else " message result: unknown."
            )
        )
    if verdicts.get("spf") == "fail":
        result["score"] += 25
        result["reasons"].append("SPF check failed")
    elif verdicts.get("spf") in {"neutral", "softfail"}:
        result["score"] += 10
        result["reasons"].append("SPF reported " + verdicts["spf"])
    if verdicts.get("dmarc") == "fail":
        result["score"] += 20
        result["reasons"].append("DMARC check failed")
    elif not dmarc_record:
        result["score"] += 10
        result["reasons"].append("no DMARC record")
