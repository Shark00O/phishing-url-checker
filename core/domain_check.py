import re
import time
from datetime import UTC, datetime
from functools import lru_cache

import whois

from .feed_check import expand_short_url
from .phishing_checker import (
    URL_SHORTENERS,
    check_url,
    get_band,
    link_host,
    suffixes,
)

LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", re.IGNORECASE)


def public_domain(host):
    try:
        host = host.rstrip(".").encode("idna").decode("ascii")
    except UnicodeError:
        return ""
    if len(host) > 253 or not all(LABEL.fullmatch(label) for label in host.split(".")):
        return ""
    return suffixes(host).top_domain_under_public_suffix


@lru_cache(maxsize=512)
def _registered(domain, hour):
    try:
        record = whois.whois(
            domain,
            flags=whois.NICClient.WHOIS_QUICK,
            timeout=5,
            quiet=True,
            ignore_socket_errors=False,
        )
        dates = record.get("creation_date")
        dates = dates if isinstance(dates, list) else [dates]
        dates = [
            d.replace(tzinfo=UTC) if d.tzinfo is None else d
            for d in dates
            if isinstance(d, datetime)
        ]
        return min(dates).astimezone(UTC) if dates else None
    except (
        whois.exceptions.PywhoisError,
        OSError,
        ValueError,
        IndexError,
        OverflowError,
    ):
        # Registry availability and the date formats vary.
        return None


def age_days(host):
    domain = public_domain(host)
    if domain and (date := _registered(domain, int(time.time() // 3600))):
        days = (datetime.now(UTC) - date).days
        return days if days >= 0 else None
    return None


def assess_url(url, cache, age=age_days, expand=expand_short_url):
    r = check_url(url)
    r["info"] = []
    if not r["is_valid"]:
        return r
    urls = [url]
    host = link_host(url)
    if host in URL_SHORTENERS:
        landing = expand(url)
        destination = check_url(landing) if landing else None
        if destination and destination["is_valid"]:
            urls.append(landing)
            host = link_host(landing)
            r["info"].append("Final URL: " + landing)
            if destination["score"] + 15 >= r["score"]:
                r["score"] = destination["score"] + 15
                r["reasons"] = ["Uses a URL shortener, so the real site is hidden."]
                if destination["score"]:
                    r["reasons"].extend(destination["reasons"])
        else:
            r["info"].append("Could not resolve the short link.")
    matched, listed, notes = cache.evidence(urls)
    r["info"].extend(notes)
    if matched:
        r["score"] += 40
        r["reasons"].extend(
            "URL is in the " + name + " feed" for name in sorted(matched)
        )
    r["listed"] = listed
    if listed:
        # A listed page is known phishing. Another page on its host only adds points.
        r["score"] = max(r["score"], 60)
    days = age(host)
    r["info"].append(
        "Could not check domain age." if days is None else f"Domain age: {days} days."
    )
    if days is not None and days < 30:
        r["score"] += 25
        r["reasons"].append("domain registered in the last 30 days")
    if r["score"]:
        r["reasons"] = [
            s for s in r["reasons"] if not s.startswith("No strong phishing signs")
        ]
    r["score"] = min(100, r["score"])
    r["band"] = get_band(r["score"])
    return r
