"""Refresh indicator lists separately from submitted checks."""

import hashlib
import sqlite3
import time
from contextlib import closing
from datetime import UTC, datetime
from urllib.parse import urljoin, urlsplit, urlunsplit

import requests

from .phishing_checker import URL_SHORTENERS, browser_url

OPENPHISH = "https://raw.githubusercontent.com/openphish/public_feed/main/feed.txt"
SOURCES = ("OpenPhish", "URLhaus")
SIX_HOURS = 21600


def url_parts(value):
    try:
        value = browser_url(value)
        if "://" not in value:
            value = "https:" + value if value.startswith("//") else "https://" + value
        parts = urlsplit(value)
        if parts.scheme not in {"http", "https"} or not parts.hostname:
            return None
        host = parts.hostname.rstrip(".").encode("idna").decode("ascii").lower()
        port = parts.port
        netloc = "[" + host + "]" if ":" in host else host
        if port and port != (443 if parts.scheme == "https" else 80):
            netloc += f":{port}"
        return host, urlunsplit(
            (parts.scheme, netloc, parts.path or "/", parts.query, "")
        )
    except (ValueError, UnicodeError):
        return None


def listing_keys(url):
    """The page itself or a listing for its whole site, over http or https."""
    if not (parts := url_parts(url)):
        return set()
    page = urlsplit(parts[1])
    return {
        urlunsplit((scheme, page.netloc, path, query, ""))
        for scheme in ("http", "https")
        for path, query in ((page.path, page.query), ("/", ""))
    }


def digest(value):
    return hashlib.sha256(value.encode("utf-8")).digest()


class FeedCache:
    def __init__(self, path):
        self.path = path

    def update(self, source, lines, stamp=None):
        keys = set()
        for line in lines:
            line = line.strip()
            if line.startswith(("http://", "https://")) and (parts := url_parts(line)):
                keys.update(map(digest, parts))
        if not keys:
            raise ValueError("No valid feed entries")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(self.path, timeout=2)) as db, db:
            db.execute(
                "CREATE TABLE IF NOT EXISTS entries(source TEXT, key BLOB, PRIMARY KEY(source,key))"
            )
            db.execute(
                "CREATE TABLE IF NOT EXISTS updates(source TEXT PRIMARY KEY, stamp REAL)"
            )
            db.execute("DELETE FROM entries WHERE source=?", (source,))
            db.executemany(
                "INSERT INTO entries VALUES(?,?)", ((source, k) for k in keys)
            )
            db.execute(
                "INSERT OR REPLACE INTO updates VALUES(?,?)",
                (source, time.time() if stamp is None else stamp),
            )

    def lookup(self, urls=(), find=url_parts):
        if not self.path.is_file():
            return set(), {}
        keys = {digest(v) for url in urls for v in find(url) or ()}
        try:
            with closing(
                sqlite3.connect(self.path.as_uri() + "?mode=ro", uri=True, timeout=1)
            ) as db:
                dates = dict(db.execute("SELECT source,stamp FROM updates"))
                matched = {
                    source
                    for key in keys
                    for (source,) in db.execute(
                        "SELECT source FROM entries WHERE key=?", (key,)
                    )
                }
                return matched, dates
        except (OSError, sqlite3.Error):
            return set(), {}

    def refresh(self, local_export=None):
        _, dates = self.lookup()
        if time.time() - dates.get("OpenPhish", 0) >= SIX_HOURS:
            try:
                with requests.get(OPENPHISH, timeout=10, stream=True) as response:
                    response.raise_for_status()
                    raw = bytearray()
                    start = time.monotonic()
                    for block in response.iter_content(65536):
                        raw.extend(block)
                        if len(raw) > 16_000_000 or time.monotonic() - start > 10:
                            raise ValueError("Feed exceeded its download limit")
                    self.update("OpenPhish", raw.decode("utf-8-sig").splitlines())
            except (requests.RequestException, ValueError, OSError, sqlite3.Error):
                pass
        if local_export and local_export.is_file():
            try:
                stamp = local_export.stat().st_mtime
                if stamp != dates.get("URLhaus"):
                    with local_export.open(encoding="utf-8-sig") as f:
                        self.update("URLhaus", f, stamp)
            except (ValueError, OSError, sqlite3.Error):
                pass

    def evidence(self, urls):
        matched, dates = self.lookup(urls)
        listed = bool(matched and self.lookup(urls, listing_keys)[0])
        notes = []
        if not dates:
            notes.append("Live feeds not loaded, offline.")
        for source in SOURCES:
            if source in dates and time.time() - dates[source] >= SIX_HOURS:
                updated = datetime.fromtimestamp(dates[source], UTC).date()
                notes.append(f"{source}: using saved indicators from {updated}.")
            elif source not in dates:
                notes.append(f"{source}: feed unavailable.")
        return matched, listed, notes


def expand_short_url(url):
    """Read Location only on known shorteners. Stop before contacting the destination."""
    if "://" not in url:
        url = "https://" + url.lstrip("/")
    start = time.monotonic()
    try:
        with requests.Session() as session:
            session.trust_env = False
            for _ in range(5):
                if time.monotonic() - start > 6:
                    return None
                parts = urlsplit(url)
                if (
                    parts.scheme not in {"https", "http"}
                    or parts.hostname not in URL_SHORTENERS
                    or parts.username is not None
                    or parts.password is not None
                    or parts.port not in (None, 80, 443)
                ):
                    return None
                target = urlunsplit(
                    ("https", parts.hostname, parts.path or "/", parts.query, "")
                )
                session.cookies.clear()
                with session.head(
                    target, allow_redirects=False, stream=True, timeout=5
                ) as response:
                    if response.status_code not in {
                        301,
                        302,
                        303,
                        307,
                        308,
                    } or not response.headers.get("Location"):
                        return None
                    url = urljoin(target, response.headers["Location"])
                landing = urlsplit(url)
                if landing.scheme not in {"http", "https"} or not landing.hostname:
                    return None
                if landing.hostname not in URL_SHORTENERS:
                    return url
    except (OSError, ValueError, requests.RequestException):
        pass
    return None
