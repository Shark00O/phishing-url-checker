from unittest.mock import MagicMock, patch

import requests

from core.checks import LOOKUPS_AT_ONCE, Checker
from core.domain_check import assess_url
from core.feed_check import FeedCache, expand_short_url


def test_match_by_host_in_both_feeds_counts_once(tmp_path):
    cache = FeedCache(tmp_path / "feeds.db")
    for source in ("OpenPhish", "URLhaus"):
        cache.update(source, ["http://192.0.2.8/listed"])
    r = assess_url("https://192.0.2.8/unlisted", cache, age=lambda _: None)
    assert (r["score"], r["band"]) == (70, "High")
    assert [s for s in r["reasons"] if "feed" in s] == [
        "URL is in the OpenPhish feed",
        "URL is in the URLhaus feed",
    ]


def test_offline_and_failed_refresh_keep_scores(tmp_path, monkeypatch):
    cache = FeedCache(tmp_path / "feeds.db")

    def unavailable(*a, **kw):
        raise requests.Timeout()

    monkeypatch.setattr(requests, "get", unavailable)
    cache.refresh()
    r = assess_url("https://example.test/notes", cache, age=lambda _: None)
    assert r["score"] == 0 and "Live feeds not loaded, offline." in r["info"]
    cache.update("OpenPhish", ["https://example.test/notes"], stamp=1)
    cache.refresh()
    assert cache.lookup(["https://example.test/notes"])[0] == {"OpenPhish"}


def test_fresh_cache_skips_download(tmp_path, monkeypatch):
    cache = FeedCache(tmp_path / "feeds.db")
    cache.update("OpenPhish", ["https://sample.test/a"])
    monkeypatch.setattr(
        requests, "get", lambda *a, **k: (_ for _ in ()).throw(AssertionError())
    )
    cache.refresh()


def test_shortener_stops_before_destination(tmp_path):
    session = MagicMock()
    session.head.return_value.__enter__.return_value.status_code = 302
    session.head.return_value.__enter__.return_value.headers = {
        "Location": "http://192.0.2.8/file.exe"
    }
    with patch("requests.Session") as factory:
        factory.return_value.__enter__.return_value = session
        r = assess_url(
            "https://bit.ly/fixture",
            FeedCache(tmp_path / "feeds.db"),
            age=lambda _: None,
        )
    assert r["score"] == 80 and r["band"] == "High"
    assert "Final URL: http://192.0.2.8/file.exe" in r["info"]
    session.head.assert_called_once_with(
        "https://bit.ly/fixture", allow_redirects=False, stream=True, timeout=5
    )
    assert expand_short_url("https://example.test/a") is None
    assert expand_short_url("https://bit.ly:8080/test") is None


def test_shortener_chain_stops_at_five():
    with patch("requests.Session") as factory:
        session = factory.return_value.__enter__.return_value
        session.head.return_value.__enter__.return_value.status_code = 302
        session.head.return_value.__enter__.return_value.headers = {"Location": "/next"}
        assert expand_short_url("https://bit.ly/fixture") is None
        assert session.head.call_count == 5


def test_feed_match_affects_a_link_inside_a_message(tmp_path):
    checker = Checker(tmp_path, online=False)
    checker.model = None
    text = {"text": "See https://example.test/notes"}
    assert checker.check("message", text)["score"] == 0
    checker.cache.update("OpenPhish", ["https://example.test/listed"])
    r = checker.check("message", text)
    assert r["score"] == 30
    assert "Link 1: URL is in the OpenPhish feed" in r["info"]


def test_check_still_works_when_all_lookups_are_busy(tmp_path, monkeypatch):
    def lookup(*args):
        raise AssertionError("No lookup slot was free")

    monkeypatch.setattr("core.checks.age_days", lookup)
    monkeypatch.setattr("core.checks.expand_short_url", lookup)
    checker = Checker(tmp_path, online=True)
    for _ in range(LOOKUPS_AT_ONCE):
        assert checker.lookups.acquire(blocking=False)
    r = checker.check("url", {"url": "https://bit.ly/fixture"})
    assert r["score"] == 15 and "Could not resolve the short link." in r["info"]
    checker.lookups.release()
    monkeypatch.setattr("core.checks.age_days", lambda host: 10)
    r = checker.check("url", {"url": "https://example.test"})
    assert r["score"] == 25
    assert checker.lookups.acquire(blocking=False)  # the slot was given back


def test_slow_links_run_out_of_lookup_time(tmp_path, monkeypatch):
    asked = []
    clock = iter([0, 1, 100, 100])
    monkeypatch.setattr("core.checks.time.monotonic", lambda: next(clock))
    monkeypatch.setattr("core.checks.age_days", asked.append)
    checker = Checker(tmp_path, online=True)
    checker.check(
        "message", {"text": "https://one.example.test https://two.example.test"}
    )
    assert asked == ["one.example.test"]
