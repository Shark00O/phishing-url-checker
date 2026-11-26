from datetime import UTC, datetime, timedelta

import pytest

from core import domain_check
from core.feed_check import FeedCache


@pytest.mark.parametrize(
    "days,points", [(10, 25), (29, 25), (30, 0), (365, 0), (None, 0)]
)
def test_age_points(tmp_path, days, points):
    r = domain_check.assess_url(
        "https://example.test", FeedCache(tmp_path / "c.db"), age=lambda _: days
    )
    assert r["score"] == points
    if days is None:
        assert "Could not check domain age." in r["info"]


def test_registry_date_and_timeout(monkeypatch):
    date = datetime.now(UTC) - timedelta(days=10)
    monkeypatch.setattr(
        domain_check.whois, "whois", lambda *a, **kw: {"creation_date": [date]}
    )
    domain_check._registered.cache_clear()
    assert domain_check.age_days("notes.example.com") == 10

    def timeout(*a, **kw):
        raise TimeoutError()

    monkeypatch.setattr(domain_check.whois, "whois", timeout)
    domain_check._registered.cache_clear()
    assert domain_check.age_days("notes.example.com") is None
    domain_check._registered.cache_clear()


def test_suffix_snapshot_and_reserved_name():
    assert domain_check.public_domain("www.store.example.co.uk") == "example.co.uk"
    assert domain_check.public_domain("printer.localhost") == ""
