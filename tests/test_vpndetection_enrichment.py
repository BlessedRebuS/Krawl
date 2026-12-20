#!/usr/bin/env python3

"""
VPNDetection in IP enrichment: its own pass, independent of geolocation. Never
called unless enabled, IPv4 and recently active IPs only, and only ever adding
to ip-api's is_proxy, never clearing it.
"""

import sys
from datetime import datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import requests
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

import geo_utils  # noqa: E402
from database.ip_stats import IpStatsRepo  # noqa: E402
from models import Base, IpStats  # noqa: E402
from tasks import fetch_ip_rep  # noqa: E402


class _Response:
    def __init__(self, payload):
        self._payload = payload

    def raise_for_status(self):
        pass

    def json(self):
        return self._payload


def _lookup(monkeypatch, key, answer):
    calls = []

    def fake_get(url, **kwargs):
        calls.append((url, kwargs))
        if isinstance(answer, Exception):
            raise answer
        return _Response(answer)

    monkeypatch.setattr(geo_utils.requests, "get", fake_get)
    return geo_utils.fetch_vpndetection_proxy_flag("185.220.101.1", key), calls


def test_without_key_sends_no_empty_bearer(monkeypatch):
    # The key is optional: without one no Authorization header goes out, and a
    # flag the answer leaves out is not a detection.
    for key in ("", None):
        flagged, calls = _lookup(monkeypatch, key, {"ip": "185.220.101.1"})
        url, kwargs = calls[-1]
        assert url == "https://api.vpndetection.io/185.220.101.1"
        assert "Authorization" not in kwargs["headers"]
        assert flagged is False


def test_tor_node_is_flagged_with_the_key_as_bearer(monkeypatch):
    flagged, calls = _lookup(monkeypatch, "k", {"is_vpn": False, "is_tor": True})
    assert flagged is True
    assert calls[-1][1]["headers"]["Authorization"] == "Bearer k"


def test_vpn_and_paid_proxy_flags_count_relay_does_not(monkeypatch):
    assert _lookup(monkeypatch, "k", {"is_vpn": True, "is_tor": False})[0] is True
    assert _lookup(monkeypatch, "k", {"is_vpn": False, "is_resproxy": True})[0] is True
    assert _lookup(monkeypatch, "k", {"is_vpn": False, "is_relay": True})[0] is False


def test_failed_lookup_is_unknown_not_clean(monkeypatch):
    assert _lookup(monkeypatch, "k", requests.ConnectionError("down"))[0] is None


def test_geolocation_never_calls_vpndetection(monkeypatch):
    calls = []
    ip_api = {"status": "success", "countryCode": "DE", "proxy": False}

    def fake_get(url, **kwargs):
        calls.append(url)
        return _Response(ip_api)

    monkeypatch.setattr(geo_utils.requests, "get", fake_get)
    assert geo_utils.extract_geolocation_from_ip("185.220.101.1")["is_proxy"] is False
    assert [url for url in calls if "vpndetection" in url] == []


class _FakeDb:
    """Minimal stand-in for DatabaseManager: a session and a no-op close."""

    def __init__(self, session):
        self.session = session
        self.ip_stats = IpStatsRepo(self)

    def close_session(self):
        pass


def _db(*rows):
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    session.add_all(rows)
    session.commit()
    return _FakeDb(session)


def _row(db, ip):
    return db.session.query(IpStats).filter(IpStats.ip == ip).one()


def test_only_recent_unchecked_ipv4_is_asked_newest_first():
    now = datetime.now()
    db = _db(
        IpStats(ip="198.51.100.1", last_seen=now - timedelta(minutes=30)),
        IpStats(ip="198.51.100.2", last_seen=now - timedelta(minutes=5)),
        # No backfill: quiet for longer than the window.
        IpStats(ip="198.51.100.3", last_seen=now - timedelta(days=2)),
        # Already answered.
        IpStats(ip="198.51.100.4", last_seen=now, vpn_checked=now),
        # The verdict is per address; IPv6 is left out.
        IpStats(ip="2001:db8::1", last_seen=now),
    )
    assert db.ip_stats.get_ips_needing_vpn_check() == ["198.51.100.2", "198.51.100.1"]


def test_answer_sets_the_flag_and_never_clears_ip_apis():
    now = datetime.now()
    db = _db(
        IpStats(ip="198.51.100.1", last_seen=now, is_proxy=False),
        IpStats(ip="198.51.100.2", last_seen=now, is_proxy=True),
    )
    db.ip_stats.set_vpn_check("198.51.100.1", True)
    db.ip_stats.set_vpn_check("198.51.100.2", False)

    flagged = _row(db, "198.51.100.1")
    assert flagged.is_proxy is True and flagged.list_on["is_proxy"] is True
    assert _row(db, "198.51.100.2").is_proxy is True
    assert db.ip_stats.get_ips_needing_vpn_check() == []


def test_vpndetection_flag_outranks_a_later_geolocation_write():
    db = _db(IpStats(ip="198.51.100.1", last_seen=datetime.now()))
    db.ip_stats.set_vpn_check("198.51.100.1", True)
    db.ip_stats.update_ip_rep_infos(
        "198.51.100.1", "DE", 1, "org", {"is_proxy": False}, is_proxy=False
    )
    row = _row(db, "198.51.100.1")
    assert row.is_proxy is True and row.list_on["is_proxy"] is True


def test_failed_lookups_stay_unchecked_and_stop_the_pass(monkeypatch):
    now = datetime.now()
    db = _db(*[IpStats(ip=f"198.51.100.{i}", last_seen=now) for i in range(1, 6)])
    asked = []

    def down(ip, key):
        asked.append(ip)
        return None

    monkeypatch.setattr(fetch_ip_rep, "fetch_vpndetection_proxy_flag", down)
    fetch_ip_rep.check_vpn_flags(
        db, SimpleNamespace(warning=lambda m: None), SimpleNamespace(vpndetection_api_key="")
    )
    # Three failures end the run; nothing is stamped, so the next run asks again.
    assert len(asked) == 3
    assert len(db.ip_stats.get_ips_needing_vpn_check()) == 5


def test_disabled_runs_no_pass(monkeypatch):
    db = _db(IpStats(ip="198.51.100.1", last_seen=datetime.now(), latitude=1, longitude=1))
    monkeypatch.setattr(fetch_ip_rep, "get_database", lambda: db)
    monkeypatch.setattr(
        fetch_ip_rep, "get_config", lambda: SimpleNamespace(
            vpndetection_enabled=False, offline_mmdb_enabled=False
        )
    )
    monkeypatch.setattr(
        fetch_ip_rep,
        "check_vpn_flags",
        lambda *a: (_ for _ in ()).throw(AssertionError("pass ran while disabled")),
    )
    fetch_ip_rep.main()
    assert _row(db, "198.51.100.1").vpn_checked is None
