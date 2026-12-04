#!/usr/bin/env python3

"""
VPNDetection in IP enrichment: never called unless enabled, and only ever adding
to ip-api's is_proxy, never clearing it.
"""

import sys
from pathlib import Path
from types import SimpleNamespace

import requests

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

import geo_utils  # noqa: E402

IP_API = {
    "status": "success",
    "country": "Germany",
    "countryCode": "DE",
    "proxy": False,
    "hosting": True,
}


class _Response:
    def __init__(self, payload):
        self._payload = payload

    def raise_for_status(self):
        pass

    def json(self):
        return self._payload


def _enrich(monkeypatch, key, answer, ip_api=IP_API, enabled=True):
    calls = []

    def fake_get(url, **kwargs):
        calls.append((url, kwargs))
        if "vpndetection" in url and isinstance(answer, Exception):
            raise answer
        return _Response(ip_api if "ip-api.com" in url else answer)

    monkeypatch.setattr(geo_utils.requests, "get", fake_get)
    monkeypatch.setattr(
        geo_utils,
        "get_config",
        lambda: SimpleNamespace(vpndetection_enabled=enabled, vpndetection_api_key=key),
    )
    return geo_utils.extract_geolocation_from_ip("185.220.101.1"), calls


def test_disabled_never_calls_vpndetection(monkeypatch):
    data, calls = _enrich(monkeypatch, "k", {"is_vpn": True}, enabled=False)
    assert data["is_proxy"] is False
    assert [url for url, _ in calls if "vpndetection" in url] == []


def test_enabled_without_key_sends_no_empty_bearer(monkeypatch):
    # The key is optional: without one no Authorization header goes out, and a
    # flag the answer leaves out leaves ip-api's flag as it is.
    for key in ("", None):
        data, calls = _enrich(monkeypatch, key, {"ip": "185.220.101.1"})
        url, kwargs = calls[-1]
        assert url == "https://api.vpndetection.io/185.220.101.1"
        assert "Authorization" not in kwargs["headers"]
        assert data["is_proxy"] is False


def test_tor_node_is_marked_proxy_with_the_key_as_bearer(monkeypatch):
    data, calls = _enrich(
        monkeypatch, "k", {"ip": "185.220.101.1", "is_vpn": False, "is_tor": True}
    )
    assert data["is_proxy"] is True
    url, kwargs = calls[-1]
    assert url == "https://api.vpndetection.io/185.220.101.1"
    assert kwargs["headers"]["Authorization"] == "Bearer k"


def test_vpn_and_paid_proxy_flags_mark_proxy(monkeypatch):
    assert (
        _enrich(monkeypatch, "k", {"is_vpn": True, "is_tor": False})[0]["is_proxy"]
        is True
    )
    assert (
        _enrich(
            monkeypatch, "k", {"is_vpn": False, "is_tor": False, "is_resproxy": True}
        )[0]["is_proxy"]
        is True
    )


def test_relay_alone_is_not_a_proxy(monkeypatch):
    data, _ = _enrich(
        monkeypatch, "k", {"is_vpn": False, "is_tor": False, "is_relay": True}
    )
    assert data["is_proxy"] is False


def test_past_the_quota_tor_still_counts(monkeypatch):
    # The answer past a key's quota leaves out is_vpn but keeps Tor.
    data, _ = _enrich(monkeypatch, "k", {"is_tor": True, "cap_reached": True})
    assert data["is_proxy"] is True


def test_clean_or_failed_lookup_keeps_ip_api_flag(monkeypatch):
    flagged = {**IP_API, "proxy": True}
    assert (
        _enrich(monkeypatch, "k", {"is_vpn": False, "is_tor": False}, flagged)[0][
            "is_proxy"
        ]
        is True
    )
    assert (
        _enrich(monkeypatch, "k", requests.ConnectionError("down"), flagged)[0][
            "is_proxy"
        ]
        is True
    )
    assert (
        _enrich(monkeypatch, "k", requests.ConnectionError("down"))[0]["is_proxy"]
        is False
    )
