import asyncio
from datetime import timedelta
from ipaddress import AddressValueError, ip_address, ip_network
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from ip_utils import build_cdn_matcher
from routes.api import export_ips
from routes.banlist import public_banlist_handler


class _FakeIPStats:
    def __init__(self):
        self.export_calls = []
        self.timedout_calls = []

    def get_ips_for_export(self, categories, max_last_seen_age=None):
        self.export_calls.append((categories, max_last_seen_age))
        return {"8.8.8.8"}

    def get_timedout_ips(self, ban_duration_seconds):
        self.timedout_calls.append(ban_duration_seconds)
        return {"1.1.1.1"}


def _config():
    return SimpleNamespace(
        banlist_export_path="/banlist",
        ban_duration_seconds=3600,
        get_server_ip=lambda: "127.0.0.1",
    )


def _client(handler, monkeypatch=None):
    app = FastAPI()
    config = _config()
    ip_stats = _FakeIPStats()
    db = SimpleNamespace(ip_stats=ip_stats)

    app.state.config = config
    app.state.tracker = SimpleNamespace(db=db)

    if handler is export_ips:
        if monkeypatch is not None:
            monkeypatch.setattr("routes.api.get_db", lambda: db)
        app.add_api_route("/export", handler, methods=["GET"])
    else:
        app.add_api_route("/banlist", handler, methods=["GET"])

    return TestClient(app), ip_stats


def test_export_ips_passes_max_last_seen_age(monkeypatch):
    client, ip_stats = _client(export_ips, monkeypatch)

    response = client.get("/export?categories=attacker&max_last_seen_age=30d")

    assert response.status_code == 200
    assert ip_stats.export_calls == [(["attacker"], timedelta(days=30))]


def test_public_banlist_passes_max_last_seen_age():
    client, ip_stats = _client(public_banlist_handler)

    response = client.get("/banlist?categories=attacker&max_last_seen_age=30d")

    assert response.status_code == 200
    assert ip_stats.export_calls == [(["attacker"], timedelta(days=30))]


def test_export_ips_rejects_invalid_max_last_seen_age(monkeypatch):
    client, ip_stats = _client(export_ips, monkeypatch)

    response = client.get("/export?categories=attacker&max_last_seen_age=invalid")

    assert response.status_code == 400
    assert ip_stats.export_calls == []


def test_export_ips_rejects_overflowing_max_last_seen_age(monkeypatch):
    client, ip_stats = _client(export_ips, monkeypatch)

    response = client.get("/export?categories=attacker&max_last_seen_age=99999999y")

    assert response.status_code == 400
    assert ip_stats.export_calls == []


def test_public_banlist_rejects_invalid_max_last_seen_age():
    client, ip_stats = _client(public_banlist_handler)

    response = client.get("/banlist?categories=attacker&max_last_seen_age=invalid")

    assert response.status_code == 400
    assert ip_stats.export_calls == []


def test_timed_out_ips_are_not_filtered_by_max_last_seen_age(monkeypatch):
    client, ip_stats = _client(export_ips, monkeypatch)

    response = client.get("/export?categories=attacker,timed_out&max_last_seen_age=30d")

    assert response.status_code == 200
    assert ip_stats.export_calls == [(["attacker"], timedelta(days=30))]
    assert ip_stats.timedout_calls == [3600]
    assert "8.8.8.8" in response.text
    assert "1.1.1.1" in response.text


@pytest.mark.parametrize("path", ["/export", "/banlist"])
@pytest.mark.parametrize(
    ("query", "expected"),
    [
        ("", timedelta(days=30)),
        ("&max_last_seen_age=", timedelta(days=30)),
        ("&max_last_seen_age=0", None),
        ("&max_last_seen_age=7d", timedelta(days=7)),
    ],
)
def test_exports_default_to_30_days_and_0_is_all_time(
    monkeypatch, path, query, expected
):
    handler = export_ips if path == "/export" else public_banlist_handler
    client, ip_stats = _client(handler, monkeypatch)

    response = client.get(f"{path}?categories=attacker{query}")

    assert response.status_code == 200
    assert ip_stats.export_calls == [(["attacker"], expected)]


@pytest.mark.parametrize("path", ["/export", "/banlist"])
def test_filtering_runs_off_the_event_loop(monkeypatch, path):
    on_loop = []

    def spy(ip, server_ip=None):
        try:
            asyncio.get_running_loop()
            on_loop.append(True)
        except RuntimeError:
            on_loop.append(False)
        return True

    monkeypatch.setattr("firewall.is_valid_public_ip", spy)
    handler = export_ips if path == "/export" else public_banlist_handler
    client, _ = _client(handler, monkeypatch)

    assert client.get(f"{path}?categories=attacker").text == "8.8.8.8"
    assert on_loop == [False]


def test_export_excludes_cdn_ips(monkeypatch):
    monkeypatch.setattr(
        "firewall.get_cdn_networks", lambda providers: (ip_network("8.8.8.0/24"),)
    )
    client, _ = _client(export_ips, monkeypatch)

    response = client.get("/export?categories=attacker,timed_out&exclude_cdn=google")

    assert response.text == "1.1.1.1"


def test_cdn_matcher_agrees_with_linear_scan():
    networks = [
        ip_network(n)
        for n in (
            "0.0.0.0/30",
            "10.0.0.0/8",
            "10.1.0.0/16",  # nested
            "192.0.2.0/25",
            "192.0.2.128/25",  # adjacent
            "203.0.113.7/32",
            "255.255.255.0/24",
            "2001:db8::/32",
            "2001:db8:1::/48",
            "2606:4700::/32",
        )
    ]
    matches = build_cdn_matcher(networks)

    ips = {ip_address("8.8.8.8"), ip_address("::1"), ip_address("::a00:1")}
    for net in networks:
        for edge in (net.network_address, net.broadcast_address):
            ips.add(edge)
            for delta in (-1, 1):
                try:
                    ips.add(edge + delta)
                except AddressValueError:
                    pass  # past the end of the address space

    for ip in ips:
        assert matches(str(ip)) == any(ip in net for net in networks), ip

    assert not matches("not-an-ip")
    assert not matches("")
    assert not build_cdn_matcher(())("10.0.0.1")
