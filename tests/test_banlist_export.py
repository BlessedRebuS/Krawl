from datetime import timedelta
from types import SimpleNamespace

from fastapi import FastAPI
from fastapi.testclient import TestClient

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
