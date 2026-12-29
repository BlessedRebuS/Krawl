"""server.trusted_proxies decides whose proxy headers count; empty keeps the old rule."""

import asyncio
import textwrap
import time
from types import SimpleNamespace

import pytest
from starlette.requests import Request

import auth_store
import config as config_module
from dependencies import get_client_ip_from_scope
from routes import api

HEADERS = ["CF-Connecting-IP", "X-Forwarded-For", "X-Real-IP"]


def _client(monkeypatch, peer, headers, trusted, proxy_headers=HEADERS):
    config = config_module.Config(
        proxy_headers=proxy_headers, trusted_proxies=list(trusted)
    )
    monkeypatch.setattr(config_module, "_config_instance", config)
    raw = [(k.lower().encode(), v.encode()) for k, v in headers]
    return get_client_ip_from_scope({"client": (peer, 1), "headers": raw})


@pytest.mark.parametrize(
    "peer, headers, expected",
    [
        ("9.9.9.9", [("X-Forwarded-For", "8.8.8.8, 7.7.7.7")], "8.8.8.8"),
        (
            "9.9.9.9",
            [("X-Real-IP", "7.7.7.7"), ("CF-Connecting-IP", "8.8.8.8")],
            "8.8.8.8",
        ),
        ("9.9.9.9", [], "9.9.9.9"),
        ("9.9.9.9", [("X-Forwarded-For", "")], "9.9.9.9"),
    ],
)
def test_without_the_setting_nothing_changes(monkeypatch, peer, headers, expected):
    assert _client(monkeypatch, peer, headers, []) == expected


@pytest.mark.parametrize(
    "peer, headers, expected",
    [
        # a direct visitor cannot choose its IP
        ("9.9.9.9", [("X-Forwarded-For", "8.8.8.8")], "9.9.9.9"),
        ("9.9.9.9", [("CF-Connecting-IP", "8.8.8.8")], "9.9.9.9"),
        # behind the proxy: the entry it appended, not the forged one before it
        ("10.0.0.5", [("X-Forwarded-For", "8.8.8.8, 9.9.9.9")], "9.9.9.9"),
        ("10.0.0.5", [("X-Forwarded-For", "8.8.8.8, 9.9.9.9, 10.0.0.6")], "9.9.9.9"),
        # some proxies append a second header line instead
        (
            "10.0.0.5",
            [("X-Forwarded-For", "8.8.8.8"), ("X-Forwarded-For", "9.9.9.9")],
            "9.9.9.9",
        ),
        ("::ffff:10.0.0.5", [("X-Forwarded-For", "9.9.9.9")], "9.9.9.9"),
        ("10.0.0.5", [("X-Real-IP", "2001:db8::9")], "2001:db8::9"),
        # all hops trusted: the request started inside
        ("10.0.0.5", [("X-Forwarded-For", "10.0.0.7, 10.0.0.6")], "10.0.0.7"),
        # not an address: next header, then the peer
        (
            "10.0.0.5",
            [("X-Forwarded-For", "unknown"), ("X-Real-IP", "9.9.9.9")],
            "9.9.9.9",
        ),
        ("10.0.0.5", [("X-Forwarded-For", "9.9.9.9%<script>")], "10.0.0.5"),
        ("10.0.0.5", [], "10.0.0.5"),
    ],
)
def test_headers_count_only_from_trusted_proxies(monkeypatch, peer, headers, expected):
    assert _client(monkeypatch, peer, headers, ["10.0.0.0/8"]) == expected


@pytest.mark.parametrize("forged", ["8.8.8.8", "8.8.8.8:1234"])
def test_uvicorn_cannot_replace_the_peer_first(monkeypatch, forged):
    # nginx on the same host sets X-Real-IP and passes a forged X-Forwarded-For on.
    # For loopback peers uvicorn puts that header in scope["client"] by itself.
    from uvicorn.middleware.proxy_headers import ProxyHeadersMiddleware

    from app import keep_real_peer

    monkeypatch.setattr(
        ProxyHeadersMiddleware, "__call__", ProxyHeadersMiddleware.__call__
    )
    config = config_module.Config(
        proxy_headers=["X-Real-IP"], trusted_proxies=["127.0.0.1"]
    )
    monkeypatch.setattr(config_module, "_config_instance", config)
    keep_real_peer()
    seen = []

    async def app(scope, receive, send):
        seen.append((scope["client"][0], get_client_ip_from_scope(scope)))

    headers = [(b"x-forwarded-for", forged.encode()), (b"x-real-ip", b"9.9.9.9")]
    scope = {"type": "http", "client": ("127.0.0.1", 5), "headers": headers}
    asyncio.run(ProxyHeadersMiddleware(app, "127.0.0.1")(scope, None, None))
    assert seen == [("8.8.8.8", "9.9.9.9")]


def test_env_and_yaml_set_the_list(tmp_path, monkeypatch):
    path = tmp_path / "config.yaml"
    path.write_text(textwrap.dedent("""
            server:
              trusted_proxies: ["10.0.0.0/8"]
        """))
    monkeypatch.setenv("CONFIG_LOCATION", str(path))
    config = config_module.Config.from_yaml()
    assert config.trusted_proxies == ["10.0.0.0/8"]
    monkeypatch.setenv("KRAWL_TRUSTED_PROXIES", "192.0.2.1, 2001:db8::/32")
    config_module.override_config_from_env(config)
    assert config.trusted_proxies == ["192.0.2.1", "2001:db8::/32"]
    monkeypatch.setenv("KRAWL_TRUSTED_PROXIES", "my-proxy")
    with pytest.raises(SystemExit):
        config_module.override_config_from_env(config)


@pytest.mark.parametrize("value", ["", "null", "[]"])
def test_an_empty_yaml_value_means_not_set(tmp_path, monkeypatch, value):
    path = tmp_path / "config.yaml"
    path.write_text(f"server:\n  trusted_proxies: {value}\n")
    monkeypatch.setenv("CONFIG_LOCATION", str(path))
    assert config_module.Config.from_yaml().trusted_proxies == []


def _login(ip, password):
    app = SimpleNamespace(
        state=SimpleNamespace(config=SimpleNamespace(dashboard_password="right"))
    )
    scope = {
        "type": "http",
        "method": "POST",
        "path": "/x/api/auth",
        "headers": [],
        "client": (ip, 1),
        "app": app,
    }
    return api.authenticate(Request(scope), api.AuthRequest(password=password))


@pytest.fixture
def fresh_auth(monkeypatch):
    monkeypatch.setattr(config_module, "_config_instance", config_module.Config())
    monkeypatch.setattr(auth_store, "_sessions", {})
    monkeypatch.setattr(auth_store, "_attempts", {})
    monkeypatch.setattr(auth_store, "_failures", (0, 0.0))


def test_guessing_from_many_ips_is_slowed_but_never_locks_the_admin_out(
    monkeypatch, fresh_auth
):
    waits = []

    async def sleep(seconds):
        waits.append(seconds)

    monkeypatch.setattr(api.asyncio, "sleep", sleep)
    for n in range(20):
        assert asyncio.run(_login(f"203.0.113.{n}", "wrong")).status_code == 401
    assert waits == []
    for n in range(100, 140):
        asyncio.run(_login(f"203.0.113.{n}", "wrong"))
    assert max(waits) == api._AUTH_MAX_DELAY
    assert asyncio.run(_login("198.51.100.1", "right")).status_code == 200

    # the count ends with its window
    count, _ = auth_store._failures
    monkeypatch.setattr(auth_store, "_failures", (count, time.time() - 1))
    waits.clear()
    asyncio.run(_login("198.51.100.1", "right"))
    assert waits == []


def test_parallel_guesses_from_one_ip_still_meet_the_lockout(monkeypatch, fresh_auth):
    monkeypatch.setattr(api, "_AUTH_MAX_DELAY", 0.02)
    monkeypatch.setattr(auth_store, "_failures", (100, time.time() + 60))

    async def burst():
        return await asyncio.gather(
            *(_login("203.0.113.9", "wrong") for _ in range(30))
        )

    codes = [r.status_code for r in asyncio.run(burst())]
    assert codes.count(401) == api._AUTH_MAX_ATTEMPTS - 1
    assert codes.count(429) == 30 - codes.count(401)
