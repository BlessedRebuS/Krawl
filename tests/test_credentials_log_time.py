"""credentials.log marks its times with Z, so they have to be in UTC."""

import asyncio
import time
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from starlette.requests import Request

from routes import honeypot


@pytest.fixture
def tokyo(monkeypatch):
    with monkeypatch.context() as patch:
        patch.setenv("TZ", "Asia/Tokyo")
        time.tzset()
        yield
    time.tzset()


@pytest.mark.skipif(not hasattr(time, "tzset"), reason="needs time.tzset")
def test_credentials_are_logged_in_utc(tokyo, monkeypatch):
    lines = []
    tracker = SimpleNamespace(
        parse_credentials=lambda post_data: ("root", "example"),
        record_credential_attempt=lambda *args: None,
    )
    monkeypatch.setattr(
        honeypot, "get_credential_logger", lambda: SimpleNamespace(info=lines.append)
    )
    monkeypatch.setattr(honeypot, "_page_response", lambda request: "page")
    monkeypatch.setattr(honeypot.asyncio, "sleep", AsyncMock())
    request = Request(
        {
            "type": "http",
            "method": "POST",
            "path": "/login",
            "query_string": b"",
            "headers": [],
            "client": ("203.0.113.7", 1234),
            "app": SimpleNamespace(state=SimpleNamespace(tracker=tracker)),
        },
        receive=AsyncMock(
            return_value={"type": "http.request", "body": b"username=root&password=x"}
        ),
    )

    asyncio.run(honeypot.credential_capture_post(request, "login"))

    logged = datetime.strptime(lines[0].split("|")[0], "%Y-%m-%dT%H:%M:%SZ")
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    assert abs(now - logged) < timedelta(minutes=1)
