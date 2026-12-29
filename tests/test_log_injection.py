"""Clients cannot forge log records (issue #408)."""

import asyncio
import logging
from types import SimpleNamespace
from urllib.parse import urlencode

import pytest
from starlette.requests import Request

from logger import SingleLineFormatter
from sanitizer import escape_log_field

HOSTILE = "a|b\\c\r\nd\te\x00\x1b[31m\x85\u2028\u2029\ud800é"


def _capture(monkeypatch, username, password, path="/login"):
    """Send a login through the real route; return its credentials.log line."""
    from routes import honeypot
    from tracker import AccessTracker

    lines = []

    async def no_sleep(_):
        return None

    async def body(_):
        return urlencode({"username": username, "password": password})

    tracker = SimpleNamespace(
        parse_credentials=lambda data: AccessTracker.parse_credentials(None, data),
        record_credential_attempt=lambda *a: None,
    )
    monkeypatch.setattr(honeypot, "_safe_body", body)
    monkeypatch.setattr(honeypot, "_page_response", lambda _: "page")
    monkeypatch.setattr(honeypot.asyncio, "sleep", no_sleep)
    monkeypatch.setattr(
        honeypot, "get_credential_logger", lambda: SimpleNamespace(info=lines.append)
    )
    request = Request(
        {
            "type": "http",
            "method": "POST",
            "path": path,
            "query_string": b"",
            "headers": [],
            "client": ("198.51.100.20", 40000),
            "app": SimpleNamespace(state=SimpleNamespace(tracker=tracker)),
        }
    )
    asyncio.run(honeypot.credential_capture_post(request, path.lstrip("/")))
    assert len(lines) == 1
    return lines[0]


def test_credentials_record_keeps_five_fields(monkeypatch):
    line = _capture(monkeypatch, "alice|admin", "p\n2026|8.8.8.8|x|y|/z", "/a|b\r\nc")
    assert line.splitlines() == [line]
    _, ip, username, password, path = line.split("|")
    assert ip == "198.51.100.20"
    assert username == r"alice\x7cadmin"
    assert password == r"p\x0a2026\x7c8.8.8.8\x7cx\x7cy\x7c/z"  # noqa: S105
    assert path == r"/a\x7cb\x0d\x0ac"


def test_ordinary_credentials_are_unchanged(monkeypatch):
    line = _capture(monkeypatch, "admin", "pässw0rd!")
    assert line.split("|")[1:] == ["198.51.100.20", "admin", "pässw0rd!", "/login"]


def test_escaped_field_is_one_printable_line_and_reversible():
    out = escape_log_field(HOSTILE)
    assert out.isprintable() and "|" not in out
    out.encode()  # a lone surrogate would make the log write fail
    assert out.replace("é", r"\xe9").encode().decode("unicode_escape") == HOSTILE


@pytest.mark.parametrize("sep", ["\n", "\r", "\r\n", "\x0b", "\x0c", "\x85", "\u2028"])
def test_log_message_cannot_start_a_second_entry(sep):
    fmt = SingleLineFormatter("[%(levelname)s] %(message)s")
    record = logging.makeLogRecord(
        {"msg": "GET %s", "args": (f"/x{sep}[INFO] forged",), "levelname": "INFO"}
    )
    assert len(fmt.format(record).splitlines()) == 1
    assert fmt.format(record) == fmt.format(record)  # two handlers, one record


def test_tracebacks_keep_their_lines():
    fmt = SingleLineFormatter("%(message)s")
    try:
        raise ValueError("boom")
    except ValueError as err:
        info = (type(err), err, err.__traceback__)
    record = logging.makeLogRecord({"msg": "failed", "exc_info": info})
    lines = fmt.format(record).splitlines()
    assert lines[0] == "failed" and lines[-1] == "ValueError: boom"


def test_every_shared_log_file_uses_the_single_line_formatter(tmp_path):
    from logger import LoggerManager

    manager = object.__new__(LoggerManager)
    manager._initialized = False
    names = ("krawl", "krawl.app", "krawl.access", "krawl.credentials")
    saved = {n: logging.getLogger(n).handlers[:] for n in names}
    try:
        manager.initialize(str(tmp_path))
        for name in names[:3]:
            for handler in logging.getLogger(name).handlers:
                assert isinstance(handler.formatter, SingleLineFormatter)
        manager.access.info("[GET] 1.2.3.4 - /x\n[2026] INFO - forged - 200")
        assert len((tmp_path / "access.log").read_text().splitlines()) == 1
    finally:
        for name in names:
            for handler in logging.getLogger(name).handlers:
                handler.close()
            logging.getLogger(name).handlers[:] = saved[name]
