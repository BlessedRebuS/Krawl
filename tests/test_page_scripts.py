"""The operator's JavaScript runs on deception pages, a visitor's never (#393)."""

import re

import pytest

from config import get_config
from page_scripts import with_scripts

ECHO = "script-src 'none'"


@pytest.fixture(autouse=True)
def default_js():
    get_config().deception_custom_js = ""


@pytest.fixture
def db(tmp_path, monkeypatch):
    """A fresh database, whichever way the code under test reaches it."""
    from database import DatabaseManager
    from routes import api

    monkeypatch.setattr(DatabaseManager, "_instance", None)
    database = DatabaseManager()
    database.initialize(str(tmp_path / "krawl.db"))
    monkeypatch.setattr(api, "get_db", lambda: database)
    yield database
    database.close_session()
    database.engine.dispose()


def _csp(headers):
    return headers["Content-Security-Policy"]


def test_ai_page_runs_only_the_operators_snippet():
    page = "<!DOCTYPE html>\n<p>x</p><script>visitor()</script>"
    content, headers = with_scripts(page, "text/html", custom_js="mine()")
    nonce = re.search(r"'nonce-([\w-]{20,})'", _csp(headers))[1]
    assert content == page.replace(
        "<!DOCTYPE html>", f'<!DOCTYPE html><script nonce="{nonce}">mine()</script>'
    )
    assert "'unsafe-inline'" not in _csp(headers)
    again = _csp(with_scripts(page, "text/html", custom_js="mine()")[1])
    assert nonce not in again  # a new nonce for each response


def test_snippet_goes_before_anything_the_page_can_say():
    """An unclosed tag placed first would swallow the snippet and its nonce."""
    content, _ = with_scripts("<img title='", "text/html", custom_js="mine()")
    assert content.startswith('<script nonce="')


def test_pages_that_run_scripts_cannot_reach_the_dashboard():
    for allow, js in ((True, ""), (True, "a()"), (False, "a()")):
        policy = _csp(with_scripts("<p>", "text/html", allow, js)[1])
        assert "sandbox allow-scripts" in policy
        assert "allow-same-origin" not in policy


def test_uploaded_page_keeps_its_own_scripts():
    page = "<script src='/app.js'></script>"
    content, headers = with_scripts(page, "text/html", allow_scripts=True)
    assert content == page and "script-src" not in _csp(headers)


@pytest.mark.parametrize("content_type", ["application/json", "application/xml"])
def test_only_html_gets_the_snippet(content_type):
    get_config().deception_custom_js = "site()"
    assert with_scripts("{}", content_type, custom_js="a()") == (
        "{}",
        {"Content-Security-Policy": ECHO},
    )


def test_page_snippet_replaces_the_default():
    get_config().deception_custom_js = "site()"
    assert ">site()</script>" in with_scripts("<p>", "text/html")[0]
    own = with_scripts("<p>", "text/html", custom_js="own()")[0]
    assert ">own()</script>" in own and "site()" not in own


def test_snippet_cannot_close_its_own_tag():
    js = "x='</script><!--<SCRIPT></SCRIPT>'"
    content, _ = with_scripts("<p>", "text/html", custom_js=js)
    assert len(re.findall(r"</script", content, re.I)) == 1 and "<!--" not in content


def test_who_wrote_the_page_decides(db):
    import generative_ai as ai

    ai.save_generated_page_to_db("/mine", "<p>1", allow_scripts=True)
    ai.save_generated_page_to_db("/ai", "<p>2")
    assert ai.get_generated_page_from_db("/mine") == ("<p>1", True, "")
    assert ai.get_generated_page_from_db("/ai") == ("<p>2", False, "")

    assert db.generated_pages.set_scripts("/mine", "a()", True)
    assert ai.get_generated_page_from_db("/mine").custom_js == "a()"
    # AI output saved over a trusted page must not inherit the trust.
    ai.save_generated_page_to_db("/mine", "<p>3")
    assert ai.get_generated_page_from_db("/mine") == ("<p>3", False, "a()")
    assert db.generated_pages.set_scripts("/missing", "a()", True) is False
    assert db.generated_pages.get_scripts("/missing") is None


def _client(auth=True):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from routes import api

    app = FastAPI()
    app.include_router(api.router)
    app.add_exception_handler(api.Unauthorized, api_unauthorized)
    if auth:
        app.dependency_overrides[api.require_auth] = lambda: None
    return TestClient(app)


async def api_unauthorized(*_):
    from fastapi.responses import JSONResponse

    return JSONResponse({}, status_code=401)


def test_endpoints_need_a_session_and_uploads_are_trusted(db):
    import generative_ai as ai

    url = "/api/generated-page-scripts"
    anonymous = _client(auth=False)
    assert anonymous.get(url, params={"path": "/a"}).status_code == 401
    assert anonymous.post(url, json={"path": "/a"}).status_code == 401

    client = _client()
    ai.save_generated_page_to_db("/a", "<p>ai")
    assert client.get(url, params={"path": "/a"}).json() == {
        "custom_js": "",
        "allow_scripts": False,
    }
    assert (
        client.post(url, json={"path": "/a", "custom_js": " x() "}).status_code == 200
    )
    assert ai.get_generated_page_from_db("/a") == ("<p>ai", False, "x()")
    assert client.post(url, json={"path": "/nope"}).status_code == 404
    long = {"path": "/a", "custom_js": "x" * 100_001}
    assert client.post(url, json=long).status_code == 400

    body = {"path": "/a", "content": "<p>me"}
    assert client.post("/api/upload-generated-page", json=body).status_code == 200
    assert ai.get_generated_page_from_db("/a").allow_scripts is True
    ai.save_generated_page_to_db("/a", "<p>ai")
    bulk = {"pages": {"/a": "<p>me", "/b": "<p>me"}}
    assert client.post("/api/upload-generated-pages-bulk", json=bulk).status_code == 200
    for path in ("/a", "/b"):
        assert ai.get_generated_page_from_db(path).allow_scripts is True


def test_older_databases_get_the_columns(tmp_path):
    from sqlalchemy import create_engine, text

    from migrations.runner import COLUMNS

    engine = create_engine(f"sqlite:///{tmp_path / 'old.db'}")
    with engine.begin() as conn:
        conn.execute(text("CREATE TABLE generated_pages (path TEXT PRIMARY KEY)"))
        conn.execute(text("INSERT INTO generated_pages VALUES ('/old')"))
        for table, column, kind in COLUMNS:
            if table == "generated_pages":
                conn.execute(text(f"ALTER TABLE {table} ADD COLUMN {column} {kind}"))
        row = conn.execute(text("SELECT * FROM generated_pages")).one()
    assert row.path == "/old" and not row.allow_scripts and row.custom_js is None
