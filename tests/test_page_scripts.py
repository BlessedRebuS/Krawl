"""A page's scripts run only when the operator supplied the page."""

import pytest

from page_scripts import script_policy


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


def test_operator_pages_run_scripts_away_from_the_dashboard():
    policy = script_policy(True)["Content-Security-Policy"]
    assert "sandbox allow-scripts" in policy and "allow-same-origin" not in policy
    assert "script-src" not in policy
    assert script_policy(False) == {"Content-Security-Policy": "script-src 'none'"}


def test_ai_output_never_inherits_trust(db):
    import generative_ai as ai

    ai.save_generated_page_to_db("/mine", "<p>1", allow_scripts=True)
    ai.save_generated_page_to_db("/ai", "<p>2")
    assert ai.get_generated_page_from_db("/mine") == ("<p>1", True)
    assert ai.get_generated_page_from_db("/ai") == ("<p>2", False)
    ai.save_generated_page_to_db("/mine", "<p>3")
    assert ai.get_generated_page_from_db("/mine") == ("<p>3", False)


def test_uploaded_pages_keep_their_scripts(db):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    import generative_ai as ai
    from routes import api

    app = FastAPI()
    app.include_router(api.router)
    app.dependency_overrides[api.require_auth] = lambda: None
    client = TestClient(app)

    for path in ("/a", "/b"):
        ai.save_generated_page_to_db(path, "<p>ai")
    single = {"path": "/a", "content": "<p>me"}
    bulk = {"pages": {"/b": "<p>me", "/c": "<p>me"}}
    assert client.post("/api/upload-generated-page", json=single).status_code == 200
    assert client.post("/api/upload-generated-pages-bulk", json=bulk).status_code == 200
    for path in ("/a", "/b", "/c"):
        assert ai.get_generated_page_from_db(path) == ("<p>me", True)


def test_older_databases_get_the_column(tmp_path):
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
    assert not row.allow_scripts
