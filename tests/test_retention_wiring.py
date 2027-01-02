from datetime import datetime, timedelta

from config import get_config
from database import get_database, initialize_database
from models import AccessLog
from tasks import db_retention


def test_db_retention_uses_non_suspicious_window(tmp_path, monkeypatch):
    initialize_database(str(tmp_path / "wiring.db"))
    db = get_database()
    monkeypatch.setattr(get_config(), "retention_non_suspicious", timedelta(days=7))
    now = datetime.now()
    db.session.add_all(
        [
            AccessLog(ip="198.51.100.1", path="/old", timestamp=now - timedelta(days=8)),
            AccessLog(ip="198.51.100.1", path="/new", timestamp=now - timedelta(days=6)),
        ]
    )
    db.session.commit()
    db.close_session()

    db_retention.main()

    assert [p for (p,) in db.session.query(AccessLog.path).all()] == ["/new"]
