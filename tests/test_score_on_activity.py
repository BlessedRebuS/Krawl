"""IPs are re-scored after new activity, once they go quiet."""

from datetime import datetime, timedelta

import pytest

from database import get_database, initialize_database
from models import AccessLog, IpStats
from tasks import analyze_ips

IP = "198.51.100.7"


@pytest.fixture
def db(tmp_path):
    initialize_database(str(tmp_path / "activity.db"))
    yield get_database()
    get_database().close_session()


def _add(db, ip=IP, seen=0, analysed=None, first_seen=3600, **fields):
    """Times are seconds ago."""
    now = datetime.now()
    db.session.add(
        IpStats(
            ip=ip,
            total_requests=1,
            first_seen=now - timedelta(seconds=first_seen),
            last_seen=now - timedelta(seconds=seen),
            last_analysis=(
                None if analysed is None else now - timedelta(seconds=analysed)
            ),
            **fields,
        )
    )
    db.session.commit()
    db.close_session()


def _row(db, ip=IP) -> IpStats:
    db.close_session()
    return db.session.get(IpStats, ip)


def test_harmless_request_flags_a_scored_ip(db):
    _add(db, seen=7200, analysed=7000, need_reevaluation=False)
    db.persist_access(ip=IP, path="/about", user_agent="Mozilla/5.0")
    assert _row(db).need_reevaluation is True


@pytest.mark.parametrize(
    ("fields", "due"),
    [
        ({"seen": 90, "analysed": 300}, True),
        ({"seen": 5, "analysed": 300}, False),
        ({"seen": 5, "analysed": 700}, True),
        ({"seen": 5, "analysed": 86400 * 14}, True),
        ({"seen": 5, "first_seen": 20}, False),
        ({"seen": 90, "first_seen": 100}, True),
        ({"seen": 5, "first_seen": 700}, True),
        ({"seen": 90, "analysed": 300, "manual_category": True}, False),
    ],
    ids=[
        "quiet",
        "active",
        "active-too-long",
        "returning",
        "new-active",
        "new-quiet",
        "new-active-too-long",
        "manual",
    ],
)
def test_ip_is_due_once_quiet(db, fields, due):
    _add(db, need_reevaluation=True, **fields)
    assert db.ip_stats.get_ips_needing_reevaluation() == ([IP] if due else [])


def test_idle_scored_ip_is_never_due(db):
    _add(db, seen=86400 * 15, analysed=86400 * 14, need_reevaluation=False)
    assert db.ip_stats.get_ips_needing_reevaluation() == []
    assert db.ip_stats.count_ips_needing_reevaluation() == 0


def test_count_includes_ips_still_active(db):
    _add(db, seen=5, analysed=300, need_reevaluation=True)
    _add(db, ip="198.51.100.8", seen=90)
    _add(db, ip="198.51.100.9", seen=90, manual_category=True)
    assert db.ip_stats.count_ips_needing_reevaluation() == 2


@pytest.mark.parametrize("seen", [5, 90])
@pytest.mark.parametrize("has_logs", [True, False])
def test_scoring_keeps_the_flag_while_active(db, seen, has_logs):
    _add(db, seen=seen, analysed=700, need_reevaluation=True)
    if has_logs:
        db.session.add(AccessLog(ip=IP, path="/a", timestamp=datetime.now()))
        db.session.commit()
    analyze_ips.main()
    row = _row(db)
    assert datetime.now() - row.last_analysis < timedelta(seconds=30)
    assert row.need_reevaluation is (seen < 60)


def test_later_requests_change_the_category(db):
    _add(db, seen=90)
    old = datetime.now() - timedelta(seconds=90)
    db.session.add(AccessLog(ip=IP, path="/a", user_agent="one", timestamp=old))
    db.session.commit()
    analyze_ips.main()
    assert _row(db).category == "good_crawler"

    db.persist_access(ip=IP, path="/b", user_agent="two")
    _row(db).last_seen = old
    db.session.commit()
    analyze_ips.main()
    assert _row(db).category == "bad_crawler"
