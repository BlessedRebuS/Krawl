"""Uploads that all differ cannot grow payload_clusters without bound."""

import random
from datetime import datetime

import pytest

import database.payloads as payloads
from database import get_database, initialize_database
from models import AccessLog, CapturedPayload, PayloadCluster
from tasks import hash_payloads
from tlsh_utils import tlsh_available, tlsh_hash

pytestmark = pytest.mark.skipif(not tlsh_available(), reason="py-tlsh not installed")
NOW = datetime(2026, 1, 1)


def _digest(seed: int) -> str:
    return tlsh_hash(random.Random(seed).randbytes(600))


@pytest.fixture
def db(tmp_path, monkeypatch):
    initialize_database(str(tmp_path / "clusters.db"))
    monkeypatch.setattr(payloads, "MAX_CLUSTERS", 3)
    monkeypatch.setattr(hash_payloads, "MAX_CLUSTERS", 3)
    return get_database()


def _assign(db, seed):
    return db.payloads.assign_cluster(_digest(seed), NOW, threshold=10)


def test_no_new_cluster_past_the_ceiling_but_existing_ones_still_match(db):
    first = [_assign(db, seed) for seed in range(3)]
    assert None not in first and len(set(first)) == 3
    assert _assign(db, 99) is None
    assert _assign(db, 1) == first[1]
    assert db.session.query(PayloadCluster).count() == 3

    # retention removed one: room again
    db.session.query(PayloadCluster).filter(PayloadCluster.id == first[0]).delete()
    db.session.commit()
    assert _assign(db, 99) is not None


def test_unclustered_files_do_not_starve_the_hash_batch(db, monkeypatch):
    for seed in range(3):
        _assign(db, seed)

    class Config:
        tasks_hash_files_batch = 2

    monkeypatch.setattr(hash_payloads, "get_config", lambda: Config)
    session = db.session
    for n in range(6):
        body = "".join(random.Random(100 + n).choices("abcdefghij <>/;$", k=600))
        raw = (
            "POST /up HTTP/1.1\r\nContent-Type: multipart/form-data; boundary=b\r\n"
            f"\r\n--b\r\nContent-Disposition: form-data; name=f; filename=f{n}.txt"
            f"\r\n\r\n{body}\r\n--b--\r\n"
        )
        log = AccessLog(ip="203.0.113.7", path="/up", timestamp=NOW, raw_request=raw)
        session.add(log)
        session.flush()
        session.add(
            CapturedPayload(
                access_log_id=log.id, ip="203.0.113.7", filename=f"f{n}.txt", size=600
            )
        )
    session.commit()
    for _ in range(3):
        hash_payloads._hash_files(db, 1, db.payloads.cluster_reps())
    rows = db.session.query(CapturedPayload).all()
    assert [row.filename for row in rows if row.tlsh_hash is None] == []
    assert db.session.query(PayloadCluster).count() == 3
