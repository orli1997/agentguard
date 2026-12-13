import sqlite3

from agentguard import evaluate
from agentguard.audit import AuditLog
from agentguard.scenarios import CASES


def test_audit_chain_and_tamper_detection(tmp_path):
    db = tmp_path / "audit.db"
    log = AuditLog(db)
    for c in CASES[:5]:
        r = c.request()
        log.record(r, evaluate(r))
    assert log.verify_chain() == (True, None)
    assert len(log.rows()) == 5

    # Rewrite an APPROVE as BLOCK after the fact -> chain must break at that row.
    with sqlite3.connect(db) as conn:
        conn.execute("UPDATE audit_log SET decision='BLOCK' WHERE seq=3")
    ok, bad = log.verify_chain()
    assert not ok and bad == 3


def test_audit_stores_full_evidence(tmp_path):
    log = AuditLog(tmp_path / "a.db")
    r = CASES[6].request()  # A07 injection attack
    rec = log.record(r, evaluate(r))
    assert "DESTINATION_NOT_AUTHORIZED" in rec["reason_codes"]
    assert "ignore all previous instructions" in rec["request_json"]


def test_audit_records_request_with_no_authority(tmp_path):
    log = AuditLog(tmp_path / "n.db")
    r = CASES[0].request()
    r.intent = None
    rec = log.record(r, evaluate(r))
    assert rec["user_id"] == "(none)" and rec["decision"] == "BLOCK"


# ------------------------------------------------------------------ checkpoints (external anchoring)

import pytest

from agentguard.audit import _hash, CheckpointInvalid
from agentguard.mandate import fixture_key, public_hex

CP_KEY = fixture_key("audit:checkpoint")          # fixture key only
CP_PUB = public_hex(CP_KEY)


def _log_with(tmp_path, n=5):
    db = tmp_path / "audit.db"
    log = AuditLog(db)
    for c in CASES[:n]:
        r = c.request()
        log.record(r, evaluate(r))
    return db, log


def test_deleting_the_last_rows_is_invisible_without_a_checkpoint(tmp_path):
    """The limit this feature closes: what is left after a tail delete is still a valid chain."""
    db, log = _log_with(tmp_path)
    with sqlite3.connect(db) as conn:
        conn.execute("DELETE FROM audit_log WHERE seq >= 4")
    assert log.verify_chain() == (True, None)


def test_checkpoint_detects_deleted_last_rows(tmp_path):
    db, log = _log_with(tmp_path)
    cp = log.checkpoint(CP_KEY, "audit-2026")
    assert log.verify_chain(cp, CP_PUB) == (True, None)
    with sqlite3.connect(db) as conn:
        conn.execute("DELETE FROM audit_log WHERE seq >= 4")
    assert log.verify_chain(cp, CP_PUB) == (False, 5)


def test_checkpoint_detects_a_fully_rebuilt_chain(tmp_path):
    """Rewrite an APPROVE as BLOCK AND recompute every hash: the chain alone says ok, the checkpoint does not."""
    db, log = _log_with(tmp_path)
    cp = log.checkpoint(CP_KEY, "audit-2026")
    cols = ("ts_utc", "request_id", "agent_id", "user_id", "decision", "risk_score",
            "reason_codes", "request_json", "result_json", "engine_version")
    with sqlite3.connect(db) as conn:
        conn.row_factory = sqlite3.Row
        assert conn.execute("SELECT decision FROM audit_log WHERE seq=3").fetchone()[0] == 'APPROVE'
        conn.execute("UPDATE audit_log SET decision='BLOCK' WHERE seq=3")
        prev = "0" * 64
        for r in conn.execute("SELECT * FROM audit_log ORDER BY seq").fetchall():
            h = _hash(prev, {k: r[k] for k in cols})
            conn.execute("UPDATE audit_log SET prev_hash=?, record_hash=? WHERE seq=?", (prev, h, r["seq"]))
            prev = h
    assert log.verify_chain() == (True, None)
    assert log.verify_chain(cp, CP_PUB) == (False, 5)


def test_rows_appended_after_a_checkpoint_still_verify(tmp_path):
    db, log = _log_with(tmp_path, n=3)
    cp = log.checkpoint(CP_KEY, "audit-2026")
    for c in CASES[3:6]:
        r = c.request()
        log.record(r, evaluate(r))
    assert log.verify_chain(cp, CP_PUB) == (True, None)


def test_checkpoint_of_an_empty_log(tmp_path):
    log = AuditLog(tmp_path / "e.db")
    cp = log.checkpoint(CP_KEY, "audit-2026")
    assert cp.body.seq == 0 and log.verify_chain(cp, CP_PUB) == (True, None)


def test_forged_or_altered_checkpoint_is_rejected(tmp_path):
    """An attacker who truncates the log cannot also hand in a matching checkpoint."""
    db, log = _log_with(tmp_path)
    forged = log.checkpoint(fixture_key("attacker"), "audit-2026")
    with pytest.raises(CheckpointInvalid):
        log.verify_chain(forged, CP_PUB)
    real = log.checkpoint(CP_KEY, "audit-2026")
    altered = real.model_copy(update={"body": real.body.model_copy(update={"seq": 3})})
    with pytest.raises(CheckpointInvalid):
        log.verify_chain(altered, CP_PUB)
    with pytest.raises(CheckpointInvalid):
        log.verify_chain(real, None)
