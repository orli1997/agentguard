"""Append-only audit log in SQLite with a hash chain.

Each record stores the hash of the previous record, so editing or deleting a
row in the middle breaks verify_chain(). The chain alone cannot see two things:
deleting the *last* rows (what is left is still a valid chain), and rewriting
the whole chain with recomputed hashes. Checkpoints close both: checkpoint()
signs the current head (seq + record_hash); store it where the DB's writers
cannot write (WORM storage, another host, a periodic on-chain commitment), and
pass it to verify_chain(). Rows written after the last checkpoint are still
exposed, so the checkpoint interval bounds what an attacker can erase.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import datetime, timezone
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator, Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from pydantic import BaseModel, Field

from .mandate import canonical
from .models import EvaluationRequest, EvaluationResult

GENESIS = "0" * 64


class Checkpoint(BaseModel):
    """The audit log's head at one moment. `kind` keeps these signed bytes distinct from mandates."""
    kind: str = Field(default="audit_checkpoint", pattern="^audit_checkpoint$")
    seq: int = Field(ge=0)            # 0 = empty log
    record_hash: str
    created_at: datetime


class SignedCheckpoint(BaseModel):
    body: Checkpoint
    key_id: str
    signature: str


class CheckpointInvalid(ValueError):
    """The checkpoint itself is forged or altered (a different event from a broken chain)."""

_SCHEMA = """
CREATE TABLE IF NOT EXISTS audit_log (
    seq            INTEGER PRIMARY KEY AUTOINCREMENT,
    ts_utc         TEXT NOT NULL,
    request_id     TEXT NOT NULL,
    agent_id       TEXT NOT NULL,
    user_id        TEXT NOT NULL,
    decision       TEXT NOT NULL,
    risk_score     INTEGER NOT NULL,
    reason_codes   TEXT NOT NULL,
    request_json   TEXT NOT NULL,
    result_json    TEXT NOT NULL,
    engine_version TEXT NOT NULL,
    prev_hash      TEXT NOT NULL,
    record_hash    TEXT NOT NULL
);
"""


def _canonical(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str)


def _hash(prev_hash: str, payload: dict) -> str:
    return hashlib.sha256((prev_hash + _canonical(payload)).encode()).hexdigest()


class AuditLog:
    def __init__(self, path: str | Path = "agentguard_audit.db"):
        self.path = str(path)
        with self._conn() as c:
            c.executescript(_SCHEMA)

    @contextmanager
    def _conn(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.path, isolation_level=None)  # explicit transactions
        conn.row_factory = sqlite3.Row
        try:
            yield conn
        finally:
            conn.close()

    def record(self, req: EvaluationRequest, res: EvaluationResult) -> dict:
        with self._conn() as c:
            c.execute("BEGIN IMMEDIATE")  # serialise writers so the chain stays linear
            try:
                h, prev, payload = self._append(c, req, res)
                c.execute("COMMIT")
            except Exception:
                c.execute("ROLLBACK")
                raise
        return {**payload, "prev_hash": prev, "record_hash": h}

    @staticmethod
    def _append(c, req, res):
        row = c.execute("SELECT record_hash FROM audit_log ORDER BY seq DESC LIMIT 1").fetchone()
        prev = row["record_hash"] if row else GENESIS
        payload = {
            "ts_utc": datetime.now(timezone.utc).isoformat(),
            "request_id": req.request_id,
            "agent_id": req.action.agent_id,
            # Principal: from the signed mandate when there is one (the unsigned intent may be forged).
            "user_id": (req.mandate.body.principal if req.mandate
                        else req.intent.user_id if req.intent else "(none)"),
            "decision": res.decision.value,
            "risk_score": res.risk_score,
            "reason_codes": _canonical(res.reason_codes),
            "request_json": _canonical(req.model_dump(mode="json")),
            "result_json": _canonical(res.model_dump(mode="json")),
            "engine_version": res.engine_version,
        }
        h = _hash(prev, payload)
        c.execute(
            f"INSERT INTO audit_log ({', '.join(payload)}, prev_hash, record_hash) "
            f"VALUES ({', '.join('?' * len(payload))}, ?, ?)",
            (*payload.values(), prev, h),
        )
        return h, prev, payload

    def rows(self, limit: int = 200) -> list[dict]:
        with self._conn() as c:
            return [dict(r) for r in c.execute(
                "SELECT * FROM audit_log ORDER BY seq DESC LIMIT ?", (limit,))]

    def checkpoint(self, key: Ed25519PrivateKey, key_id: str) -> SignedCheckpoint:
        """Sign the current head. Keep the result outside this database."""
        with self._conn() as c:
            row = c.execute("SELECT seq, record_hash FROM audit_log ORDER BY seq DESC LIMIT 1").fetchone()
        body = Checkpoint(seq=row["seq"] if row else 0, record_hash=row["record_hash"] if row else GENESIS,
                          created_at=datetime.now(timezone.utc))
        return SignedCheckpoint(body=body, key_id=key_id, signature=key.sign(canonical(body)).hex())

    def verify_chain(self, checkpoint: Optional[SignedCheckpoint] = None,
                     public_key_hex: Optional[str] = None) -> tuple[bool, int | None]:
        """Returns (ok, first_bad_seq).

        With a checkpoint, the row at checkpoint.seq must still exist with the same hash:
        a truncated or rebuilt chain fails at that seq. Raises CheckpointInvalid if the
        checkpoint's signature does not verify with public_key_hex."""
        if checkpoint is not None:
            try:
                Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key_hex or "")).verify(
                    bytes.fromhex(checkpoint.signature), canonical(checkpoint.body))
            except (InvalidSignature, ValueError) as e:
                raise CheckpointInvalid("checkpoint signature does not verify") from e
        anchor = checkpoint.body if checkpoint else None
        anchored = anchor is None or anchor.seq == 0
        prev = GENESIS
        with self._conn() as c:
            for r in c.execute("SELECT * FROM audit_log ORDER BY seq ASC"):
                r = dict(r)
                payload = {k: r[k] for k in (
                    "ts_utc", "request_id", "agent_id", "user_id", "decision", "risk_score",
                    "reason_codes", "request_json", "result_json", "engine_version")}
                if r["prev_hash"] != prev or _hash(prev, payload) != r["record_hash"]:
                    return False, r["seq"]
                if anchor is not None and r["seq"] == anchor.seq:
                    if r["record_hash"] != anchor.record_hash:
                        return False, r["seq"]          # history up to the checkpoint was rebuilt
                    anchored = True
                prev = r["record_hash"]
        if not anchored:
            return False, anchor.seq                    # rows up to the checkpoint were deleted
        return True, None
