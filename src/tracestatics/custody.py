"""The custody log: an append-only record in which each entry seals the one before.

Every entry's hash covers its own content plus the previous entry's hash. Changing,
removing or reordering an entry breaks every link after it.

The latest hash is also printed in every report, outside the database. Comparing the two
covers the chain as a whole, including its end.
"""

import hashlib
import json
import sqlite3
from dataclasses import dataclass
from typing import Any

from tracestatics.clock import utc_now

GENESIS_HASH = "0" * 64

CASE_CREATED = "CASE_CREATED"
EVIDENCE_RECEIVED = "EVIDENCE_RECEIVED"
TYPE_IDENTIFIED = "TYPE_IDENTIFIED"
TYPE_IDENTIFICATION_FAILED = "TYPE_IDENTIFICATION_FAILED"
ANALYSIS_COMPLETED = "ANALYSIS_COMPLETED"
ANALYSIS_FAILED = "ANALYSIS_FAILED"
INTEGRITY_VERIFIED = "INTEGRITY_VERIFIED"
INTEGRITY_FAILED = "INTEGRITY_FAILED"
REPORT_CREATED = "REPORT_CREATED"


@dataclass(frozen=True)
class CustodyEntry:
    seq: int
    recorded_at: str
    actor: str
    action: str
    evidence_label: str | None
    details: str
    prev_hash: str
    entry_hash: str

    @property
    def detail_values(self) -> dict[str, Any]:
        return json.loads(self.details)

    def computed_hash(self, case_number: str) -> str:
        content = {
            "case": case_number,
            "seq": self.seq,
            "recorded_at": self.recorded_at,
            "actor": self.actor,
            "action": self.action,
            "evidence": self.evidence_label,
            "details": self.details,
            "prev_hash": self.prev_hash,
        }
        return hashlib.sha256(_canonical_json(content).encode()).hexdigest()


def append(
    connection: sqlite3.Connection,
    *,
    case_id: int,
    case_number: str,
    actor: str,
    action: str,
    evidence_label: str | None = None,
    details: dict[str, Any] | None = None,
) -> CustodyEntry:
    """Add an entry. Call this inside the transaction that makes the change it records."""
    if not connection.in_transaction:
        raise RuntimeError("Custody entries must be written inside a transaction.")
    last = connection.execute(
        "SELECT seq, entry_hash FROM custody_log WHERE case_id = ? ORDER BY seq DESC LIMIT 1",
        (case_id,),
    ).fetchone()
    draft = CustodyEntry(
        seq=last["seq"] + 1 if last else 1,
        recorded_at=utc_now(),
        actor=actor,
        action=action,
        evidence_label=evidence_label,
        details=_canonical_json(details or {}),
        prev_hash=last["entry_hash"] if last else GENESIS_HASH,
        entry_hash="",
    )
    entry = CustodyEntry(**{**vars(draft), "entry_hash": draft.computed_hash(case_number)})
    connection.execute(
        "INSERT INTO custody_log (case_id, seq, recorded_at, actor, action, evidence_label,"
        " details, prev_hash, entry_hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            case_id,
            entry.seq,
            entry.recorded_at,
            entry.actor,
            entry.action,
            entry.evidence_label,
            entry.details,
            entry.prev_hash,
            entry.entry_hash,
        ),
    )
    return entry


def entries(connection: sqlite3.Connection, case_id: int) -> list[CustodyEntry]:
    rows = connection.execute(
        "SELECT seq, recorded_at, actor, action, evidence_label, details, prev_hash, entry_hash"
        " FROM custody_log WHERE case_id = ? ORDER BY seq",
        (case_id,),
    )
    return [CustodyEntry(**dict(row)) for row in rows]


def chain_problems(case_number: str, log: list[CustodyEntry]) -> list[str]:
    """Describe every broken link. An empty list means the chain is intact."""
    if not log:
        return ["The custody log is empty."]
    problems = []
    expected_prev = GENESIS_HASH
    for expected_seq, entry in enumerate(log, start=1):
        if entry.seq != expected_seq:
            problems.append(f"Log entry {expected_seq} is missing (found entry {entry.seq}).")
            break
        if entry.prev_hash != expected_prev:
            problems.append(f"Log entry {entry.seq} does not link to the entry before it.")
        if entry.computed_hash(case_number) != entry.entry_hash:
            problems.append(f"Log entry {entry.seq} was changed after it was written.")
        expected_prev = entry.entry_hash
    return problems


def _canonical_json(value: dict[str, Any]) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
