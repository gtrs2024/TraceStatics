"""SQLite storage: schema and transactions."""

import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from pathlib import Path

from tracestatics.errors import TraceStaticsError

_VERSION_1 = """
CREATE TABLE cases (
    id          INTEGER PRIMARY KEY,
    number      TEXT NOT NULL UNIQUE,
    title       TEXT NOT NULL,
    examiner    TEXT NOT NULL,
    description TEXT NOT NULL,
    created_at  TEXT NOT NULL
);

CREATE TABLE evidence (
    id                 INTEGER PRIMARY KEY,
    case_id            INTEGER NOT NULL REFERENCES cases (id),
    label              TEXT NOT NULL,
    original_name      TEXT NOT NULL,
    original_path      TEXT NOT NULL,
    source_modified_at TEXT NOT NULL,
    source_created_at  TEXT,
    received_at        TEXT NOT NULL,
    size_bytes         INTEGER NOT NULL,
    md5                TEXT NOT NULL,
    sha1               TEXT NOT NULL,
    sha256             TEXT NOT NULL,
    identification     TEXT,
    UNIQUE (case_id, label),
    UNIQUE (case_id, sha256)
);

CREATE TABLE custody_log (
    id             INTEGER PRIMARY KEY,
    case_id        INTEGER NOT NULL REFERENCES cases (id),
    seq            INTEGER NOT NULL,
    recorded_at    TEXT NOT NULL,
    actor          TEXT NOT NULL,
    action         TEXT NOT NULL,
    evidence_label TEXT,
    details        TEXT NOT NULL,
    prev_hash      TEXT NOT NULL,
    entry_hash     TEXT NOT NULL,
    UNIQUE (case_id, seq)
);

-- The log is append-only. The hash chain detects changes made around these triggers.
CREATE TRIGGER custody_log_no_update BEFORE UPDATE ON custody_log
BEGIN SELECT RAISE(ABORT, 'custody log entries cannot be changed'); END;

CREATE TRIGGER custody_log_no_delete BEFORE DELETE ON custody_log
BEGIN SELECT RAISE(ABORT, 'custody log entries cannot be deleted'); END;
"""

_VERSION_2 = "ALTER TABLE evidence ADD COLUMN analysis TEXT;"

# A browser does not tell where an uploaded file was stored, so these two can be unknown.
_VERSION_3 = """
CREATE TABLE evidence_new (
    id                 INTEGER PRIMARY KEY,
    case_id            INTEGER NOT NULL REFERENCES cases (id),
    label              TEXT NOT NULL,
    original_name      TEXT NOT NULL,
    original_path      TEXT,
    source_modified_at TEXT,
    source_created_at  TEXT,
    received_at        TEXT NOT NULL,
    size_bytes         INTEGER NOT NULL,
    md5                TEXT NOT NULL,
    sha1               TEXT NOT NULL,
    sha256             TEXT NOT NULL,
    identification     TEXT,
    analysis           TEXT,
    UNIQUE (case_id, label),
    UNIQUE (case_id, sha256)
);
INSERT INTO evidence_new SELECT id, case_id, label, original_name, original_path,
    source_modified_at, source_created_at, received_at, size_bytes, md5, sha1, sha256,
    identification, analysis FROM evidence;
DROP TABLE evidence;
ALTER TABLE evidence_new RENAME TO evidence;
"""

# Each entry upgrades the database by one version. Never edit one that has been released.
MIGRATIONS = (_VERSION_1, _VERSION_2, _VERSION_3)
SCHEMA_VERSION = len(MIGRATIONS)


def connect(path: Path) -> sqlite3.Connection:
    # Created here, because SQLite would let every account on the computer read it.
    path.touch(mode=0o600)
    with suppress(PermissionError):  # Someone else's file, in a shared folder.
        path.chmod(0o600)
    connection = sqlite3.connect(path, isolation_level=None, timeout=10)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    try:
        _prepare_schema(connection)
    except BaseException:
        connection.close()
        raise
    return connection


def _prepare_schema(connection: sqlite3.Connection) -> None:
    if _schema_version(connection) == SCHEMA_VERSION:
        return
    with transaction(connection):
        # Read again under the lock: another process may have just created the schema.
        version = _schema_version(connection)
        if version > SCHEMA_VERSION:
            raise TraceStaticsError(
                f"This data folder uses database version {version}, "
                f"but this copy of TraceStatics only knows version {SCHEMA_VERSION}."
            )
        for migration in MIGRATIONS[version:]:
            for statement in _statements(migration):
                connection.execute(statement)
        connection.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")


def _schema_version(connection: sqlite3.Connection) -> int:
    return connection.execute("PRAGMA user_version").fetchone()[0]


def _statements(script: str) -> Iterator[str]:
    """Split the schema. executescript() cannot be used: it commits the open transaction."""
    pending = ""
    for line in script.splitlines(keepends=True):
        pending += line
        if sqlite3.complete_statement(pending):
            yield pending
            pending = ""


@contextmanager
def transaction(connection: sqlite3.Connection) -> Iterator[None]:
    """Take the write lock up front, so numbering and logging cannot race."""
    connection.execute("BEGIN IMMEDIATE")
    try:
        yield
    except BaseException:
        connection.execute("ROLLBACK")
        raise
    connection.execute("COMMIT")
