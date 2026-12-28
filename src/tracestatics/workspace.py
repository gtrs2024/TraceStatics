"""Cases and evidence: the operations the command line (and later the web app) uses."""

import hashlib
import json
import os
import sqlite3
import tempfile
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, BinaryIO

from tracestatics import __version__, custody, database
from tracestatics.clock import utc_now
from tracestatics.config import Settings
from tracestatics.errors import AnalysisError, IntakeError, NotFoundError, TraceStaticsError
from tracestatics.findings import Analysis
from tracestatics.hashing import hash_file
from tracestatics.hexview import (
    ByteView,
    byte_view,
    main_evidence,
    window_before,
    window_start,
)
from tracestatics.identify import Identification
from tracestatics.intake import AcquiredFile, acquire, acquire_upload
from tracestatics.isolation import run_isolated
from tracestatics.presentation import readable_details

# Everything recorded at intake. The custody log seals these values as well as the hash.
INTAKE_FIELDS = (
    "original_name",
    "original_path",
    "source_modified_at",
    "source_created_at",
    "received_at",
    "size_bytes",
    "md5",
    "sha1",
    "sha256",
)
CASE_FIELDS = ("title", "examiner", "description", "created_at")


@dataclass(frozen=True)
class Case:
    id: int
    number: str
    title: str
    examiner: str
    description: str
    created_at: str


@dataclass(frozen=True)
class EvidenceItem:
    id: int
    case_id: int
    label: str
    original_name: str
    original_path: str | None  # Unknown for files added through the browser.
    source_modified_at: str | None
    source_created_at: str | None
    received_at: str
    size_bytes: int
    md5: str
    sha1: str
    sha256: str
    identification: Identification | None
    analysis: Analysis | None


@dataclass(frozen=True)
class EvidenceCheck:
    label: str
    original_name: str
    problems: list[str]


@dataclass(frozen=True)
class SavedReport:
    label: str
    created_at: str
    actor: str
    sha256: str
    size_bytes: int


@dataclass(frozen=True)
class VerificationReport:
    evidence: list[EvidenceCheck]
    reports: list[EvidenceCheck]
    log_problems: list[str]
    log_length: int
    latest_hash: str

    @property
    def intact(self) -> bool:
        checks = [*self.evidence, *self.reports]
        return not self.log_problems and not any(check.problems for check in checks)


class Workspace:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        settings.data_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        settings.evidence_dir.mkdir(exist_ok=True, mode=0o700)
        settings.reports_dir.mkdir(exist_ok=True, mode=0o700)
        self._db = database.connect(settings.database_path)

    def close(self) -> None:
        self._db.close()

    def __enter__(self) -> "Workspace":
        return self

    def __exit__(self, *_exc_info: object) -> None:
        self.close()

    # --- Cases --------------------------------------------------------------------------

    def create_case(self, title: str, examiner: str, description: str = "") -> Case:
        title, examiner = title.strip(), examiner.strip()
        if not title or not examiner:
            raise TraceStaticsError("A case needs a title and an examiner.")
        with database.transaction(self._db):
            number = self._next_case_number()
            cursor = self._db.execute(
                "INSERT INTO cases (number, title, examiner, description, created_at)"
                " VALUES (?, ?, ?, ?, ?)",
                (number, title, examiner, description.strip(), utc_now()),
            )
            case = self._case_by_id(cursor.lastrowid)
            self._log(
                case,
                examiner,
                custody.CASE_CREATED,
                details={name: getattr(case, name) for name in CASE_FIELDS},
            )
        return case

    def list_cases(self) -> list[Case]:
        return [Case(**dict(row)) for row in self._db.execute("SELECT * FROM cases ORDER BY id")]

    def get_case(self, number: str) -> Case:
        row = self._db.execute(
            "SELECT * FROM cases WHERE number = ?", (number.strip().upper(),)
        ).fetchone()
        if row is None:
            raise NotFoundError(f"There is no case {number!r}.")
        return Case(**dict(row))

    # --- Evidence -----------------------------------------------------------------------

    def add_evidence(
        self, case_number: str, source: Path, actor: str | None = None
    ) -> EvidenceItem:
        """Take a file into a case, then identify it. The original is never changed."""
        case = self.get_case(case_number)
        acquired = acquire(source, self._case_dir(case), self.settings.max_file_bytes)
        return self._receive(case, acquired, actor)

    def add_upload(
        self,
        case_number: str,
        stream: BinaryIO,
        name: str,
        modified_at: float | None = None,
        actor: str | None = None,
    ) -> EvidenceItem:
        """Take in a file sent by the browser, then identify it."""
        case = self.get_case(case_number)
        acquired = acquire_upload(
            stream, name, modified_at, self._case_dir(case), self.settings.max_file_bytes
        )
        return self._receive(case, acquired, actor)

    def _case_dir(self, case: Case) -> Path:
        folder = self.settings.evidence_dir / case.number
        folder.mkdir(exist_ok=True, mode=0o700)
        return folder

    def _receive(self, case: Case, acquired: AcquiredFile, actor: str | None) -> EvidenceItem:
        stored = acquired.working_copy
        try:
            with database.transaction(self._db):
                self._reject_duplicate(case, acquired.hashes.sha256)
                label = self._next_evidence_label(case)
                final_path = self.evidence_path(case, label)
                if final_path.exists():
                    raise IntakeError(f"Unexpected file already stored at {final_path}.")
                stored = stored.rename(final_path)
                received = {
                    "original_name": acquired.original_name,
                    "original_path": acquired.original_path,
                    "source_modified_at": acquired.source_modified_at,
                    "source_created_at": acquired.source_created_at,
                    "received_at": utc_now(),
                    "size_bytes": acquired.hashes.size_bytes,
                    "md5": acquired.hashes.md5,
                    "sha1": acquired.hashes.sha1,
                    "sha256": acquired.hashes.sha256,
                }
                self._db.execute(
                    "INSERT INTO evidence (case_id, label, original_name, original_path,"
                    " source_modified_at, source_created_at, received_at, size_bytes,"
                    " md5, sha1, sha256) VALUES (:case_id, :label, :original_name,"
                    " :original_path, :source_modified_at, :source_created_at, :received_at,"
                    " :size_bytes, :md5, :sha1, :sha256)",
                    {"case_id": case.id, "label": label, **received},
                )
                self._log(case, actor or case.examiner, custody.EVIDENCE_RECEIVED, label, received)
        except BaseException:
            stored.unlink(missing_ok=True)
            raise
        return self.identify_evidence(case.number, label, actor)

    def identify_evidence(
        self, case_number: str, label: str, actor: str | None = None
    ) -> EvidenceItem:
        """Detect the real file type in the isolated worker and record the outcome."""
        case = self.get_case(case_number)
        item = self.get_evidence(case.number, label)
        try:
            answer = run_isolated(
                "identify", self.evidence_path(case, item.label), item.original_name, self.settings
            )
            identification = Identification.from_dict(answer)
        except (AnalysisError, ValueError) as error:
            stored = None
            action, details = custody.TYPE_IDENTIFICATION_FAILED, {"reason": str(error)}
        else:
            stored = json.dumps(identification.to_dict())
            action = custody.TYPE_IDENTIFIED
            details = {
                "type": identification.label,
                "extension_status": identification.extension_status,
                "observations": [entry.code for entry in identification.observations],
                "result_sha256": _sha256_text(stored),
            }
        with database.transaction(self._db):
            self._db.execute(
                "UPDATE evidence SET identification = ? WHERE id = ?",
                (stored, item.id),
            )
            self._log(case, actor or case.examiner, action, item.label, details)
        return self.get_evidence(case.number, item.label)

    def analyze_evidence(
        self, case_number: str, label: str, actor: str | None = None
    ) -> EvidenceItem:
        """Run the common checks in the isolated worker. A failure keeps any earlier result."""
        case = self.get_case(case_number)
        item = self.get_evidence(case.number, label)
        try:
            if problems := self._check_stored_file(case, item):
                raise AnalysisError(f"{item.label} was not analyzed. {problems[0]}")
            answer = run_isolated(
                "analyze", self.evidence_path(case, item.label), item.original_name, self.settings
            )
            try:
                analysis = Analysis.from_dict(answer)
            except ValueError as error:
                raise AnalysisError(str(error)) from error
        except AnalysisError as error:
            with database.transaction(self._db):
                self._log(
                    case,
                    actor or case.examiner,
                    custody.ANALYSIS_FAILED,
                    item.label,
                    {"reason": str(error)},
                )
            raise
        stored = json.dumps(analysis.to_dict())
        with database.transaction(self._db):
            self._db.execute("UPDATE evidence SET analysis = ? WHERE id = ?", (stored, item.id))
            self._log(
                case,
                actor or case.examiner,
                custody.ANALYSIS_COMPLETED,
                item.label,
                {
                    "file_sha256": item.sha256,
                    "level": analysis.level or "none",
                    "findings": [finding.code for finding in analysis.findings],
                    "rules_sha256": analysis.rules_sha256,
                    "result_sha256": _sha256_text(stored),
                },
            )
        return self.get_evidence(case.number, item.label)

    def list_evidence(self, case_number: str) -> list[EvidenceItem]:
        case = self.get_case(case_number)
        rows = self._db.execute("SELECT * FROM evidence WHERE case_id = ? ORDER BY id", (case.id,))
        return [_evidence_item(row) for row in rows]

    def get_evidence(self, case_number: str, label: str) -> EvidenceItem:
        case = self.get_case(case_number)
        row = self._db.execute(
            "SELECT * FROM evidence WHERE case_id = ? AND label = ?",
            (case.id, label.strip().upper()),
        ).fetchone()
        if row is None:
            raise NotFoundError(f"Case {case.number} has no evidence item {label!r}.")
        return _evidence_item(row)

    def read_bytes(self, case_number: str, label: str, start: int, length: int) -> bytes:
        """A small piece of a stored file, to be shown as hexadecimal text."""
        case = self.get_case(case_number)
        path = self.evidence_path(case, self.get_evidence(case.number, label).label)
        try:
            if path.is_symlink():
                raise FileNotFoundError
            with path.open("rb") as file:
                file.seek(start)
                return file.read(length)
        except OSError as error:
            raise TraceStaticsError("The stored file is missing or cannot be read.") from error

    def evidence_path(self, case: Case, label: str) -> Path:
        # The original extension is dropped so a stored file cannot be opened by accident.
        return self.settings.evidence_dir / case.number / f"{label}.evidence"

    # --- Integrity ----------------------------------------------------------------------

    def custody_log(self, case_number: str) -> list[custody.CustodyEntry]:
        return custody.entries(self._db, self.get_case(case_number).id)

    def verify_case(self, case_number: str, actor: str | None = None) -> VerificationReport:
        """Re-hash every stored file and check it against both the database and the log."""
        case = self.get_case(case_number)
        log = custody.entries(self._db, case.id)
        log_problems = custody.chain_problems(case.number, log)

        created: dict[str, Any] = {}
        received: dict[str, dict[str, Any]] = {}
        types: dict[str, str | None] = {}
        analyses: dict[str, str | None] = {}
        for entry in log:
            details = readable_details(entry)
            if entry.action == custody.CASE_CREATED:
                created = details
            elif entry.action == custody.EVIDENCE_RECEIVED:
                received[entry.evidence_label] = details
            elif entry.action == custody.TYPE_IDENTIFIED:
                types[entry.evidence_label] = details.get("result_sha256")
            elif entry.action == custody.TYPE_IDENTIFICATION_FAILED:
                types[entry.evidence_label] = None
            elif entry.action == custody.ANALYSIS_COMPLETED:
                analyses[entry.evidence_label] = details.get("result_sha256")

        if changed := _changed_fields(vars(case), created, CASE_FIELDS):
            log_problems.append(f"Case details differ from the custody log: {changed}.")

        checks = []
        rows = self._db.execute("SELECT * FROM evidence WHERE case_id = ? ORDER BY id", (case.id,))
        for row in rows.fetchall():
            item = _evidence_item(row)
            problems = self._check_stored_file(case, item)
            if item.label not in received:
                problems.append("The custody log has no record of this item being received.")
            elif changed := _changed_fields(vars(item), received.pop(item.label), INTAKE_FIELDS):
                problems.append(f"The database differs from the custody log: {changed}.")
            if _sha256_text(row["identification"]) != types.get(item.label):
                problems.append("The recorded file type differs from the custody log.")
            if _sha256_text(row["analysis"]) != analyses.get(item.label):
                problems.append("The recorded findings differ from the custody log.")
            checks.append(EvidenceCheck(item.label, item.original_name, problems))
        for label in received:
            log_problems.append(f"{label} is in the custody log but its record is missing.")

        reports = []
        for report in _saved_reports(log):
            path = self.report_path(case, report.label)
            reports.append(
                EvidenceCheck(report.label, path.name, _file_problems(path, report.sha256))
            )

        all_checks = [*checks, *reports]
        intact = not log_problems and not any(check.problems for check in all_checks)
        with database.transaction(self._db):
            latest = self._log(
                case,
                actor or case.examiner,
                custody.INTEGRITY_VERIFIED if intact else custody.INTEGRITY_FAILED,
                details={
                    "items_checked": len(checks),
                    "reports_checked": len(reports),
                    "items_with_problems": [check.label for check in all_checks if check.problems],
                    "log_problems": len(log_problems),
                },
            )
        return VerificationReport(checks, reports, log_problems, latest.seq, latest.entry_hash)

    # --- Reports ------------------------------------------------------------------------

    def create_report(
        self, case_number: str, conclusion: str = "", actor: str | None = None
    ) -> SavedReport:
        """Check the integrity of the case, then write its report and seal it in the log."""
        from tracestatics import report  # Only needed here.

        case = self.get_case(case_number)
        verification = self.verify_case(case.number, actor)
        items = self.list_evidence(case.number)
        log = custody.entries(self._db, case.id)
        # Every change is logged, so an unchanged log means the items are unchanged too.
        if log[-1].entry_hash != verification.latest_hash:
            raise TraceStaticsError("The case changed while the report was being made. Try again.")
        label = _next_report_label(log)
        data = report.report_data(
            label,
            utc_now(),
            case,
            items,
            log,
            verification,
            conclusion.strip(),
            self._excerpts(case, items, verification),
        )
        content = report.typeset(data)

        path = self.report_path(case, label)
        path.parent.mkdir(exist_ok=True, mode=0o700)
        file_descriptor, draft = tempfile.mkstemp(prefix="report-", dir=path.parent)
        try:
            with os.fdopen(file_descriptor, "wb") as writer:
                writer.write(content)
            os.chmod(draft, 0o400)
            with database.transaction(self._db):
                if _next_report_label(custody.entries(self._db, case.id)) != label:
                    raise TraceStaticsError("Another report was made at the same time. Try again.")
                os.replace(draft, path)
                self._log(
                    case,
                    actor or case.examiner,
                    custody.REPORT_CREATED,
                    details={
                        "report": label,
                        "sha256": hashlib.sha256(content).hexdigest(),
                        "size_bytes": len(content),
                        "integrity_intact": verification.intact,
                        "log_hash_in_report": verification.latest_hash,
                    },
                )
        except BaseException:
            Path(draft).unlink(missing_ok=True)
            raise
        return self.list_reports(case.number)[-1]

    def _excerpts(
        self, case: Case, items: list[EvidenceItem], verification: VerificationReport
    ) -> dict[str, ByteView]:
        """The bytes around the most serious evidence of each file, for the report."""
        from tracestatics.report import EXCERPT_LENGTH

        changed = {check.label for check in verification.evidence if check.problems}
        excerpts = {}
        for item in items:
            found = main_evidence(item)
            if found is None or item.label in changed:  # Never show bytes that changed.
                continue
            start = window_start(window_before(found[1]), item.size_bytes)
            data = self.read_bytes(case.number, item.label, start, EXCERPT_LENGTH)
            excerpts[item.label] = byte_view(item, data, start)
        return excerpts

    def list_reports(self, case_number: str) -> list[SavedReport]:
        return _saved_reports(self.custody_log(case_number))

    def open_report(self, case_number: str, label: str) -> Path:
        """Find a saved report, and make sure it is still the one that was sealed."""
        case = self.get_case(case_number)
        for saved in self.list_reports(case.number):
            if saved.label == label.strip().upper():
                path = self.report_path(case, saved.label)
                if problems := _file_problems(path, saved.sha256):
                    raise TraceStaticsError(f"Report {saved.label} cannot be used. {problems[0]}")
                return path
        raise NotFoundError(f"Case {case.number} has no report {label!r}.")

    def report_path(self, case: Case, label: str) -> Path:
        return self.settings.reports_dir / case.number / f"{case.number}-{label}.pdf"

    def _check_stored_file(self, case: Case, item: EvidenceItem) -> list[str]:
        return _file_problems(self.evidence_path(case, item.label), item.sha256)

    # --- Internals ----------------------------------------------------------------------

    def _log(
        self,
        case: Case,
        actor: str,
        action: str,
        evidence_label: str | None = None,
        details: dict | None = None,
    ) -> custody.CustodyEntry:
        return custody.append(
            self._db,
            case_id=case.id,
            case_number=case.number,
            actor=actor,
            action=action,
            evidence_label=evidence_label,
            details={**(details or {}), "tool_version": __version__},
        )

    def _case_by_id(self, case_id: int) -> Case:
        row = self._db.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()
        return Case(**dict(row))

    def _next_case_number(self) -> str:
        prefix = f"TS-{datetime.now(UTC).year}-"
        last = self._db.execute(
            "SELECT MAX(CAST(substr(number, ?) AS INTEGER)) FROM cases WHERE number LIKE ?",
            (len(prefix) + 1, f"{prefix}%"),
        ).fetchone()[0]
        return f"{prefix}{(last or 0) + 1:04d}"

    def _next_evidence_label(self, case: Case) -> str:
        last = self._db.execute(
            "SELECT MAX(CAST(substr(label, 2) AS INTEGER)) FROM evidence WHERE case_id = ?",
            (case.id,),
        ).fetchone()[0]
        return f"E{(last or 0) + 1:03d}"

    def _reject_duplicate(self, case: Case, sha256: str) -> None:
        existing = self._db.execute(
            "SELECT label, original_name FROM evidence WHERE case_id = ? AND sha256 = ?",
            (case.id, sha256),
        ).fetchone()
        if existing:
            raise IntakeError(
                f"This exact file is already in case {case.number} as {existing['label']} "
                f"({existing['original_name']!r})."
            )


def _evidence_item(row: sqlite3.Row) -> EvidenceItem:
    values = dict(row)
    for name, record in (("identification", Identification), ("analysis", Analysis)):
        stored = values[name]
        try:
            values[name] = record.from_dict(json.loads(stored)) if stored else None
        except ValueError:
            values[name] = None  # The record was damaged. verify_case reports it.
    return EvidenceItem(**values)


def _file_problems(path: Path, expected_sha256: str) -> list[str]:
    if path.is_symlink() or not path.is_file():
        return ["The stored file is missing."]
    try:
        actual = hash_file(path)
    except OSError as error:
        return [f"The stored file cannot be read: {error.strerror}."]
    if actual.sha256 != expected_sha256:
        return [f"The content changed after it was recorded. SHA-256 is now {actual.sha256}."]
    return []


def _saved_reports(log: list[custody.CustodyEntry]) -> list[SavedReport]:
    """The custody log is the only record of reports, so it cannot disagree with another."""
    saved = []
    for entry in log:
        if entry.action == custody.REPORT_CREATED:
            details = readable_details(entry)
            try:
                saved.append(
                    SavedReport(
                        label=str(details["report"]),
                        created_at=entry.recorded_at,
                        actor=entry.actor,
                        sha256=str(details["sha256"]),
                        size_bytes=int(details["size_bytes"]),
                    )
                )
            except (KeyError, TypeError, ValueError):
                continue  # The entry was damaged. The chain check reports it.
    return saved


def _next_report_label(log: list[custody.CustodyEntry]) -> str:
    return f"R{sum(entry.action == custody.REPORT_CREATED for entry in log) + 1:03d}"


def _changed_fields(record: dict[str, Any], logged: dict[str, Any], names: tuple[str, ...]) -> str:
    return ", ".join(name for name in names if record[name] != logged.get(name))


def _sha256_text(text: str | None) -> str | None:
    return hashlib.sha256(text.encode()).hexdigest() if text else None
