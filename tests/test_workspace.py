import dataclasses
import os
import sqlite3
import stat
import sys

import pytest

from tracestatics import custody, database, samples
from tracestatics import workspace as workspace_module
from tracestatics.errors import AnalysisError, IntakeError, NotFoundError, TraceStaticsError
from tracestatics.intake import discard
from tracestatics.workspace import Workspace


@pytest.fixture
def case(workspace):
    return workspace.create_case("Invoice", "Examiner One")


@pytest.fixture
def item(workspace, case, make_file):
    return workspace.add_evidence(case.number, make_file("invoice.pdf", samples.pe()))


@pytest.fixture
def tamper(settings):
    """Change the database directly, as someone bypassing TraceStatics would."""

    def run(statement: str) -> None:
        connection = sqlite3.connect(settings.database_path)
        connection.executescript(
            "DROP TRIGGER custody_log_no_update; DROP TRIGGER custody_log_no_delete;" + statement
        )
        connection.close()

    return run


def actions(workspace, case):
    return [entry.action for entry in workspace.custody_log(case.number)]


def test_cases_are_numbered_and_found(workspace, case):
    second = workspace.create_case("Other", "Examiner Two")
    assert case.number.endswith("-0001")
    assert second.number.endswith("-0002")
    assert workspace.get_case(case.number.lower()) == case
    with pytest.raises(NotFoundError):
        workspace.get_case("TS-1999-0001")
    with pytest.raises(TraceStaticsError):
        workspace.create_case("  ", "Examiner")


def test_evidence_is_stored_identified_and_logged(workspace, case, item):
    assert item.label == "E001"
    assert item.identification.type_id == "pe_exe"
    assert item.identification.extension_status == "mismatch"
    assert workspace.evidence_path(case, "E001").read_bytes() == samples.pe()
    assert actions(workspace, case) == ["CASE_CREATED", "EVIDENCE_RECEIVED", "TYPE_IDENTIFIED"]


def test_data_survives_reopening(workspace, case, item, settings):
    with Workspace(settings) as reopened:
        assert reopened.list_evidence(case.number) == [item]
        assert reopened.verify_case(case.number).intact


def test_duplicate_is_refused_only_within_the_same_case(workspace, case, item, make_file):
    copy = make_file("renamed.pdf", samples.pe())
    with pytest.raises(IntakeError, match="already in case .* as E001"):
        workspace.add_evidence(case.number, copy)
    assert len(list(workspace.evidence_path(case, "E001").parent.iterdir())) == 1
    other = workspace.create_case("Other", "Examiner")
    assert workspace.add_evidence(other.number, copy).label == "E001"


def test_failed_identification_keeps_the_evidence(workspace, case, make_file, monkeypatch):
    def fail(*_args):
        raise AnalysisError("stopped")

    source = make_file("a.png", samples.PNG)
    with monkeypatch.context() as patch:
        patch.setattr(workspace_module, "run_isolated", fail)
        item = workspace.add_evidence(case.number, source)
    assert item.identification is None
    assert actions(workspace, case)[-1] == custody.TYPE_IDENTIFICATION_FAILED
    assert workspace.verify_case(case.number).intact
    assert workspace.identify_evidence(case.number, "e001").identification.type_id == "png"
    assert workspace.verify_case(case.number).intact


def test_actor_is_recorded(workspace, case, make_file):
    workspace.add_evidence(case.number, make_file("a.png", samples.PNG), actor="Ben")
    assert [e.actor for e in workspace.custody_log(case.number)] == [
        "Examiner One",
        "Ben",
        "Ben",
    ]


def test_untouched_case_verifies(workspace, case, item):
    report = workspace.verify_case(case.number)
    assert report.intact
    log = workspace.custody_log(case.number)
    assert log[-1].action == custody.INTEGRITY_VERIFIED
    assert log[-1].entry_hash == report.latest_hash


def test_changed_evidence_file_is_detected(workspace, case, item):
    path = workspace.evidence_path(case, "E001")
    path.chmod(0o600)
    path.write_bytes(path.read_bytes() + b"\x00")
    report = workspace.verify_case(case.number)
    assert not report.intact
    assert "content changed" in report.evidence[0].problems[0]
    assert workspace.custody_log(case.number)[-1].action == custody.INTEGRITY_FAILED


def test_missing_evidence_file_is_detected(workspace, case, item):
    discard(workspace.evidence_path(case, "E001"))
    assert workspace.verify_case(case.number).evidence[0].problems == [
        "The stored file is missing."
    ]


@pytest.mark.parametrize(
    ("statement", "problem"),
    [
        ("UPDATE evidence SET original_name = 'x.pdf'", "original_name"),
        ("UPDATE evidence SET source_modified_at = '2001-01-01'", "source_modified_at"),
        ("UPDATE evidence SET sha256 = 'abc'", "sha256"),
        ("UPDATE evidence SET identification = NULL", "file type differs"),
        ("UPDATE evidence SET identification = '{}'", "file type differs"),
        ("UPDATE evidence SET analysis = '{}'", "findings differ"),
    ],
)
def test_changed_evidence_record_is_detected(workspace, case, item, tamper, statement, problem):
    tamper(statement)
    report = workspace.verify_case(case.number)
    assert any(problem in text for text in report.evidence[0].problems)


@pytest.mark.parametrize(
    ("statement", "problem"),
    [
        ("UPDATE custody_log SET actor = 'Someone' WHERE seq = 2", "entry 2 was changed"),
        ("UPDATE custody_log SET details = 'junk' WHERE seq = 2", "entry 2 was changed"),
        ("UPDATE custody_log SET recorded_at = '2001' WHERE seq = 1", "entry 1 was changed"),
        ("DELETE FROM custody_log WHERE seq = 2", "entry 2 is missing"),
        ("DELETE FROM custody_log", "log is empty"),
        ("DELETE FROM evidence", "E001 is in the custody log but its record is missing"),
        (
            "UPDATE cases SET examiner = 'Someone'",
            "Case details differ from the custody log: examiner",
        ),
    ],
)
def test_changed_log_or_case_is_detected(workspace, case, item, tamper, statement, problem):
    tamper(statement)
    report = workspace.verify_case(case.number)
    assert not report.intact
    assert any(problem in text for text in report.log_problems)


def test_entry_resealed_with_a_new_hash_still_breaks_the_chain(workspace, case, item, tamper):
    entry = workspace.custody_log(case.number)[1]
    forged = dataclasses.replace(entry, actor="Someone")
    tamper(
        f"UPDATE custody_log SET actor = 'Someone', entry_hash = "
        f"'{forged.computed_hash(case.number)}' WHERE seq = 2"
    )
    problems = workspace.verify_case(case.number).log_problems
    assert problems == ["Log entry 3 does not link to the entry before it."]


@pytest.mark.parametrize(
    "statement", ["UPDATE custody_log SET actor = 'x'", "DELETE FROM custody_log"]
)
def test_database_refuses_to_edit_the_log(workspace, case, settings, statement):
    connection = sqlite3.connect(settings.database_path)
    with pytest.raises(sqlite3.IntegrityError, match="custody log entries cannot be"):
        connection.execute(statement)
    connection.close()


def test_analysis_is_stored_logged_and_sealed(workspace, case, item, tamper):
    analyzed = workspace.analyze_evidence(case.number, "E001", actor="Ben")
    assert analyzed.analysis.level == "high"
    entry = workspace.custody_log(case.number)[-1]
    assert (entry.action, entry.actor) == (custody.ANALYSIS_COMPLETED, "Ben")
    assert entry.detail_values["findings"] == ["disguised_program"]
    assert workspace.verify_case(case.number).intact

    tamper("UPDATE evidence SET analysis = replace(analysis, 'high', 'low')")
    report = workspace.verify_case(case.number)
    assert report.evidence[0].problems == ["The recorded findings differ from the custody log."]


def test_changed_evidence_is_not_analyzed(workspace, case, item):
    path = workspace.evidence_path(case, "E001")
    path.chmod(0o600)
    path.write_bytes(b"replaced")
    with pytest.raises(AnalysisError, match="was not analyzed. The content changed"):
        workspace.analyze_evidence(case.number, "E001")
    assert workspace.custody_log(case.number)[-1].action == custody.ANALYSIS_FAILED


def test_failed_analysis_keeps_the_earlier_result(workspace, case, item, settings):
    before = workspace.analyze_evidence(case.number, "E001").analysis
    settings.rules_dir.mkdir()
    (settings.rules_dir / "broken.yar").write_text("rule broken {")
    with pytest.raises(AnalysisError, match="broken.yar"):
        workspace.analyze_evidence(case.number, "E001")
    assert workspace.get_evidence(case.number, "E001").analysis == before
    assert workspace.verify_case(case.number).intact


def test_data_from_phase_1_is_upgraded(settings, make_file, monkeypatch):
    with monkeypatch.context() as patch:
        patch.setattr(database, "MIGRATIONS", database.MIGRATIONS[:1])
        patch.setattr(database, "SCHEMA_VERSION", 1)
        settings.data_dir.mkdir()
        database.connect(settings.database_path).close()
    connection = sqlite3.connect(settings.database_path)
    assert connection.execute("PRAGMA user_version").fetchone()[0] == 1
    connection.close()
    with Workspace(settings) as upgraded:
        case = upgraded.create_case("Old", "Examiner")
        upgraded.add_evidence(case.number, make_file("a.png", samples.PNG))
        assert upgraded.verify_case(case.number).intact


def test_data_from_a_newer_version_is_refused(settings):
    settings.data_dir.mkdir()
    connection = sqlite3.connect(settings.database_path)
    connection.execute("PRAGMA user_version = 99")
    connection.close()
    with pytest.raises(TraceStaticsError, match="database version 99"):
        Workspace(settings)


@pytest.mark.skipif(sys.platform == "win32", reason="Windows has no such modes")
def test_other_accounts_cannot_read_a_case_in_an_open_folder(settings):
    settings.data_dir.mkdir()
    settings.data_dir.chmod(0o755)
    settings.database_path.touch(mode=0o644)  # As older versions left it.
    with Workspace(settings) as workspace:
        workspace.create_case("Title", "Ann")
    for path in (settings.database_path, settings.evidence_dir, settings.reports_dir):
        assert stat.S_IMODE(os.stat(path).st_mode) & 0o077 == 0
