import dataclasses
import io
import json
import os
import sqlite3
from importlib import resources

import pikepdf
import pytest
from PIL import Image

from tracestatics import custody, database, presentation, report, samples
from tracestatics.errors import IntakeError, NotFoundError, TraceStaticsError
from tracestatics.findings import Evidence, Finding, Severity
from tracestatics.intake import discard
from tracestatics.workspace import Workspace

MACRO = {"M": 'Sub AutoOpen()\nShell "calc.exe"\nEnd Sub'}


@pytest.fixture
def case(workspace, make_file):
    case = workspace.create_case("Invoice", "Ann", "Two files.\nWhat do they do?")
    for name, content in (
        ("a.docm", samples.macro_document(MACRO)),
        ("b.txt", b"hello"),
    ):
        item = workspace.add_evidence(case.number, make_file(name, content))
        workspace.analyze_evidence(case.number, item.label)
    return case


@pytest.fixture
def printed(monkeypatch):
    """What the last report was made from."""
    seen = {}
    original = report.typeset

    def spy(data):
        seen.clear()
        seen.update(data)
        return original(data)

    monkeypatch.setattr(report, "typeset", spy)
    return seen


def test_report_is_sealed_in_the_custody_log(workspace, case, printed):
    saved = workspace.create_report(case.number, "Do not open a.docm.")
    path = workspace.open_report(case.number, saved.label)
    assert saved.label == "R001"
    assert path.stat().st_mode & 0o222 == 0
    assert printed["summary"] == "2 files. 1 is rated high. 1 showed no suspicious signs."
    assert printed["conclusion"] == ["Do not open a.docm."]
    assert printed["integrity"]["intact"]
    # The report holds the log's hash, and the log then holds the report's hash.
    log = workspace.custody_log(case.number)
    assert printed["integrity"]["latest_hash"] == log[-2].entry_hash
    assert log[-1].action == custody.REPORT_CREATED
    assert log[-1].detail_values["sha256"] == saved.sha256
    assert workspace.create_report(case.number).label == "R002"
    assert workspace.verify_case(case.number).intact


def test_pdf_is_an_archive_file_with_a_title(workspace, case):
    saved = workspace.create_report(case.number)
    with pikepdf.open(workspace.open_report(case.number, saved.label)) as pdf:
        assert pdf.docinfo["/Author"] == "Ann"
        assert case.number in str(pdf.docinfo["/Title"])
        with pdf.open_metadata() as metadata:
            assert metadata.pdfa_status == "2B"
        assert len(pdf.pages) >= 4


def test_missing_or_changed_reports_are_noticed(workspace, case):
    first, second = workspace.create_report(case.number), workspace.create_report(case.number)
    changed = workspace.open_report(case.number, first.label)
    changed.chmod(0o600)
    changed.write_bytes(b"other")
    discard(workspace.open_report(case.number, second.label))
    result = workspace.verify_case(case.number)
    assert [len(check.problems) for check in result.reports] == [1, 1]
    assert not result.intact
    for label in ("R001", "R002"):
        with pytest.raises(TraceStaticsError, match="cannot be used"):
            workspace.open_report(case.number, label)
    with pytest.raises(NotFoundError):
        workspace.open_report(case.number, "R003")


def test_failed_integrity_is_stated_in_the_report(workspace, case, settings, printed):
    (stored,) = settings.evidence_dir.rglob("E002.evidence")
    stored.chmod(0o600)
    stored.write_bytes(b"changed")
    workspace.create_report(case.number)
    assert not printed["integrity"]["intact"]
    assert printed["integrity"]["problems"][0].startswith("E002 (b.txt): The content changed")


def test_case_that_changes_meanwhile_gives_no_report(workspace, case, monkeypatch, settings):
    original = Workspace.list_evidence

    def interrupted(self, number):
        with Workspace(settings) as other:
            other.analyze_evidence(number, "E001")
        return original(self, number)

    monkeypatch.setattr(Workspace, "list_evidence", interrupted)
    with pytest.raises(TraceStaticsError, match="changed while the report was being made"):
        workspace.create_report(case.number)
    assert not list(settings.reports_dir.rglob("*.pdf"))


HOSTILE = [
    "#panic() $x$ *b* _i_ `c` \\ @a <b> // /* ] } )",
    '"; #read("/etc/passwd")',
    "a" * 3000,
    "\u202e\x00\x1b[31m\ufffe\U0010ffff\ud800".encode("utf-8", "replace").decode(),
    "हिन्दी 日本語 العربية 🙂 \u0378 \U00013000",
    "",
    " ",
]


@pytest.mark.parametrize("text", HOSTILE, ids=range(len(HOSTILE)))
def test_any_text_can_be_printed(workspace, case, printed, text):
    workspace.create_report(case.number, text)
    data = json.loads(json.dumps(printed))
    data["case"].update(title=text, examiner=text, description=[text])
    for item in data["items"]:
        item.update(name=text, path=text, type=text, main_reason=text, limits=[text])
        item["metadata"] = [{"name": text, "value": text, "trail": [text, text]}]
        item["links"] = [{"value": text, "note": text, "trail": [text], "offset": None}]
        run = {"style": text, "hex": text, "text": text}
        mark = {"level": text, "name": text, "offset": 0}
        view = {"finding": text, "rows": [{"address": text, "runs": [run]}], "marks": [mark]}
        item["excerpt"] = {**view, "first": 0, "last": 1, "size": 2}
        for finding in item["findings"]:
            finding.update(title=text, why=text, code=text)
            finding["evidence"] = [{"detail": text, "trail": [text] * 5, "offset": text}] * 3
    for entry in data["log"]:
        entry.update(actor=text, text=text)
    data["shared"] = [{"address": text, "items": [text] * 60}]
    data["kinds"] = [text[:200]] * len(data["kinds"])
    with pikepdf.open(io.BytesIO(report.typeset(report._shown(data)))) as pdf:
        assert len(pdf.pages) >= 4


def test_case_without_files_or_analysis(workspace, make_file, printed):
    case = workspace.create_case("Empty", "Ann")
    workspace.create_report(case.number)
    assert printed["summary"] == "No files have been added yet."
    workspace.add_evidence(case.number, make_file("a.txt", b"hello"))
    workspace.create_report(case.number)
    assert printed["summary"] == "1 file. 1 has not been analyzed."


def test_long_lists_are_cut_and_say_so(workspace, make_file, printed):
    case = workspace.create_case("Links", "Ann")
    links = b"\n".join(b"http://site%d.example.com/" % number for number in range(150))
    item = workspace.add_evidence(case.number, make_file("a.txt", links))
    workspace.analyze_evidence(case.number, item.label)
    workspace.create_report(case.number)
    (item,) = printed["items"]
    assert len(item["links"]) == report.MAX_LINKS
    assert item["links_left_out"] == 50


def test_kinds_of_sign_and_finding_numbers(workspace, case, printed):
    workspace.create_report(case.number)
    macro, text = printed["items"]
    signs = dict(zip(printed["kinds"], macro["signs"], strict=True))
    assert signs["Runs code"] == "high"
    assert set(text["signs"]) == {"none"}
    assert "Your rules" not in printed["kinds"]
    numbers = [finding["number"] for finding in macro["findings"]]
    assert numbers == [f"E001-{number}" for number in range(1, len(numbers) + 1)]
    (rules,) = printed["rule_sets"]
    assert rules["items"] == ["E001", "E002"]


def test_shared_addresses(workspace, make_file, printed):
    case = workspace.create_case("Links", "Ann")
    for name, content in (
        ("a.txt", b"http://one.example.com/a http://two.example.com/"),
        ("b.txt", b"http://one.example.com/b"),
        ("c.txt", b"http://two.example.com/ http://one.example.com/"),
        ("d.txt", b"http://three.example.com/"),
    ):
        item = workspace.add_evidence(case.number, make_file(name, content))
        workspace.analyze_evidence(case.number, item.label)
    workspace.create_report(case.number)
    assert printed["shared"] == [
        {"address": "one[.]example[.]com", "items": ["E001", "E002", "E003"]},
        {"address": "two[.]example[.]com", "items": ["E001", "E003"]},
    ]


def test_bytes_around_the_evidence_are_shown(workspace, make_file, printed, settings):
    case = workspace.create_case("Bytes", "Ann")
    content = b"\n" * 1000 + b"vssadmin delete shadows /all"
    for name, ending in (("a.bat", b""), ("b.bat", b" /quiet")):
        item = workspace.add_evidence(case.number, make_file(name, content + ending))
        workspace.analyze_evidence(case.number, item.label)
    (stored,) = settings.evidence_dir.rglob("E002.evidence")
    stored.chmod(0o600)
    stored.write_bytes(content.replace(b"shadows", b"nothing") + b" /quiet")
    workspace.create_report(case.number)

    kept, changed = (item["excerpt"] for item in printed["items"])
    assert kept["finding"] == "yara.builtin.behaviour.deletes_backups"
    assert kept["first"] <= 1000 <= kept["last"] == len(content) - 1
    assert kept["marks"] == [
        {"level": "high", "name": "Command that deletes Windows backups", "offset": 1000}
    ]
    shown = " ".join(run["hex"] for row in kept["rows"] for run in row["runs"])
    assert bytes.fromhex(shown) == content[kept["first"] :]
    assert changed is None  # Bytes that changed after the analysis prove nothing.


@pytest.mark.parametrize(
    "name", ["a" * 250, "1." * 125, "W" * 250, "\u0928\u092e" * 125, "a/" * 125]
)
def test_long_text_stays_inside_the_page(workspace, case, printed, name):
    import typst

    workspace.create_report(case.number)
    printed["case"].update(title=name, examiner=name, description=[name])
    printed["conclusion"] = [name]
    for item in printed["items"]:
        item.update(name=name, path=name, main_reason=name)
        for finding in item["findings"]:
            finding.update(title=name, why=name, code=name)
            for entry in finding["evidence"]:
                entry.update(detail=name, trail=[name])
        item["links"] = [{"value": name, "note": name, "trail": [name], "offset": None}]
        item["metadata"] = [{"name": name, "value": name, "trail": [name]}]
    for entry in printed["log"]:
        entry.update(actor=name, text=name)
    for number, tick in enumerate(printed["timeline"]["chart"]["ticks"][-2:]):
        tick.update(position=0.8 + number * 0.195, name="2026-12-28 07:40")

    template = resources.files("tracestatics").joinpath("report.typ").read_bytes()
    pages = typst.compile(template, sys_inputs={"data": json.dumps(printed)}, format="png", ppi=36)
    for number, page in enumerate(pages[1:], start=2):  # The cover is black to the edge.
        picture = Image.open(io.BytesIO(page)).convert("L")
        width, height = picture.size
        for margin in ((width - 24, 0, width, height), (0, height - 12, width, height)):
            assert picture.crop(margin).getextrema()[0] > 250, f"page {number} runs off"


# --- Wording ----------------------------------------------------------------------------


def test_summary_sentences(workspace, case):
    high, clean = (item.analysis for item in workspace.list_evidence(case.number))
    low = dataclasses.replace(
        high, findings=[dataclasses.replace(high.findings[0], severity=Severity.LOW)]
    )
    medium = dataclasses.replace(
        high, findings=[dataclasses.replace(high.findings[0], severity=Severity.MEDIUM)]
    )
    assert presentation.summary([low, low]) == "2 files. 2 are rated low."
    assert presentation.summary([high, low, None]) == (
        "3 files. 1 is rated high and 1 low. 1 has not been analyzed."
    )
    assert presentation.summary([high, medium, low, clean, None, None]) == (
        "6 files. 1 is rated high, 1 medium and 1 low. "
        "1 showed no suspicious signs. 2 have not been analyzed."
    )


def test_trace_follows_nested_parts():
    def finding(code, *parts):
        evidence = [Evidence("x", 0, part) for part in parts]
        return Finding(code, code, Severity.LOW, "", evidence, 1)

    root = presentation.trace(
        "a.zip", [finding("one", "b > c", "b > c"), finding("two", None, "b")]
    )
    assert [item.code for item in root.findings] == ["two"]
    assert [item.code for item in root.inside["b"].findings] == ["two"]
    assert [item.code for item in root.inside["b"].inside["c"].findings] == ["one"]


# --- Uploads and the database upgrade ---------------------------------------------------


def test_upload_records_only_what_the_browser_told(workspace, settings):
    case = workspace.create_case("Upload", "Ann")
    item = workspace.add_upload(case.number, io.BytesIO(b"hello"), "C:\\fakepath\\a.txt", 1.5)
    assert item.original_name == "a.txt"
    assert item.original_path is None
    assert item.source_modified_at.startswith("1970-01-01T00:00:01.5")
    other = workspace.add_upload(case.number, io.BytesIO(b"other"), "../../b.txt", 1e300)
    assert (other.original_name, other.source_modified_at) == ("b.txt", None)
    assert workspace.verify_case(case.number).intact
    small = dataclasses.replace(settings, max_file_bytes=4)
    with Workspace(small) as limited, pytest.raises(IntakeError, match="larger than"):
        limited.add_upload(case.number, io.BytesIO(b"hello again"), "c.txt")
    assert len(list(settings.evidence_dir.rglob("*"))) == 3  # The case folder and two files.


def test_older_databases_are_upgraded_without_losing_anything(settings, make_file):
    settings.data_dir.mkdir()
    old = sqlite3.connect(settings.database_path)
    for script in database.MIGRATIONS[:2]:
        old.executescript(script)
    old.execute("PRAGMA user_version = 2")
    old.execute("INSERT INTO cases VALUES (1, 'TS-2026-0001', 't', 'e', '', 'now')")
    values = "1, 1, 'E001', 'a', '/a', 'm', 'c', 'r', 5, 'x', 'y', 'z', NULL, NULL"
    old.execute(f"INSERT INTO evidence VALUES ({values})")
    old.commit()
    old.close()
    with Workspace(settings) as workspace:
        item = workspace.get_evidence("TS-2026-0001", "E001")
        assert (item.original_path, item.source_modified_at, item.sha256) == ("/a", "m", "z")
        assert workspace.add_evidence("TS-2026-0001", make_file("b", b"b")).label == "E002"


def test_timeline_section(workspace, make_file, printed):
    core = "<p><created>2019-03-04T09:00:00Z</created><modified>2018-01-01T09:00:00Z</modified></p>"
    case = workspace.create_case("Dates", "Ann")
    for name, content in (
        ("a.docx", samples.document("docx", {"docProps/core.xml": core})),
        ("b.txt", b"hello"),
    ):
        item = workspace.add_evidence(case.number, make_file(name, content))
        workspace.analyze_evidence(case.number, item.label)
    workspace.create_report(case.number)
    history = printed["timeline"]
    assert history["summary"] == "In 1 file, dates contradict each other."
    (found,) = history["contradictions"]
    assert (found["item"], found["title"]) == ("E001", "Last saved before it was created")
    assert [entry["disputed"] for entry in history["dates"][:3]] == [True, True, False]
    assert [entry["contradictions"] for entry in printed["items"]] == [[found["title"]], []]
    assert history["chart"]["rows"][0]["spans"]


def test_dates_outside_the_picture_and_long_timelines(workspace, make_file, printed, monkeypatch):
    monkeypatch.setattr(report, "MAX_DATES", 4)
    monkeypatch.setattr(report, "MAX_CHART_ROWS", 1)
    core = "<p><created>1601-01-01T00:00:00Z</created></p>"
    case = workspace.create_case("Dates", "Ann")
    for name in ("a.docx", "b.docx"):
        content = samples.document("docx", {"docProps/core.xml": core, name: name})
        item = workspace.add_evidence(case.number, make_file(name, content))
        workspace.analyze_evidence(case.number, item.label)
    workspace.create_report(case.number)
    assert len(printed["timeline"]["dates"]) == 4
    file_created_is_known = hasattr(os.stat(__file__), "st_birthtime")  # Not on Linux.
    assert printed["timeline"]["dates_left_out"] == (4 if file_created_is_known else 2)
    assert printed["timeline"]["chart"]["rows_left_out"] == 1
    assert printed["timeline"]["chart"]["outside"] == 1
