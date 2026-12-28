import base64
import gzip
import os

import pytest

from tracestatics import samples, unpack
from tracestatics.analyze import analyze_file
from tracestatics.findings import Analysis, Evidence, Finding, FindingCollector, Severity
from tracestatics.yara_rules import load_rules

RULES = load_rules()
COMMAND = "vssadmin delete shadows /all"


@pytest.fixture
def analyze(make_file):
    def run(name: str, content: bytes) -> Analysis:
        return analyze_file(make_file("stored", content), name, RULES)

    return run


def found(analysis: Analysis) -> dict[str, str]:
    return {item.code: str(item.severity) for item in analysis.findings}


@pytest.mark.parametrize(
    ("name", "content", "expected"),
    [
        ("invoice.pdf.exe", samples.pe(), {"double_extension": "high"}),
        ("invoice.pdf", samples.pe(), {"disguised_program": "high"}),
        ("update.dat", samples.pe(), {"program_with_odd_extension": "medium"}),
        ("report.docx", samples.office("docm"), {"disguised_macro_document": "medium"}),
        ("table.xls", b"<html><table></table></html>", {"disguised_script": "medium"}),
        ("photo.png", samples.FULL_JPEG, {"wrong_extension": "low"}),
        ("a\u202egnp.exe", samples.pe(), {"text_direction_control": "high"}),
        ("a.pdf", b"HIDDEN DATA" + samples.PDF, {"data_before_pdf_header": "medium"}),
        ("a.png", samples.FULL_PNG + b"plain words are here", {"appended_data": "low"}),
        ("a.jpg", samples.FULL_JPEG * 2, {"appended_media": "info"}),
        ("a.docx", samples.ole("EncryptedPackage"), {"encrypted_document": "low"}),
        ("a.xyz", os.urandom(5000), {"unreadable_data": "low"}),
        ("setup.exe", samples.pe() + os.urandom(50_000), {"packed_program": "low"}),
        ("setup.exe", samples.pe() + samples.pe(), {"contains_program": "low"}),
        ("a.txt", b"text " + samples.EICAR, {"yara.builtin.programs.eicar_test_file": "high"}),
    ],
)
def test_single_problem_gives_exactly_one_finding(analyze, name, content, expected):
    assert found(analyze(name, content)) == expected


@pytest.mark.parametrize(
    ("name", "content"),
    [
        ("notes.txt", b"Just a normal note about lunch.\n"),
        ("photo.png", samples.FULL_PNG),
        ("photo.jpg", samples.FULL_JPEG),
        ("paper.pdf", samples.PDF),
        ("letter.docx", samples.office("docx")),
        ("program.exe", samples.pe()),
        ("files.zip", samples.zipped({"a.txt": "hello", "b/c.csv": "1,2"})),
        ("empty.txt", b""),
    ],
)
def test_ordinary_files_have_no_findings(analyze, name, content):
    analysis = analyze(name, content)
    assert analysis.findings == []
    assert analysis.level is None
    assert analysis.limits == []


def test_program_after_an_image(analyze):
    analysis = analyze("cat.png", samples.FULL_PNG + samples.pe())
    assert found(analysis) == {"appended_program": "high", "program_inside_file": "high"}
    assert analysis.findings[0].evidence[0].offset == len(samples.FULL_PNG)


def test_archive_after_an_image_is_opened(analyze):
    archive = samples.zipped({"run.bat": COMMAND})
    analysis = analyze("cat.jpg", samples.FULL_JPEG + archive)
    assert found(analysis)["appended_archive"] == "medium"
    rule = next(item for item in analysis.findings if "deletes_backups" in item.code)
    assert rule.evidence[0].part == "data after the end of the JPEG image > run.bat"


def test_compressed_content_of_a_document_is_searched(analyze):
    document = samples.zipped(
        {
            "[Content_Types].xml": f'<Override ContentType="{samples.CONTENT_TYPES["docx"]}"/>',
            "word/_rels/a.rels": 'Target="http://8.8.8.8/evil.exe"',
        }
    )
    assert b"8.8.8.8" not in document
    analysis = analyze("letter.docx", document)
    assert found(analysis) == {"link_to_ip_address": "medium", "link_to_program": "medium"}
    assert analysis.indicators[0].evidence[0].part == "word/_rels/a.rels"


def test_program_inside_a_document_is_serious_but_normal_in_an_archive(analyze):
    kind = f'<Override ContentType="{samples.CONTENT_TYPES["docx"]}"/>'
    document = samples.zipped({"[Content_Types].xml": kind, "word/a.bin": samples.pe()})
    assert found(analyze("a.docx", document)) == {"program_inside_file": "high"}
    archive = samples.zipped({"tools/run.exe": samples.pe()})
    assert found(analyze("a.zip", archive)) == {"contains_program": "low"}


def test_program_is_judged_by_what_directly_carries_it(analyze):
    kind = f'<Override ContentType="{samples.CONTENT_TYPES["docx"]}"/>'
    document = samples.zipped({"[Content_Types].xml": kind, "word/a.bin": samples.pe()})
    in_archive = analyze("a.zip", samples.zipped({"letter.docx": document}))
    assert found(in_archive) == {"program_inside_file": "high"}

    behind_image = samples.FULL_PNG + samples.zipped({"invoice.pdf.exe": samples.pe()})
    assert found(analyze("a.png", behind_image)) == {
        "double_extension": "high",
        "program_inside_file": "high",
        "appended_archive": "medium",
    }


def test_disguised_entry_in_an_archive(analyze):
    archive = samples.zipped({"docs/invoice.pdf.exe": samples.pe()})
    analysis = analyze("a.zip", archive)
    assert found(analysis) == {"double_extension": "high", "contains_program": "low"}
    assert analysis.findings[0].evidence[0].part == "docs/invoice.pdf.exe"


def test_encoded_program_and_command(analyze):
    script = b"$x = '" + base64.b64encode(samples.pe()) + b"'"
    assert found(analyze("a.ps1", script)) == {"program_encoded_as_text": "high"}

    command = base64.b64encode(COMMAND.encode("utf-16-le"))
    analysis = analyze("a.bat", b"powershell -enc " + command)
    assert found(analysis) == {
        "yara.builtin.behaviour.deletes_backups": "high",
        "encoded_wide_text": "medium",
        "yara.builtin.scripts.powershell_encoded_command": "medium",
    }
    assert "vssadmin delete" in next(
        item.evidence[0].detail for item in analysis.findings if item.code == "encoded_wide_text"
    )


def test_nested_layers_are_followed(analyze):
    inner = samples.zipped({"run.bat": COMMAND})
    outer = gzip.compress(samples.zipped({"inner.zip": inner}))
    analysis = analyze("a.gz", outer)
    rule = next(item for item in analysis.findings if "deletes_backups" in item.code)
    assert rule.evidence[0].part == "decompressed content > inner.zip > run.bat"


def test_too_deep_nesting_is_reported_not_hidden(analyze):
    data = samples.zipped({"run.bat": COMMAND})
    for _ in range(8):
        data = samples.zipped({"inner.zip": data})
    analysis = analyze("a.zip", data)
    assert found(analysis) == {}
    assert "not examined" in analysis.limits[0]


def test_unpacking_is_limited(analyze, monkeypatch):
    monkeypatch.setattr(unpack, "MAX_PARTS", 10)
    archive = samples.zipped({f"{n}.txt": "hello" for n in range(30)})
    analysis = analyze("a.zip", archive)
    assert analysis.parts_examined == 10
    assert analysis.limits == ["21 inner parts were not examined: a safety limit applies."]


def test_decompression_bomb_is_reported_without_expanding_it(analyze):
    archive = samples.zipped({"big.txt": bytes(unpack.BOMB_BYTES + 1)})
    analysis = analyze("a.zip", archive)
    assert found(analysis) == {"decompression_bomb": "medium"}
    assert analysis.parts_examined == 1
    assert analysis.limits


def test_encrypted_archive(analyze):
    archive = bytearray(samples.zipped({"invoice.pdf.exe": samples.pe()}))
    archive[6] |= 1
    archive[archive.rfind(b"PK\x01\x02") + 8] |= 1
    assert found(analyze("a.zip", bytes(archive))) == {
        "double_extension": "high",
        "encrypted_archive": "low",
        "locked_program": "medium",
    }


def test_encrypted_archive_with_ordinary_files_stays_low(analyze):
    archive = bytearray(samples.zipped({"letter.pdf": samples.PDF}))
    archive[6] |= 1
    archive[archive.rfind(b"PK\x01\x02") + 8] |= 1
    assert found(analyze("a.zip", bytes(archive))) == {"encrypted_archive": "low"}


def test_result_survives_the_trip_from_the_worker(analyze):
    result = analyze("cat.jpg", samples.FULL_JPEG + samples.zipped({"a.bat": COMMAND}))
    assert Analysis.from_dict(result.to_dict()) == result


@pytest.mark.parametrize(
    "change",
    [
        {"entropy": 9},
        {"entropy": "high"},
        {"findings": [{"code": "x"}]},
        {"findings": 5},
        {"parts_examined": -1},
        {"limits": [1]},
        {"indicators": ["x"]},
        {"metadata": [{"name": "Author"}]},
        {"metadata": [{"name": "Author", "value": 5, "part": None}]},
    ],
)
def test_malformed_worker_answers_are_rejected(analyze, change):
    good = analyze("a.txt", b"hello").to_dict()
    with pytest.raises(ValueError, match="Malformed"):
        Analysis.from_dict({**good, **change})


def test_results_stored_before_metadata_existed_still_load(analyze):
    stored = analyze("a.txt", b"hello").to_dict()
    del stored["metadata"]
    assert Analysis.from_dict(stored).metadata == []


def test_repeated_findings_merge_and_keep_the_highest_severity():
    collector = FindingCollector()
    for number in range(15):
        severity = Severity.HIGH if number == 3 else Severity.LOW
        collector.add("a", f"title {severity}", severity, "why", [Evidence(str(number))])
    (merged,) = collector.results()
    assert (merged.severity, merged.title, merged.count) == (Severity.HIGH, "title high", 15)
    assert len(merged.evidence) == 10


def test_information_does_not_raise_the_level():
    note = Finding("a", "t", Severity.INFO, "w", [], 1)
    low = Finding("b", "t", Severity.LOW, "w", [], 1)
    assert Analysis([note], [], 0.0, 1, 0, "").level is None
    assert Analysis([note, low], [], 0.0, 1, 0, "").level == Severity.LOW
