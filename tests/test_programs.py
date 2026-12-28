import os
import random
from datetime import UTC, datetime

import pytest

from tracestatics import programs, samples
from tracestatics.analyze import analyze_file
from tracestatics.findings import Analysis, Evidence, Severity
from tracestatics.samples import CODE, DATA
from tracestatics.yara_rules import load_rules

RULES = load_rules()
WRITABLE = 0x80000000
MICROSOFT = {"CompanyName": "Microsoft Corporation"}
POWERSHELL = {"OriginalFilename": "PowerShell.EXE.MUI", **MICROSOFT}
NOISE = random.Random(5).randbytes(8192)


@pytest.fixture
def analyze(make_file):
    def run(content: bytes, name: str = "a.exe") -> Analysis:
        return analyze_file(make_file("stored", content), name, RULES)

    return run


def found(analysis: Analysis) -> dict[str, str]:
    return {item.code: str(item.severity) for item in analysis.findings}


def metadata(analysis: Analysis) -> dict[str, str]:
    return {item.name: item.value for item in analysis.metadata}


def details(analysis: Analysis, code: str) -> list[str]:
    finding = next(item for item in analysis.findings if item.code == code)
    return [entry.detail for entry in finding.evidence]


def test_ordinary_program_shows_its_structure_and_nothing_suspicious(analyze):
    imports = {"KERNEL32.dll": ["CreateFileW", "RegSetValueExW", "CreateProcessW"]}
    analysis = analyze(
        samples.program(imports, {"ProductName": "Paint", **MICROSOFT}, built=1700000000)
    )
    assert analysis.level is None
    assert found(analysis) == {"program_functions": "info", "program_layout": "info"}
    assert details(analysis, "program_functions") == [
        "Change the registry: RegSetValueExW",
        "Start other programs: CreateProcessW",
    ]
    assert details(analysis, "program_layout")[0].startswith(
        ".text: 512 bytes, entropy 0.0, can run"
    )
    values = metadata(analysis)
    assert values["Built"] == "2023-11-14T22:13:20Z"
    assert values["Product"] == "Paint"
    assert values["Runs on"] == "64-bit Windows, opens windows"
    assert values["Signature"] == "None"


@pytest.mark.parametrize(
    ("options", "expected"),
    [
        ({"built": 1700000000, "repeatable": True}, "Left out on purpose"),
        ({"built": 0x2A425E19}, "Old Delphi versions"),
        ({"built": 0}, "Not recorded"),
    ],
)
def test_build_dates_that_are_not_dates_are_not_used(analyze, options, expected):
    values = metadata(analyze(samples.program(**options)))
    assert "Built" not in values
    assert expected in values["Build date"]


@pytest.mark.parametrize(
    ("name", "version", "expected"),
    [
        ("svchost.exe", {"CompanyName": "Example"}, "imitates_windows_program"),
        ("SVCHOST.EXE", None, "imitates_windows_program"),
        ("svchost.exe", MICROSOFT, None),
        ("tool.exe", None, None),
        ("report.exe", POWERSHELL, "renamed_windows_tool"),
        ("powershell.exe", POWERSHELL, None),
        ("report.exe", {"OriginalFilename": "setup.exe"}, None),
    ],
)
def test_borrowed_names(analyze, name, version, expected):
    codes = found(analyze(samples.program(version=version), name))
    borrowed = {"imitates_windows_program", "renamed_windows_tool"} & set(codes)
    assert borrowed == ({expected} if expected else set())
    if expected:
        assert codes[expected] == "medium"


def test_a_part_without_a_name_is_not_accused_of_borrowing_one(analyze):
    """A program found behind a picture has only a description, such as "appended content"."""
    inner = samples.program(version={"OriginalFilename": "cmd.exe", **MICROSOFT})
    assert "renamed_windows_tool" not in found(analyze(samples.FULL_PNG + inner, "a.png"))


def test_a_program_inside_an_archive_is_judged_by_its_own_name(analyze):
    codes = found(analyze(samples.zipped({"tools/lsass.exe": samples.program()}), "a.zip"))
    assert codes["imitates_windows_program"] == "medium"


@pytest.mark.parametrize(
    ("sections", "expected"),
    [
        ({".text": (NOISE, CODE)}, {"packed_program": "low"}),
        ({".text": (NOISE[:100], CODE)}, {}),  # Too short to measure.
        ({".text": (b"\xc3" * 512, CODE | WRITABLE)}, {"rewrites_itself": "low"}),
        ({".vmp0": (b"\xc3" * 512, CODE)}, {"protected_program": "medium"}),
        ({".aspack": (b"\xc3" * 512, CODE)}, {"packed_with_known_tool": "low"}),
        ({".text": (b"\xc3" * 512, CODE), ".rsrc": (b"text " * 4000, DATA)}, {}),
    ],
)
def test_unusual_sections(analyze, sections, expected):
    codes = found(analyze(samples.program(sections=sections)))
    assert {code: level for code, level in codes.items() if level != "info"} == expected


def test_hidden_functions(analyze):
    few = samples.program({"KERNEL32.dll": ["LoadLibraryA", "GetProcAddress"]})
    assert found(analyze(few))["hides_its_functions"] == "low"
    many = [f"Function{number}" for number in range(20)]
    normal = samples.program({"KERNEL32.dll": ["LoadLibraryA", "GetProcAddress", *many]})
    assert "hides_its_functions" not in found(analyze(normal))


def test_dotnet_programs_are_not_judged_by_their_single_import(analyze):
    analysis = analyze(samples.program({"mscoree.dll": ["_CorExeMain"]}))
    assert metadata(analysis)["Made with"] == "Microsoft .NET"
    assert any(".NET" in limit for limit in analysis.limits)


def test_data_behind_a_program_is_only_information(analyze):
    archive = samples.zipped({"readme.txt": b"hello"})
    analysis = analyze(samples.program(after=archive))
    assert analysis.level is None
    assert found(analysis)["data_after_program"] == "info"
    assert analysis.parts_examined == 3  # The program, the archive and the text in it.


def test_incomplete_program(analyze):
    assert found(analyze(samples.program()[:-100]))["incomplete_program"] == "low"


# --- Signatures. The YARA engine checks them, so these tests start from its answer. ------


class Recorder:
    def __init__(self):
        self.findings, self.values, self.limits = {}, [], []

    def add(self, code, _title, severity, _why, evidence):
        self.findings[code] = (severity, [entry.detail for entry in evidence])

    def here(self, detail, offset=None):
        return Evidence(detail, offset)

    def describe(self, name, value):
        self.values.append((name, value))

    def not_covered(self, note):
        self.limits.append(note)


def judge(**changes) -> Recorder:
    signature = {
        "subject": "/C=IN/O=Example Ltd/CN=Example Signing",
        "issuer": "/C=US/O=Trust/CN=Trust Root",
        "digest": "aa",
        "file_digest": "aa",
        "verified": True,
        "countersignatures": [{"sign_time": datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)}],
    }
    recorder = Recorder()
    programs._signature({"signatures": [signature | changes]}, recorder)
    return recorder


def test_good_signature():
    recorder = judge()
    assert recorder.findings == {}
    assert recorder.values == [("Signed by", "Example Signing"), ("Signed", "2026-01-02T03:04:05Z")]
    assert "not checked" in recorder.limits[0]


def test_signature_of_other_content():
    severity, evidence = judge(file_digest="bb", verified=False).findings["broken_signature"]
    assert severity == Severity.MEDIUM
    assert evidence == [
        "Signed by: Example Signing",
        "Hash that was signed: aa",
        "Hash of this program: bb",
    ]


def test_signature_that_vouches_for_itself():
    recorder = judge(issuer="/C=IN/O=Example Ltd/CN=Example Signing")
    assert recorder.findings["self_signed_program"][0] == Severity.LOW


def test_signature_that_could_not_be_checked():
    recorder = judge(verified=False)
    assert recorder.findings == {}
    assert "could not be checked" in recorder.limits[1]


# --- Hostile files ----------------------------------------------------------------------


def test_damaged_programs_never_stop_the_analysis(analyze):
    good = samples.program({"a.dll": ["LoadLibraryA"]}, MICROSOFT, built=5, repeatable=True)
    chance = random.Random(1)
    for _ in range(150):
        data = bytearray(good)
        for _ in range(chance.randrange(1, 12)):
            data[chance.randrange(0x40, 0x600)] = chance.randrange(256)
        analyze(bytes(data[: chance.randrange(0x90, len(data) + 1)]))


def test_text_from_a_program_is_cut_and_cannot_hide_characters(analyze):
    analysis = analyze(samples.program(version={"CompanyName": "A\u202eB" + "x" * 5000}))
    assert len(metadata(analysis)["Company"]) < 1000


def test_real_random_data_with_a_program_start(analyze):
    start = b"MZ" + bytes(58) + (0x80).to_bytes(4, "little") + bytes(64) + b"PE\x00\x00"
    analyze(start + os.urandom(3000))
