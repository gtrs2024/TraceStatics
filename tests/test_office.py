import os
import time

import pytest

from tracestatics import samples
from tracestatics.analyze import analyze_file
from tracestatics.findings import Analysis
from tracestatics.macros import MacroModule, has_code, judge_macros
from tracestatics.yara_rules import load_rules

RULES = load_rules()


@pytest.fixture
def analyze(make_file):
    def run(name: str, content: bytes) -> Analysis:
        return analyze_file(make_file("stored", content), name, RULES)

    return run


def found(analysis: Analysis) -> dict[str, str]:
    return {item.code: str(item.severity) for item in analysis.findings}


def finding(analysis: Analysis, code: str):
    return next(item for item in analysis.findings if item.code == code)


def metadata(analysis: Analysis) -> dict[str, str]:
    return {item.name: item.value for item in analysis.metadata}


# --- Macros -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("code", "expected"),
    [
        ('Sub Greet()\nMsgBox "hello"\nEnd Sub', {"macros": "low"}),
        (
            'Sub AutoOpen()\nMsgBox "hello"\nEnd Sub',
            {"macros": "low", "macro_runs_automatically": "medium"},
        ),
        (
            'Sub Go()\nShell "calc.exe"\nEnd Sub',
            {"macros": "low", "macro_starts_programs": "medium"},
        ),
        ("Sub Go()\nShell command\nEnd Sub", {"macros": "low", "macro_starts_programs": "medium"}),
        (
            "Public Sub _\nAutoOpen()\nEnd Sub",
            {"macros": "low", "macro_runs_automatically": "medium"},
        ),
        ("' a comment that goes on _\nShell(x)\ny = 1", {"macros": "low"}),
        (
            'Sub AutoOpen()\nx = StrReverse("exe.clac")\nEnd Sub',
            {"macros": "low", "macro_runs_automatically": "medium", "macro_hides_text": "high"},
        ),
        (
            'Sub Go()\nSet x = CreateObject("MSXML2.XMLHTTP")\nEnd Sub',
            {"macros": "low", "macro_downloads": "medium"},
        ),
        (
            "Private Sub Document_Open()\nx = Shell(p, 0)\nEnd Sub",
            {"macros": "low", "macro_attack_pattern": "high"},
        ),
        (
            'Declare PtrSafe Function VirtualAlloc Lib "kernel32" (ByVal a As Long) As Long',
            {"macros": "low", "macro_machine_code": "high"},
        ),
        (
            'Sub Go()\nx = StrReverse("exe.clac")\nEnd Sub',
            {"macros": "low", "macro_hides_text": "medium"},
        ),
        (
            'Sub Go()\n\' AutoOpen would call Shell("x") here\nRem Sub AutoOpen()\ny = 1\nEnd Sub',
            {"macros": "low"},
        ),
        ("Option Explicit\n", {}),
        ("", {}),
    ],
)
def test_macro_code_is_judged(analyze, code, expected):
    assert found(analyze("a.docm", samples.macro_document({"Module1": code}))) == expected


def test_trigger_and_payload_in_different_modules_are_connected(analyze):
    modules = {
        "ThisDocument": "Private Sub Document_Open()\nModule2.Go\nEnd Sub",
        "Module2": 'Sub Go()\nCreateObject("WScript.Shell")\nEnd Sub',
    }
    pattern = finding(analyze("a.docm", samples.macro_document(modules)), "macro_attack_pattern")
    assert [item.part for item in pattern.evidence] == [
        "word/vbaProject.bin > macro ThisDocument.bas",
        "word/vbaProject.bin > macro Module2.bas",
    ]


def test_evidence_points_at_the_exact_place_in_the_macro(analyze):
    code = 'Sub AutoOpen()\n\' é\nShell "calc.exe"\nEnd Sub'
    item = finding(analyze("a.docm", samples.macro_document({"M": code})), "macro_attack_pattern")
    source = f'Attribute VB_Name = "M"\n{code}'.replace("\n", "\r\n").encode()
    assert item.evidence[1].detail.startswith("Starts programs: Shell")
    assert item.evidence[1].offset == source.index(b"Shell")


def test_macros_in_old_word_and_excel_files(analyze):
    macros = {"Module1": 'Sub Auto_Open()\nShell "calc.exe"\nEnd Sub'}
    word = {"WordDocument": bytes(100), **samples.vba_streams(macros, "Macros/")}
    excel = {
        "Workbook": samples.workbook_stream([(0, 0)]),
        **samples.vba_streams(macros, "_VBA_PROJECT_CUR/"),
    }
    expected = {"macros": "low", "macro_attack_pattern": "high"}
    assert found(analyze("a.doc", samples.ole_file(word))) == expected
    assert found(analyze("a.xls", samples.ole_file(excel))) == expected


def test_yara_rules_and_links_see_macro_code(analyze):
    code = 'Sub Go()\nx = "vssadmin delete shadows http://8.8.8.8/"\nEnd Sub'
    analysis = analyze("a.docm", samples.macro_document({"Module1": code}))
    assert found(analysis) == {
        "macros": "low",
        "link_to_ip_address": "medium",
        "yara.builtin.behaviour.deletes_backups": "high",
    }


def test_missing_macro_source(analyze):
    streams = {"WordDocument": bytes(100), "Macros/VBA/_VBA_PROJECT": bytes(50)}
    assert found(analyze("a.doc", samples.ole_file(streams))) == {"macro_source_missing": "high"}


def test_a_broken_stream_does_not_shield_the_macros(analyze, monkeypatch):
    def broken(*_):
        raise IndexError("deliberately broken")

    monkeypatch.setattr("tracestatics.office._inspect_xls_sheets", broken)
    monkeypatch.setattr("tracestatics.office._ole_metadata", broken)
    macros = samples.vba_streams({"M": 'Sub Auto_Open()\nShell "x"\nEnd Sub'}, "V/")
    analysis = analyze("a.xls", samples.ole_file({"Workbook": b"x", **macros}))
    assert found(analysis)["macro_attack_pattern"] == "high"
    assert len(analysis.limits) == 2


@pytest.mark.parametrize(
    "streams",
    [
        {"EncryptedPackage": bytes(64), "EncryptionInfo": bytes(64)},
        {"WordDocument": bytes(11) + b"\x01" + bytes(100)},
        {"Workbook": bytes.fromhex("2f000200") + b"\x00\x00"},
    ],
    ids=["new", "word", "excel"],
)
def test_password_protected_documents(analyze, streams):
    analysis = analyze("protected", samples.ole_file(streams))
    assert found(analysis) == {"encrypted_document": "low"}
    assert "was not examined" in analysis.limits[0]


def test_macro_document_inside_an_archive(analyze):
    inner = samples.macro_document({"M": 'Sub AutoOpen()\nShell "x.exe"\nEnd Sub'})
    analysis = analyze("a.zip", samples.zipped({"letter.docm": inner}))
    assert found(analysis)["macro_attack_pattern"] == "high"


# --- Excel 4.0 macros and data links ----------------------------------------------------


@pytest.mark.parametrize(
    ("sheets", "expected"),
    [
        ([(0, 0), (2, 0)], {}),
        ([(0, 0), (0, 1)], {"excel4_macros": "medium"}),
        ([(0, 0), (2, 1)], {"excel4_macros": "high"}),
    ],
)
def test_excel4_macro_sheets_in_old_workbooks(analyze, sheets, expected):
    data = samples.ole_file({"Workbook": samples.workbook_stream(sheets)})
    assert found(analyze("a.xls", data)) == expected


def test_excel4_macros_in_new_workbooks(analyze):
    workbook = (
        '<workbook><sheets><sheet name="A" state="veryHidden"/></sheets><definedNames>'
        '<definedName name="_xlnm.Auto_Open">Macro1!$A$1</definedName></definedNames></workbook>'
    )
    files = {"xl/workbook.xml": workbook, "xl/macrosheets/sheet1.xml": "<macrosheet/>"}
    assert found(analyze("a.xlsm", samples.document("xlsm", files))) == {
        "excel4_auto_run": "high",
        "excel4_macros": "medium",
        "very_hidden_sheet": "low",
    }


@pytest.mark.parametrize(
    ("service", "expected"),
    [("cmd", {"dde_command": "high"}), ("Bloomberg", {"live_data_link": "low"})],
)
def test_excel_data_links(analyze, service, expected):
    link = f'<externalLink><ddeLink ddeService="{service}" ddeTopic="/c calc"/></externalLink>'
    data = samples.document("xlsx", {"xl/externalLinks/externalLink1.xml": link})
    assert found(analyze("a.xlsx", data)) == expected


# --- Remote content ---------------------------------------------------------------------


@pytest.mark.parametrize(
    ("kind", "target", "expected"),
    [
        ("attachedTemplate", "http://example.com/t.dotm", {"remote_template": "high"}),
        ("attachedTemplate", r"\\server\share\t.dotm", {"remote_template": "high"}),
        ("attachedTemplate", "file://server/share/t.dotm", {"remote_template": "high"}),
        ("attachedTemplate", "file:///C:\\Users\\sample\\Normal.dotm", {}),
        ("oleObject", "https://example.com/a.html!", {"remote_object": "high"}),
        (
            "oleObject",
            "mhtml:http://example.com/a!x-usc:http://example.com/a",
            {"remote_object": "high"},
        ),
        ("image", "https://example.com/logo.png", {"remote_content": "low"}),
        ("image", r"\\server\share\logo.png", {"network_share": "medium"}),
        ("image", "file:///\\\\server\\share\\logo.png", {"network_share": "medium"}),
        ("hyperlink", "https://example.com/", {}),
        ("image", "media/image1.png", {}),
    ],
)
def test_relationships(analyze, kind, target, expected):
    files = {"word/_rels/settings.xml.rels": samples.relationship(kind, target)}
    analysis = analyze("a.docx", samples.document("docx", files))
    assert found(analysis) == expected


def test_template_path_is_kept_as_metadata(analyze):
    path = "file:///C:\\Users\\sample\\Normal.dotm"
    files = {"word/_rels/settings.xml.rels": samples.relationship("attachedTemplate", path)}
    assert metadata(analyze("a.docx", samples.document("docx", files)))["Template path"] == path


# --- Fields that run commands -----------------------------------------------------------

WORD = 'xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"'


def field_document(*pieces: str) -> bytes:
    runs = "".join(f"<w:r><w:instrText>{piece}</w:instrText></w:r>" for piece in pieces)
    begin, end = (f'<w:r><w:fldChar w:fldCharType="{kind}"/></w:r>' for kind in ("begin", "end"))
    body = f"<w:document {WORD}><w:body>{begin}{runs}{end}</w:body></w:document>"
    return samples.document("docx", {"word/document.xml": body})


def test_dde_field_split_into_pieces(analyze):
    analysis = analyze("a.docx", field_document("DD", "EAU", 'TO c:\\windows\\cmd.exe "/k calc"'))
    assert found(analysis) == {"dde_command": "high"}
    assert "cmd.exe" in finding(analysis, "dde_command").evidence[0].detail


def test_ordinary_fields_are_fine(analyze):
    assert found(analyze("a.docx", field_document("PAGE \\* MERGEFORMAT"))) == {}
    assert found(analyze("a.docx", field_document('REF added_section "DDEX"'))) == {}


@pytest.mark.parametrize("encoding", ["latin-1", "utf-16-le"])
def test_dde_field_in_an_old_document(analyze, encoding):
    text = 'text \x13 DDEAUTO c:\\\\cmd.exe "/k calc" \x14'.encode(encoding)
    data = samples.ole_file({"WordDocument": bytes(64) + text})
    assert found(analyze("a.doc", data)) == {"dde_command": "high"}


# --- Embedded files ---------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "content", "expected"),
    [
        ("notes.txt", b"hello there", {"attached_file": "low"}),
        ("run.js", b"var a = 1;", {"attached_file": "low", "attached_script": "high"}),
        ("setup.exe", samples.pe(), {"attached_file": "low", "program_inside_file": "high"}),
        (
            "invoice.pdf.exe",
            samples.pe(),
            {"attached_file": "low", "program_inside_file": "high", "double_extension": "high"},
        ),
    ],
)
def test_embedded_packages(analyze, name, content, expected):
    embedded = samples.ole_file({"\x01Ole10Native": samples.package(name, content)})
    analysis = analyze("a.docx", samples.document("docx", {"word/embeddings/o1.bin": embedded}))
    assert found(analysis) == expected
    assert metadata(analysis)["Attached file came from"] == f"C:\\Users\\sample\\{name}"


def test_equation_object(analyze):
    embedded = samples.ole_file({"Equation Native": bytes(64)})
    analysis = analyze("a.docx", samples.document("docx", {"word/embeddings/o1.bin": embedded}))
    assert found(analysis) == {"equation_object": "medium"}


# --- Rich Text --------------------------------------------------------------------------


def test_rich_text_package_that_loads_by_itself(analyze):
    data = samples.rtf_with_package("run.js", b"var a = 1;", "\\objupdate")
    assert found(analyze("a.rtf", data)) == {
        "attached_file": "low",
        "attached_script": "high",
        "rtf_auto_object": "high",
        "rtf_object": "low",
    }


def test_rich_text_template_and_metadata(analyze):
    data = (
        b"{\\rtf1{\\*\\template http://example.com/t.dotm}{\\info{\\author Sample Person}"
        b"{\\creatim\\yr2026\\mo2\\dy3\\hr4\\min5}}{\\*\\generator Msftedit 5.41;}text}"
    )
    analysis = analyze("a.rtf", data)
    assert found(analysis) == {"remote_template": "high"}
    assert metadata(analysis) == {
        "Author": "Sample Person",
        "Program": "Msftedit 5.41",
        "Created": "2026-02-03T04:05",
    }


@pytest.mark.parametrize(
    "target",
    [
        rb"\\\\server\\share\\t.dotm",
        rb"http\'3a//example.com/t.dotm",
        "".join(f"\\u{ord(letter)}?" for letter in "http://a.com/t").encode(),
    ],
    ids=["share", "hex", "unicode"],
)
def test_disguised_rich_text_template(analyze, target):
    analysis = analyze("a.rtf", b"{\\rtf1{\\*\\template " + target + b"}text}")
    assert found(analysis)["remote_template"] == "high"


def test_parts_are_recognised_whatever_they_are_called(analyze):
    field = '<w:document><w:fldSimple w:instr="DDE cmd /c calc"/></w:document>'
    field = field.replace("<w:document>", f"<w:document {WORD}>")
    book = '<workbook><definedName name="Auto_Open">A</definedName></workbook>'
    assert found(analyze("a.docx", samples.document("docx", {"odd/x.xml": field}))) == {
        "dde_command": "high"
    }
    assert found(analyze("a.xlsm", samples.document("xlsm", {"odd/x.xml": book}))) == {
        "excel4_auto_run": "high"
    }


def test_plain_rich_text_has_no_findings(analyze):
    assert found(analyze("a.rtf", b"{\\rtf1\\ansi An object lesson.}")) == {}


# --- Metadata and damage ----------------------------------------------------------------


def test_document_properties(analyze):
    core = (
        '<cp:coreProperties xmlns:cp="c" xmlns:dc="d" xmlns:dcterms="t">'
        "<dc:creator>Ann</dc:creator>"
        "<cp:lastModifiedBy>Bob</cp:lastModifiedBy>"
        "<dcterms:created>2026-01-02T03:04:05Z</dcterms:created><dc:title></dc:title>"
        "</cp:coreProperties>"
    )
    app = "<P><Application>Microsoft Office Word</Application><Company>X</Company></P>"
    files = {"docProps/core.xml": core, "docProps/app.xml": app}
    assert metadata(analyze("a.docx", samples.document("docx", files))) == {
        "Author": "Ann",
        "Last saved by": "Bob",
        "Created": "2026-01-02T03:04:05Z",
        "Program": "Microsoft Office Word",
        "Company": "X",
    }


def test_old_document_properties(analyze):
    stream = samples.summary_information("Zoë", "Microsoft Word 9.0")
    data = samples.ole_file({"WordDocument": bytes(64), "\x05SummaryInformation": stream})
    assert metadata(analyze("a.doc", data)) == {"Author": "Zoë", "Program": "Microsoft Word 9.0"}


def test_opendocument_properties_and_macros(analyze):
    meta = "<meta><initial-creator>Ann</initial-creator><generator>LibreOffice</generator></meta>"
    files = {
        "mimetype": "application/vnd.oasis.opendocument.text",
        "meta.xml": meta,
        "Basic/Standard/Module1.xml": "<module>Sub Main</module>",
    }
    analysis = analyze("a.odt", samples.zipped(files))
    assert metadata(analysis) == {"Author": "Ann", "Program": "LibreOffice"}
    assert found(analysis) == {"macros": "low"}


@pytest.mark.parametrize("encoding", ["utf-8", "utf-16"])
def test_xml_that_defines_entities_is_refused(analyze, encoding):
    bomb = '<!DOCTYPE a [<!ENTITY b "bbbb">]><a>&b;</a>'.encode(encoding)
    analysis = analyze("a.docx", samples.document("docx", {"docProps/core.xml": bomb}))
    assert "document type definition" in analysis.limits[0]


def test_damaged_documents_are_reported_not_fatal(analyze):
    good = samples.ole_file(
        {"WordDocument": bytes(64), **samples.vba_streams({"M": "Sub A()\nEnd Sub"}, "Macros/")}
    )
    for length in range(0, len(good), 97):
        analyze("a.doc", good[:length])
    for seed in range(40):
        broken = bytearray(good)
        for position, value in zip(os.urandom(20), os.urandom(20), strict=True):
            broken[(position * 53 + seed * 7) % len(broken)] = value
        analyze("a.doc", bytes(broken))
    document = samples.document("docx", {"word/_rels/a.rels": "<broken", "docProps/app.xml": "x"})
    assert len(analyze("a.docx", document).limits) == 2


@pytest.mark.parametrize("filler", ["\n", " \n", "private\n", "sub\n"])
def test_macros_full_of_empty_lines_are_read_quickly(filler):
    class Context:
        codes: list[str] = []  # noqa: RUF012 - one use only

        def add(self, code, *_):
            self.codes.append(code)

    code = filler * 100_000 + 'x\nPrivate Static Sub AutoOpen()\r\nShell "calc.exe"\r\nEnd Sub'
    start = time.perf_counter()
    assert has_code(code)
    judge_macros([MacroModule("M", code, "macro M")], Context())
    assert time.perf_counter() - start < 3
    assert "macro_attack_pattern" in Context.codes
    Context.codes.clear()


def test_long_empty_author_in_rich_text_is_read_quickly(analyze):
    start = time.perf_counter()
    analyze("a.rtf", b"{\\rtf1{\\info{\\author " + b" " * 3_000_000 + b"x")
    assert time.perf_counter() - start < 5
