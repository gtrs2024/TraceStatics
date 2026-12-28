import base64
import io
import zlib

import pikepdf
import pytest
from pikepdf import Array, Dictionary, Name, String

from tracestatics import pdf as pdf_module
from tracestatics import samples
from tracestatics.analyze import analyze_file
from tracestatics.findings import Analysis
from tracestatics.yara_rules import load_rules

RULES = load_rules()


def script():
    """Objects belong to one document, so every test needs new ones."""
    return Dictionary(S=Name.JavaScript, JS=String("app.alert('hello');"))


@pytest.fixture
def analyze(make_file):
    def run(content: bytes, name: str = "a.pdf") -> Analysis:
        return analyze_file(make_file("stored", content), name, RULES)

    return run


def build(change=None, **save) -> bytes:
    """A one-page PDF. Objects are compressed, as modern programs write them."""
    document = pikepdf.new()
    document.add_blank_page()
    if change:
        change(document)
    buffer = io.BytesIO()
    save.setdefault("object_stream_mode", pikepdf.ObjectStreamMode.generate)
    document.save(buffer, **save)
    return buffer.getvalue()


def on_root(**entries):
    def change(document):
        for key, value in entries.items():
            document.Root[f"/{key}"] = document.make_indirect(value())

    return change


def found(analysis: Analysis) -> dict[str, str]:
    return {item.code: str(item.severity) for item in analysis.findings}


def metadata(analysis: Analysis) -> dict[str, str]:
    return {item.name: item.value for item in analysis.metadata}


def link_on_page(make_action):
    def change(document):
        note = Dictionary(Type=Name.Annot, Subtype=Name.Link, Rect=Array([0, 0, 9, 9]))
        note.A = make_action()
        document.pages[0].Annots = Array([document.make_indirect(note)])

    return change


@pytest.mark.parametrize(
    ("change", "expected"),
    [
        (None, {}),
        (link_on_page(script), {"pdf_javascript": "low"}),
        (
            on_root(OpenAction=script),
            {"pdf_javascript": "low", "pdf_automatic_javascript": "medium"},
        ),
        (
            on_root(
                Names=lambda: Dictionary(
                    JavaScript=Dictionary(Names=Array([String("a"), script()]))
                )
            ),
            {"pdf_javascript": "low", "pdf_automatic_javascript": "medium"},
        ),
        (
            link_on_page(
                lambda: Dictionary(
                    S=Name.Launch, Win=Dictionary(F=String("cmd.exe"), P=String("/c calc.exe"))
                )
            ),
            {"pdf_launch": "high"},
        ),
        (
            on_root(OpenAction=lambda: Dictionary(S=Name.URI, URI=String("https://example.com/"))),
            {"pdf_automatic_link": "medium"},
        ),
        (
            link_on_page(
                lambda: Dictionary(S=Name.SubmitForm, F=String("https://example.com/form"))
            ),
            {"pdf_submits_form": "low"},
        ),
        (
            link_on_page(lambda: Dictionary(S=Name.GoToR, F=String("\\\\server\\share\\a.pdf"))),
            {"network_share": "medium"},
        ),
        (on_root(AcroForm=lambda: Dictionary(XFA=String("x"))), {"pdf_xfa_form": "low"}),
    ],
    ids="clean click-script open-script named-script launch open-link form share xfa".split(),
)
def test_active_content(analyze, change, expected):
    assert found(analyze(build(change))) == expected


def test_opening_at_a_page_position_is_harmless(analyze):
    def change(document):
        document.Root.OpenAction = Array([document.pages[0].obj, Name.Fit])

    assert found(analyze(build(change))) == {}


def test_page_open_trigger_and_chained_action(analyze):
    def change(document):
        first = Dictionary(S=Name.GoTo, D=Array([]), Next=script())
        document.pages[0].AA = Dictionary(O=first)

    assert found(analyze(build(change)))["pdf_automatic_javascript"] == "medium"


def test_compressed_script_is_extracted_and_searched(analyze):
    def change(document):
        code = b"var x = unescape('" + b"%u9090" * 30 + b"'); Collab.getIcon(x);"
        document.Root.OpenAction = Dictionary(S=Name.JavaScript, JS=document.make_stream(code))

    data = build(change, compress_streams=True)
    assert b"Collab" not in data
    result = found(analyze(data))
    assert result["yara.builtin.documents.pdf_reader_exploit"] == "high"
    assert result["yara.builtin.documents.script_carries_machine_code"] == "high"


def test_link_inside_compressed_objects_is_found_with_its_place(analyze):
    data = build(link_on_page(lambda: Dictionary(S=Name.URI, URI=String("http://8.8.8.8/a.exe"))))
    assert b"8.8.8.8" not in data
    analysis = analyze(data)
    assert found(analysis) == {"link_to_ip_address": "medium", "link_to_program": "medium"}
    (link,) = analysis.indicators
    assert link.value == "http://8.8.8.8/a.exe"
    assert link.evidence[0].part.startswith("object ")


def test_disguised_name(analyze):
    data = build(on_root(OpenAction=script), object_stream_mode=pikepdf.ObjectStreamMode.disable)
    data = data.replace(b"/JavaScript", b"/J#61vaScript")
    result = found(analyze(data))
    assert result["pdf_disguised_name"] == "high"
    assert "pdf_automatic_javascript" in result


def attachment(name: str, content: bytes):
    def change(document):
        document.attachments[name] = pikepdf.AttachedFileSpec(document, content, filename=name)

    return change


def test_attachments_are_examined(analyze):
    assert found(analyze(build(attachment("data.csv", b"a,b\n1,2\n")))) == {"attached_file": "low"}
    assert found(analyze(build(attachment("setup.exe", samples.pe())))) == {
        "attached_file": "low",
        "program_inside_file": "high",
    }
    macro = samples.macro_document({"M": 'Sub AutoOpen()\nShell "calc.exe"\nEnd Sub'})
    result = found(analyze(build(attachment("invoice.docm", macro))))
    assert result["macro_attack_pattern"] == "high"


def test_file_stored_without_being_listed(analyze):
    def change(document):
        document.Root.Extra = document.make_stream(samples.zipped({"a.txt": "hello"}))

    assert found(analyze(build(change))) == {"pdf_undeclared_file": "medium"}


def test_password_protection(analyze):
    locked = build(encryption=pikepdf.Encryption(user="secret", owner="secret"))
    analysis = analyze(locked)
    assert found(analysis) == {"encrypted_document": "low"}
    assert "was not examined" in analysis.limits[0]

    restricted = build(on_root(OpenAction=script), encryption=pikepdf.Encryption(owner="secret"))
    analysis = analyze(restricted)
    assert "pdf_automatic_javascript" in found(analysis)
    assert "Encryption" in metadata(analysis)


def test_metadata(analyze):
    def change(document):
        document.docinfo["/Author"] = "Ann"
        document.docinfo["/Creator"] = "Writer"
        document.docinfo["/CreationDate"] = "D:20260102030405+05'30'"
        document.docinfo["/ModDate"] = "D:20260103"

    result = metadata(analyze(build(change)))
    assert result["Author"] == "Ann"
    assert result["Program"] == "Writer"
    assert result["Created"] == "2026-01-02T03:04:05+05:30"
    assert result["Modified"] == "2026-01-03T00:00:00"
    assert result["Pages"] == "1"
    assert "Saved versions" not in result


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("D:20260102030405Z", "2026-01-02T03:04:05+00:00"),
        ("D:20260102030405-08'00", "2026-01-02T03:04:05-08:00"),
        ("2026", "2026-01-01T00:00:00"),
        ("D:20261399", "D:20261399"),
        ("last Tuesday", "last Tuesday"),
        ("", ""),
    ],
)
def test_dates(text, expected):
    assert pdf_module._date(text) == expected


def test_later_saves_are_counted(analyze):
    first = build(object_stream_mode=pikepdf.ObjectStreamMode.disable)
    start = first.rindex(b"startxref")
    again = first + b"\n" + first[first.rindex(b"trailer") : start] + first[start:]
    assert metadata(analyze(again))["Saved versions"] == "2"
    fast = build(linearize=True)
    assert "Saved versions" not in metadata(analyze(fast))


def test_damaged_pdf_is_still_searched(analyze):
    hidden = zlib.compress(b"app.launchURL('http://8.8.8.8/x');")
    data = b"%PDF-1.7\n1 0 obj\n<< /Length 9 >>\nstream\n" + hidden + b"\nendstream\nbroken"
    analysis = analyze(data)
    result = found(analysis)
    assert result["damaged_pdf"] == "low"
    assert result["link_to_ip_address"] == "medium"
    assert "only its raw data was searched" in analysis.limits[-1]
    assert analyze(data) == analysis, "the same file must always give the same result"


def test_cut_and_corrupted_files_are_not_fatal(analyze):
    good = build(on_root(OpenAction=script))
    for length in range(9, len(good), max(1, len(good) // 40)):
        analyze(good[:length])
    for position in range(9, len(good), max(1, len(good) // 40)):
        broken = bytearray(good)
        broken[position : position + 4] = b"\xff\x00<<"
        analyze(bytes(broken))


def test_stream_that_expands_enormously_is_stopped():
    document = pikepdf.new()
    small = document.make_stream(b"")
    small.write(zlib.compress(bytes(50_000_000)), filter=Name.FlateDecode)
    assert pdf_module._read_stream(small, 1_000_000) is None
    assert len(pdf_module._read_stream(small, 1_000, partial=True)) == 1_000


@pytest.mark.parametrize(
    ("filters", "encode"),
    [
        ([], lambda data: data),
        ([Name.FlateDecode], zlib.compress),
        ([Name.ASCIIHexDecode], lambda data: data.hex(" ").encode() + b">"),
        (
            [Name.ASCII85Decode, Name.FlateDecode],
            lambda data: base64.a85encode(zlib.compress(data)) + b"~>",
        ),
    ],
    ids="plain flate hex chained".split(),
)
def test_stream_encodings(filters, encode):
    document = pikepdf.new()
    stream = document.make_stream(b"")
    stream.write(encode(b"some text"), filter=Array(filters) if filters else None)
    assert pdf_module._read_stream(stream, 1_000) == b"some text"
