import time

import pytest

from tracestatics import samples
from tracestatics.filetypes import FILE_TYPES
from tracestatics.identify import MATCH, MISMATCH, NOT_JUDGED, Identification, identify_file

MSI_CLASS_ID = bytes.fromhex("84100c0000000000c000000000000046")

RECOGNISED = [
    ("program.exe", samples.pe(), "pe_exe"),
    ("library.dll", samples.pe(dll=True), "pe_dll"),
    ("late-header.exe", samples.pe(pe_offset=100_000), "pe_exe"),
    ("old.exe", b"MZ" + bytes(100), "dos_exe"),
    ("tool.so", b"\x7fELF" + bytes(60), "elf"),
    ("lib.dylib", b"\xcf\xfa\xed\xfe" + bytes(60), "macho"),
    ("universal.dylib", b"\xca\xfe\xba\xbe\x00\x00\x00\x02" + bytes(60), "macho"),
    ("Main.class", b"\xca\xfe\xba\xbe\x00\x00\x00\x41" + bytes(60), "java_class"),
    ("a.lnk", bytes.fromhex("4c0000000114020000000000c000000000000046") + bytes(60), "lnk"),
    ("paper.pdf", samples.PDF, "pdf"),
    ("notes.rtf", b"{\\rtf1\\ansi hello}", "rtf"),
    ("photo.png", samples.PNG, "png"),
    ("photo.JPG", samples.JPEG, "jpeg"),
    ("a.gif", b"GIF89a" + bytes(20), "gif"),
    ("a.webp", b"RIFF\x00\x00\x00\x00WEBPVP8 ", "webp"),
    ("a.heic", b"\x00\x00\x00\x18ftypheic" + bytes(12), "heif"),
    ("a.bmp", b"BM" + bytes(12) + b"\x28\x00\x00\x00" + bytes(40), "bmp"),
    ("letter.doc", samples.ole("WordDocument"), "doc"),
    ("sheet.xls", samples.ole("Workbook"), "xls"),
    ("slides.ppt", samples.ole("PowerPoint Document"), "ppt"),
    ("locked.docx", samples.ole("EncryptedPackage"), "ooxml_encrypted"),
    ("setup.msi", samples.ole("Other", MSI_CLASS_ID), "msi"),
    *[(f"file.{kind}", samples.office(kind), kind) for kind in samples.CONTENT_TYPES],
    ("files.zip", samples.zipped({"a.txt": "hello"}), "zip"),
    ("app.jar", samples.zipped({"META-INF/MANIFEST.MF": "x"}), "jar"),
    (
        "text.odt",
        samples.zipped({"mimetype": "application/vnd.oasis.opendocument.text"}),
        "odf",
    ),
    ("page.html", b"<!DOCTYPE html><p>hi</p>", "html"),
    ("data.xml", b'<?xml version="1.0"?><a/>', "xml"),
    ("run.sh", b"#!/bin/sh\necho hi\n", "script"),
    ("run.ps1", b"Write-Output 'hi'\n", "script"),
    ("notes.txt", "naïve café ✓\n".encode(), "text"),
    ("utf16.txt", "hello".encode("utf-16"), "text"),
    ("stray-control.sh", b"#!/bin/sh\necho '\x01'\n", "script"),
    ("a.woff2", b"wOF2" + bytes(40), "font"),
    ("a.ttf", b"\x00\x01\x00\x00\x00\x0c" + bytes(6) + b"GDEF" + bytes(20), "font"),
    ("settings.plist", b"bplist00" + bytes(40), "bplist"),
]


@pytest.mark.parametrize(
    ("name", "content", "expected"), RECOGNISED, ids=[r[0] for r in RECOGNISED]
)
def test_recognises_type_and_accepts_its_extension(make_file, name, content, expected):
    result = identify_file(make_file(name, content), name)
    assert (result.type_id, result.extension_status) == (expected, MATCH)
    assert result.basis
    assert result.observations == []


@pytest.mark.parametrize(
    ("name", "content", "real_type"),
    [
        ("invoice.pdf", samples.pe(), "pe_exe"),
        ("holiday.jpg", samples.pe(), "pe_exe"),
        ("update.dat", samples.pe(), "pe_exe"),
        ("report.docx", samples.office("docm"), "docm"),
        ("report.docx", samples.zipped({"a.txt": "hello"}), "zip"),
        ("photo.png", samples.JPEG, "jpeg"),
        ("paper.pdf", b"just some text\n", "text"),
        ("table.xls", b"<html><table></table></html>", "html"),
    ],
)
def test_reports_a_disguised_file(make_file, name, content, real_type):
    result = identify_file(make_file(name, content), name)
    assert (result.type_id, result.extension_status) == (real_type, MISMATCH)
    mismatch = next(item for item in result.observations if item.code == "extension_mismatch")
    assert mismatch.evidence == result.basis


@pytest.mark.parametrize(
    ("name", "content"),
    [
        ("no_extension", samples.pe()),
        ("photo.backup", samples.PNG),
        ("data.json", b"<?xml version='1.0'?><a/>"),
        ("empty.pdf", b""),
        ("firmware.bin", bytes(range(256))),
    ],
)
def test_does_not_judge_when_the_name_makes_no_checkable_claim(make_file, name, content):
    result = identify_file(make_file(name, content), name)
    assert result.extension_status == NOT_JUDGED
    assert result.observations == []


@pytest.mark.parametrize(
    ("name", "content", "code"),
    [
        ("invoice.pdf.exe", samples.pe(), "double_extension"),
        ("invoice.pdf          .exe", samples.pe(), "double_extension"),
        ("photo.jpg.js", b"var a = 1;\n", "double_extension"),
        ("invoice\u202efdp.exe", samples.pe(), "text_direction_control"),
    ],
)
def test_reports_deceptive_names(make_file, name, content, code):
    result = identify_file(make_file("stored", content), name)
    assert [item.code for item in result.observations] == [code]


@pytest.mark.parametrize("name", ["report.final.pdf", "v1.2.pdf", "archive.tar.gz", "a.min.js"])
def test_ordinary_dotted_names_are_not_deceptive(make_file, name):
    result = identify_file(make_file("stored", samples.PDF), name)
    assert "double_extension" not in [item.code for item in result.observations]


def test_reports_data_placed_before_a_pdf_header(make_file):
    result = identify_file(make_file("a.pdf", b"HIDDEN DATA" + samples.PDF), "a.pdf")
    assert result.type_id == "pdf"
    assert result.basis[0].offset == 11
    assert [item.code for item in result.observations] == ["data_before_pdf_header"]


def test_text_that_mentions_a_pdf_header_is_not_a_pdf(make_file):
    assert identify_file(make_file("a.md", b"The header is %PDF-1.7.\n"), "a.md").type_id == "text"


@pytest.mark.parametrize(
    ("name", "content", "expected", "code"),
    [
        ("cut.zip", samples.zipped({"a.txt": "hello"})[:20], "zip", "damaged_archive"),
        ("cut.doc", samples.ole("WordDocument")[:600], "ole", "damaged_ole"),
    ],
)
def test_damaged_containers_are_reported_not_fatal(make_file, name, content, expected, code):
    result = identify_file(make_file(name, content), name)
    assert result.type_id == expected
    assert code in [item.code for item in result.observations]


def test_binary_data_without_a_signature_is_unknown(make_file):
    result = identify_file(make_file("a.bin", bytes(range(1, 256))), "a.bin")
    assert result.type_id == "unknown"


def test_result_survives_the_trip_from_the_worker(make_file):
    result = identify_file(make_file("invoice.pdf", samples.pe()), "invoice.pdf")
    assert Identification.from_dict(result.to_dict()) == result


@pytest.mark.parametrize(
    "change",
    [
        {"type_id": "invented"},
        {"label": 5},
        {"basis": "text"},
        {"extension_status": "maybe"},
        {"basis": [{"detail": "x", "offset": -1}]},
    ],
)
def test_malformed_worker_answers_are_rejected(make_file, change):
    good = identify_file(make_file("a.png", samples.PNG), "a.png").to_dict()
    with pytest.raises(ValueError, match="Malformed"):
        Identification.from_dict({**good, **change})


def test_every_type_has_a_unique_purpose():
    assert all(key == value.type_id for key, value in FILE_TYPES.items())


def test_svg_is_recognised_even_after_an_xml_declaration_and_comments(make_file):
    for start in ("", '<?xml version="1.0"?>\n<!-- made by hand -->\n', "<!DOCTYPE svg>"):
        path = make_file("a.svg", f'{start}<svg xmlns="http://www.w3.org/2000/svg"/>'.encode())
        result = identify_file(path, path.name)
        assert (result.type_id, result.extension_status) == ("svg", "match")


def test_a_file_full_of_comments_does_not_slow_detection_down(make_file):
    path = make_file("a.xml", b"<!---->" * 9000 + b"<!--")
    started = time.monotonic()
    identify_file(path, path.name)
    assert time.monotonic() - started < 2


def test_a_long_number_does_not_stall_the_search_for_a_pdf(make_file):
    start = time.perf_counter()
    result = identify_file(make_file("a.bin", b"x%PDF-1.4 " + b"1" * 65_000), "a.bin")
    assert time.perf_counter() - start < 3
    assert result.type_id == "text"
