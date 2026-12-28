import random
import struct
import zlib

import pytest

from tracestatics import samples
from tracestatics.analyze import analyze_file
from tracestatics.findings import Analysis
from tracestatics.yara_rules import load_rules

RULES = load_rules()
CAMERA = {0x010F: "Canon", 0x0110: "Canon EOS 80D", 0x0132: "2026:12:14 10:00:00"}
TAKEN = {0x9003: "2026:12:14 09:30:00", 0x9011: "+05:30"}
PUNE = {1: "N", 2: (18.0, 31.0, 12.0), 3: "E", 4: (73.0, 51.0, 0.0), 5: b"\x00", 6: 560.0}
CLOCK = {7: (4.0, 0.0, 0.0), 29: "2026:12:14"}


@pytest.fixture
def analyze(make_file):
    def run(content: bytes, name: str = "a.jpg") -> Analysis:
        return analyze_file(make_file("stored", content), name, RULES)

    return run


def found(analysis: Analysis) -> dict[str, str]:
    return {item.code: str(item.severity) for item in analysis.findings}


def metadata(analysis: Analysis) -> dict[str, str]:
    return {item.name: item.value for item in analysis.metadata}


def png(*chunks: tuple[bytes, bytes]) -> bytes:
    def chunk(name: bytes, body: bytes) -> bytes:
        return (
            struct.pack(">I", len(body)) + name + body + struct.pack(">I", zlib.crc32(name + body))
        )

    size = struct.pack(">IIBBBBB", 30, 20, 8, 2, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + b"".join(
        chunk(*c) for c in [(b"IHDR", size), *chunks, (b"IEND", b"")]
    )


def test_photo_tells_camera_time_and_place(analyze):
    analysis = analyze(samples.photo(samples.camera_details(CAMERA, TAKEN, PUNE | CLOCK)))
    assert analysis.level is None
    assert found(analysis) == {"photo_location": "info"}
    assert metadata(analysis) == {
        "Picture size": "64 x 48 pixels",
        "Camera": "Canon EOS 80D",  # The maker is not repeated.
        "Taken": "2026-12-14T09:30:00+05:30",
        "Modified": "2026-12-14T10:00:00",
        "Place": "18.520000, 73.850000",
        "Altitude": "560 m",
        "Satellite time": "2026-12-14T04:00:00Z",
    }


def test_south_and_west_are_negative(analyze):
    place = PUNE | {1: "S", 3: "W", 5: b"\x01"}
    values = metadata(analyze(samples.photo(samples.camera_details(CAMERA, None, place))))
    assert values["Place"] == "-18.520000, -73.850000"
    assert values["Altitude"] == "-560 m"


@pytest.mark.parametrize(
    "place",
    [
        {1: "N", 2: (0.0, 0.0, 0.0), 3: "E", 4: (0.0, 0.0, 0.0)},  # What a camera writes unset.
        {1: "N", 2: (400.0, 0.0, 0.0), 3: "E", 4: (73.0, 0.0, 0.0)},
        {1: "N", 2: (18.0, 31.0, 12.0)},
    ],
)
def test_impossible_or_missing_places_are_not_shown(analyze, place):
    analysis = analyze(samples.photo(samples.camera_details(CAMERA, None, place)))
    assert "Place" not in metadata(analysis)
    assert "photo_location" not in found(analysis)


@pytest.mark.parametrize("date", ["0000:00:00 00:00:00", "2026:13:45 09:30:00", "yesterday", ""])
def test_dates_that_do_not_exist_are_left_out(analyze, date):
    values = metadata(analyze(samples.photo(samples.camera_details(CAMERA, {0x9003: date}))))
    assert "Taken" not in values


def test_edit_history(analyze):
    steps = "".join(
        f'<rdf:li stEvt:action="saved" stEvt:when="2026-12-1{day}T10:00:00Z"'
        ' stEvt:softwareAgent="Adobe Photoshop 25.0"/>'
        for day in (5, 6)
    )
    history = f"<xmpMM:History><rdf:Seq>{steps}</rdf:Seq></xmpMM:History>"
    analysis = analyze(samples.photo(xmp=samples.xmp(inside=history)))
    (finding,) = analysis.findings
    assert (finding.code, finding.severity) == ("image_edited", "info")
    assert finding.evidence[0].detail == "2026-12-15T10:00:00Z: saved with Adobe Photoshop 25.0"
    assert [entry.value for entry in analysis.metadata if entry.name == "Saved"] == [
        "2026-12-15T10:00:00Z",
        "2026-12-16T10:00:00Z",
    ]


def test_camera_software_is_not_an_edit(analyze):
    details = samples.camera_details(CAMERA | {0x0131: "Firmware 1.0.2"})
    assert found(analyze(samples.photo(details))) == {}
    edited = samples.camera_details(CAMERA | {0x0131: "GIMP 2.10"})
    assert found(analyze(samples.photo(edited))) == {"image_edited": "info"}


def test_png_text_and_details(analyze):
    exif = samples.camera_details(CAMERA)
    compressed = b"Description\x00\x00" + zlib.compress(b"A long note")
    international = b"Title\x00\x00\x00\x00\x00" + "रसीद".encode()
    data = png(
        (b"tEXt", b"Software\x00Paint"),
        (b"zTXt", compressed),
        (b"iTXt", international),
        (b"eXIf", exif),
    )
    values = metadata(analyze(data, "a.png"))
    assert values["Picture size"] == "30 x 20 pixels"
    assert values["Program"] == "Paint"
    assert values["Description"] == "A long note"
    assert values["Title"] == "रसीद"
    assert values["Camera"] == "Canon EOS 80D"


def test_labels_of_image_generators(analyze):
    settings = b"parameters\x00a cat, Steps: 20, Sampler: Euler"
    assert found(analyze(png((b"tEXt", settings)), "a.png")) == {"ai_generated_image": "info"}
    label = samples.xmp('xmp:DigitalSourceType="trainedAlgorithmicMedia"')
    assert found(analyze(samples.photo(xmp=label))) == {"ai_generated_image": "info"}


def test_details_in_formats_the_image_library_cannot_open(analyze):
    exif = samples.camera_details(CAMERA, TAKEN)
    heic = b"\x00\x00\x00\x18ftypheic\x00\x00\x00\x00mif1heic" + bytes(40) + b"Exif\x00\x00" + exif
    assert metadata(analyze(heic, "a.heic"))["Taken"] == "2026-12-14T09:30:00+05:30"
    body = b"VP8X" + struct.pack("<I", 10) + bytes(4) + b"\x09\x00\x00\x04\x00\x00"
    body += b"EXIF" + struct.pack("<I", len(exif)) + exif
    webp = b"RIFF" + struct.pack("<I", len(body) + 4) + b"WEBP" + body
    values = metadata(analyze(webp, "a.webp"))
    assert values["Picture size"] == "10 x 5 pixels"
    assert values["Camera"] == "Canon EOS 80D"


@pytest.mark.parametrize(
    "code",
    [
        b"<?php system($_GET['c']); ?>",
        b"<%@ Page Language='C#' %>",
        b"eval(base64_decode('aGk='))",
        b"<script>alert(1)</script>",
    ],
)
def test_web_code_in_a_picture(analyze, code):
    details = samples.camera_details(CAMERA | {0x010E: code.decode()})
    analysis = analyze(samples.photo(details))
    assert found(analysis)["code_in_image"] == "high"


def test_short_php_tags_occur_by_chance_and_are_ignored(analyze):
    assert "code_in_image" not in found(analyze(samples.photo(b"<? <?= \x00")))


def svg(content: str) -> bytes:
    return f'<svg xmlns="http://www.w3.org/2000/svg">{content}</svg>'.encode()


@pytest.mark.parametrize(
    "content",
    [
        "<script>go()</script>",
        '<rect onload="go()"/>',
        '<a href="javascript:go()"><text>Open</text></a>',
        '<foreignObject><iframe src="https://example.com"/></foreignObject>',
    ],
)
def test_svg_that_runs_code(analyze, content):
    assert found(analyze(svg(content), "a.svg"))["svg_script"] == "medium"


def test_plain_svg(analyze):
    drawing = svg('<title>only one=1</title><rect width="5" height="5"/><a href="#top"/>')
    assert found(analyze(drawing, "a.svg")) == {}


# --- Hostile files ----------------------------------------------------------------------


def test_damaged_pictures_never_stop_the_analysis(analyze):
    details = samples.camera_details(CAMERA, TAKEN, PUNE | CLOCK)
    good = {
        "a.jpg": samples.photo(details, samples.xmp('xmp:CreateDate="2026-12-14T09:30:00Z"')),
        "a.png": png((b"tEXt", b"Software\x00Paint"), (b"eXIf", details)),
        "a.tif": details,
    }
    chance = random.Random(3)
    for name, content in good.items():
        for _ in range(100):
            data = bytearray(content)
            for _ in range(chance.randrange(1, 12)):
                data[chance.randrange(8, len(data))] = chance.randrange(256)
            analyze(bytes(data[: chance.randrange(20, len(data) + 1)]), name)


def test_compressed_text_cannot_fill_the_memory(analyze):
    bomb = b"Description\x00\x00" + zlib.compress(bytes(50_000_000))
    analyze(png((b"zTXt", bomb)), "a.png")


def test_xmp_with_its_own_entities_is_refused(analyze):
    text = '<x:xmpmeta xmlns:x="adobe:ns:meta/"><!DOCTYPE a [<!ENTITY b "c">]></x:xmpmeta>'
    analysis = analyze(samples.photo(xmp=text))
    assert any("XMP" in limit for limit in analysis.limits)
