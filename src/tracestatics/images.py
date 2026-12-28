"""Inspect images: camera details, place, edits, and script code hidden in a picture.

The picture itself is never decoded. Only the text and tags stored beside it are read, so a
tiny file that claims enormous dimensions costs nothing.
"""

import math
import re
import struct
import warnings
import zlib
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any
from xml.etree import ElementTree

from PIL import Image

from tracestatics.context import DocumentContext
from tracestatics.findings import Evidence, Severity
from tracestatics.office import UnsafeXml, read_xml

MIB = 1024 * 1024
MAX_TEXT_BYTES = MIB
MAX_XMP_BYTES = 4 * MIB
MAX_XMP_PACKETS = 3
MAX_SEGMENTS = 10_000
MAX_SVG_BYTES = 16 * MIB
MAX_HISTORY = 50

IMAGE_TYPES = frozenset({"jpeg", "png", "gif", "bmp", "tiff", "webp", "heif", "avif", "svg"})

# Tag numbers fixed by the EXIF standard.
_CAMERA_DETAILS, _GPS = 0x8769, 0x8825
_GPS_REFERENCES = {1: "NS", 3: "EW"}

_EDITORS = re.compile(
    r"photoshop|lightroom|gimp|pixelmator|affinity|paint\.net|snapseed|picsart|canva|facetune"
    r"|photopea|photoscape|corel|luminar|capture one|darktable|faceapp|remini|meitu|vsco",
    re.IGNORECASE,
)
# Web servers run the first two kinds if they mistake a picture for a page. Browsers run
# the last one. None of them belongs between pixels.
_WEB_CODE = re.compile(
    rb"<\?php\b|<%@\s{0,8}page\b"
    rb"|eval\s{0,8}\(\s{0,8}(?:base64_decode|gzinflate|str_rot13|\$_(?:GET|POST|REQUEST|COOKIE))"
    rb"|<script[\s>]",
    re.IGNORECASE,
)
_SVG_CODE = re.compile(
    rb"<script[\s>]|\son(?:load|click|error|begin|end|mouseover|focus\w*|activate)\s{0,8}="
    rb"|(?:href|src)\s{0,8}=\s{0,8}[\"']\s{0,8}javascript:|<(?:iframe|embed|object|form)[\s>]",
    re.IGNORECASE,
)


@dataclass
class Contents:
    """What is stored beside the picture."""

    exif: bytes | None = None
    texts: list[tuple[str, str]] = field(default_factory=list)
    size: tuple[int, int] | None = None


def inspect_image(type_id: str, data: bytes, context: DocumentContext) -> None:
    if type_id == "svg":
        _inspect_svg(data, context)
        return
    _find_web_code(data, context)
    try:
        contents = _READERS.get(type_id, _search)(data)
    except (struct.error, IndexError, zlib.error, ValueError):
        context.not_covered("The structure of an image could not be read completely.")
        contents = _search(data)
    if contents.size and context.part is None:  # A document can hold hundreds of pictures.
        context.describe("Picture size", "{:,} x {:,} pixels".format(*contents.size))
    edits: list[Evidence] = []
    if contents.exif:
        with warnings.catch_warnings(record=True) as complaints:
            warnings.simplefilter("always")
            try:
                _describe_exif(contents.exif, context, edits)
            except Exception:  # noqa: BLE001 - fails in many ways on damaged data
                context.not_covered("The camera details of an image could not be read.")
        if complaints:
            context.not_covered("Some camera details of an image are damaged.")
    _describe_texts(contents.texts, context)
    _describe_xmp(data, context, edits)
    if b"c2pa" in data and b"jumb" in data:
        context.describe("Content credentials", "Present (C2PA). Not checked")
    if edits:
        context.add(
            "image_edited",
            "Saved by an image editor",
            Severity.INFO,
            "The picture is not straight from a camera. That is common and can be as small as a "
            "crop. It does not show what was changed.",
            edits,
        )


# --- Where each format keeps its details ------------------------------------------------


def _read_jpeg(data: bytes) -> Contents:
    contents = Contents()
    position = 2
    for _ in range(MAX_SEGMENTS):
        while data[position : position + 2] == b"\xff\xff":
            position += 1
        if position + 4 > len(data) or data[position] != 0xFF:
            break
        marker = data[position + 1]
        if marker in (0xD9, 0xDA):  # The end, or the start of the pixels.
            break
        if marker == 0x01 or 0xD0 <= marker <= 0xD7:
            position += 2
            continue
        length = struct.unpack_from(">H", data, position + 2)[0]
        body = data[position + 4 : position + 2 + length]
        if marker == 0xE1 and body.startswith(b"Exif\x00") and contents.exif is None:
            contents.exif = body[6:]
        elif marker == 0xFE:
            contents.texts.append(("Comment", _plain(body)))
        elif 0xC0 <= marker <= 0xCF and marker not in (0xC4, 0xC8, 0xCC):
            height, width = struct.unpack_from(">HH", body, 1)
            contents.size = (width, height)
        position += 2 + max(2, length)
    return contents


def _read_png(data: bytes) -> Contents:
    contents = Contents()
    position = 8
    for _ in range(MAX_SEGMENTS):
        if position + 8 > len(data):
            break
        length, name = struct.unpack_from(">I4s", data, position)
        body = data[position + 8 : position + 8 + min(length, MAX_TEXT_BYTES)]
        if name == b"IHDR":
            contents.size = struct.unpack_from(">II", body)
        elif name == b"eXIf":
            contents.exif = body
        elif name == b"tEXt":
            key, _, text = body.partition(b"\x00")
            contents.texts.append((_plain(key), _plain(text)))
        elif name == b"zTXt":
            key, _, packed = body.partition(b"\x00")
            contents.texts.append((_plain(key), _plain(_inflated(packed[1:]))))
        elif name == b"iTXt":
            key, _, rest = body.partition(b"\x00")
            _, _, text = rest[2:].partition(b"\x00")[2].partition(b"\x00")
            text = _inflated(text) if rest[:1] == b"\x01" else text
            contents.texts.append((_plain(key), text.decode("utf-8", "replace")))
        elif name == b"IEND":
            break
        position += 12 + length
    return contents


def _read_webp(data: bytes) -> Contents:
    contents = Contents()
    position = 12
    for _ in range(MAX_SEGMENTS):
        if position + 8 > len(data):
            break
        name, length = struct.unpack_from("<4sI", data, position)
        body = data[position + 8 : position + 8 + length]
        if name == b"EXIF":
            contents.exif = body.removeprefix(b"Exif\x00\x00")
        elif name == b"VP8X":
            contents.size = (
                1 + int.from_bytes(body[4:7], "little"),
                1 + int.from_bytes(body[7:10], "little"),
            )
        position += 8 + length + length % 2
    return contents


def _read_gif(data: bytes) -> Contents:
    return Contents(size=struct.unpack_from("<HH", data, 6))


def _read_bmp(data: bytes) -> Contents:
    width, height = struct.unpack_from("<ii", data, 18)
    return Contents(size=(abs(width), abs(height)))


def _read_tiff(data: bytes) -> Contents:
    return Contents(exif=data)  # The same tags, stored in the file itself.


def _search(data: bytes) -> Contents:
    """HEIF and AVIF, or a damaged file: look for the marker that always precedes the tags."""
    match = re.search(rb"Exif\x00\x00(?=II\*\x00|MM\x00\*)", data)
    return Contents(exif=data[match.end() : match.end() + MAX_XMP_BYTES] if match else None)


_READERS: dict[str, Callable[[bytes], Contents]] = {
    "jpeg": _read_jpeg,
    "png": _read_png,
    "webp": _read_webp,
    "gif": _read_gif,
    "bmp": _read_bmp,
    "tiff": _read_tiff,
}


def _plain(raw: bytes) -> str:
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("latin-1")


def _inflated(packed: bytes) -> bytes:
    return zlib.decompressobj().decompress(packed, MAX_TEXT_BYTES)


# --- What the camera wrote --------------------------------------------------------------


def _describe_exif(blob: bytes, context: DocumentContext, edits: list[Evidence]) -> None:
    exif = Image.Exif()
    exif.load(blob)
    camera = exif.get_ifd(_CAMERA_DETAILS)

    maker, model = _tag_text(exif.get(0x010F)), _tag_text(exif.get(0x0110))
    # Many models already repeat the maker: "Canon" and "Canon EOS 80D".
    repeated = model.lower().startswith(maker.lower())
    context.describe("Camera", model if repeated else f"{maker} {model}".strip())
    context.describe("Camera serial number", _tag_text(camera.get(0xA431)))
    context.describe("Camera owner", _tag_text(camera.get(0xA430)))
    context.describe("Lens", _tag_text(camera.get(0xA434)))
    program = _tag_text(exif.get(0x0131))
    context.describe("Program", program)
    context.describe("Author", _tag_text(exif.get(0x013B)))
    context.describe("Copyright", _tag_text(exif.get(0x8298)))
    context.describe("Description", _tag_text(exif.get(0x010E)))
    context.describe("Comment", _user_comment(camera.get(0x9286)))
    context.describe("Taken", _exif_date(camera.get(0x9003), camera.get(0x9011)))
    digitized = _exif_date(camera.get(0x9004), camera.get(0x9012))
    if digitized != _exif_date(camera.get(0x9003), camera.get(0x9011)):  # Usually a scan.
        context.describe("Digitized", digitized)
    context.describe("Modified", _exif_date(exif.get(0x0132), camera.get(0x9010)))
    if _EDITORS.search(program):
        edits.append(context.here(f"Program: {program}"))
    _describe_place(exif.get_ifd(_GPS), context)


def _describe_place(gps: dict[int, Any], context: DocumentContext) -> None:
    latitude = _degrees(gps, 2, 1, 90)
    longitude = _degrees(gps, 4, 3, 180)
    if latitude is not None and longitude is not None and (latitude, longitude) != (0, 0):
        place = f"{latitude:.6f}, {longitude:.6f}"
        context.describe("Place", place)
        evidence = [context.here(f"Latitude and longitude: {place}")]
        altitude = _number(gps.get(6))
        if altitude is not None:
            below = gps.get(5) in (1, b"\x01")
            context.describe("Altitude", f"{-altitude if below else altitude:.0f} m")
        context.add(
            "photo_location",
            "Says where it was taken",
            Severity.INFO,
            "The camera stored its position in the picture. That can place a person or device "
            "somewhere, but the values are easy to change.",
            evidence,
        )
    clock = [_number(value) for value in _sequence(gps.get(7))]
    day = re.fullmatch(r"(\d{4})[:-](\d\d)[:-](\d\d)", _tag_text(gps.get(29)))
    if day and len(clock) == 3 and None not in clock:
        hour, minute, second = (int(value) for value in clock)
        stamp = f"{'-'.join(day.groups())}T{hour:02}:{minute:02}:{second:02}Z"
        if _is_date(stamp):
            context.describe("Satellite time", stamp)  # GPS satellites send UTC.


def _degrees(gps: dict[int, Any], value: int, reference: int, limit: int) -> float | None:
    parts = [_number(item) for item in _sequence(gps.get(value))]
    if len(parts) != 3 or None in parts:
        return None
    degrees = parts[0] + parts[1] / 60 + parts[2] / 3600
    negative = _tag_text(gps.get(reference)).upper().startswith(_GPS_REFERENCES[reference][1])
    return round(-degrees if negative else degrees, 6) if abs(degrees) <= limit else None


def _sequence(value: object) -> tuple:
    return tuple(value) if isinstance(value, tuple | list) else ()


def _number(value: object) -> float | None:
    try:
        number = float(value)  # type: ignore[arg-type]
    except (TypeError, ValueError, ZeroDivisionError):
        return None
    return number if math.isfinite(number) else None


def _tag_text(value: object) -> str:
    if isinstance(value, bytes):
        value = _plain(value)
    return value.split("\x00")[0].strip() if isinstance(value, str) else ""


def _user_comment(value: object) -> str:
    """The first 8 bytes name the encoding."""
    if not isinstance(value, bytes):
        return ""
    if value.startswith(b"UNICODE"):
        return value[8:].decode("utf-16", "replace").strip("\x00 ")
    return _tag_text(value[8:]) if value.startswith(b"ASCII") else ""


def _exif_date(value: object, zone: object) -> str:
    """Turn "2026:12:14 09:30:00" into ISO form. Without a zone it stays a local time."""
    match = re.match(r"(\d{4}):(\d\d):(\d\d)[ T](\d\d:\d\d:\d\d)", _tag_text(value))
    if not match:
        return ""
    offset = _tag_text(zone)
    offset = offset if re.fullmatch(r"[+-]\d\d:\d\d|Z", offset) else ""
    stamp = f"{'-'.join(match.group(1, 2, 3))}T{match.group(4)}{offset}"
    return stamp if _is_date(stamp) else ""


def _is_date(stamp: str) -> bool:
    try:
        datetime.fromisoformat(stamp)
    except ValueError:
        return False
    return True


# --- What programs wrote ----------------------------------------------------------------


def _describe_texts(texts: list[tuple[str, str]], context: DocumentContext) -> None:
    for key, text in texts:
        if key.startswith("XML:com.adobe.xmp") or key.startswith("Raw profile type"):
            continue
        if key == "parameters" and "Steps:" in text or key in ("prompt", "workflow"):
            _report_generated(context, f"{key}: {text}")
        context.describe({"Software": "Program"}.get(key, key.strip()[:40] or "Text"), text)


def _describe_xmp(data: bytes, context: DocumentContext, edits: list[Evidence]) -> None:
    """XMP is a small XML document that Adobe's programs and many others add."""
    position = 0
    for _ in range(MAX_XMP_PACKETS):
        start = data.find(b"<x:xmpmeta", position)
        end = data.find(b"</x:xmpmeta>", start, start + MAX_XMP_BYTES) if start >= 0 else -1
        if end < 0:
            break
        position = end + 12
        try:
            root = read_xml(data[start:position])
        except (ElementTree.ParseError, UnsafeXml, LookupError, ValueError):
            context.not_covered("The XMP details of an image could not be read.")
            continue
        _describe_packet(root, start, context, edits)
    if b"trainedAlgorithmicMedia" in data:
        _report_generated(
            context,
            "Source type: trainedAlgorithmicMedia",
            data.find(b"trainedAlgorithmicMedia"),
        )


_XMP_NAMES = {
    "CreateDate": "Created",
    "ModifyDate": "Modified",
    "DateCreated": "Taken",
    "CreatorTool": "Program",
}


def _describe_packet(
    root: ElementTree.Element, start: int, context: DocumentContext, edits: list[Evidence]
) -> None:
    saved = 0
    for element in root.iter():
        values = {_local(key): value for key, value in element.attrib.items()}
        name = _local(element.tag)
        if name in _XMP_NAMES and element.text:
            values[name] = element.text
        for key, label in _XMP_NAMES.items():
            if value := values.get(key, "").strip():
                context.describe(label, value)
        if name == "li":  # One step of the edit history, if it says what was done.
            values |= {_local(child.tag): (child.text or "").strip() for child in element}
            if "action" in values and "when" in values and saved < MAX_HISTORY:
                saved += 1
                agent = values.get("softwareAgent", "an unnamed program")
                context.describe("Saved", values["when"])
                edits.append(
                    context.here(f"{values['when']}: {values['action']} with {agent}", start)
                )
    tool = next((e for e in root.iter() if "CreatorTool" in _local(e.tag)), None)
    names = [tool.text or ""] if tool is not None else []
    names += [value for e in root.iter() for key, value in e.attrib.items() if "CreatorTool" in key]
    if not saved and (program := next(filter(_EDITORS.search, names), None)):
        entry = context.here(f"Program: {program}", start)
        if all(entry.detail != known.detail for known in edits):
            edits.append(entry)


def _report_generated(context: DocumentContext, detail: str, offset: int | None = None) -> None:
    context.add(
        "ai_generated_image",
        "Says it was made with AI",
        Severity.INFO,
        "Image generators often label their pictures. The label can be removed, so a picture "
        "without one may be generated too.",
        [context.here(detail[:200], offset)],
    )


# --- Code where there should be none ----------------------------------------------------


def _find_web_code(data: bytes, context: DocumentContext) -> None:
    found = [
        context.here(f"Code: {_excerpt(data, match.start())}", match.start())
        for match, _ in zip(_WEB_CODE.finditer(data), range(10), strict=False)
    ]
    if found:
        context.add(
            "code_in_image",
            "Web code hidden in a picture",
            Severity.HIGH,
            "The file still opens as a picture, but a web server or browser may run the code. "
            "This is a known way to take over websites that accept uploads.",
            found,
        )


def _inspect_svg(data: bytes, context: DocumentContext) -> None:
    found = [
        context.here(f"Code: {_excerpt(data, match.start())}", match.start())
        for match, _ in zip(_SVG_CODE.finditer(data[:MAX_SVG_BYTES]), range(10), strict=False)
    ]
    if found:
        context.add(
            "svg_script",
            "Picture that can run script code",
            Severity.MEDIUM,
            "An SVG picture opens in the browser like a web page. Attackers send one by email to "
            "show a fake login or download a file. Some interactive charts use scripts too.",
            found,
        )


def _excerpt(data: bytes, start: int) -> str:
    return " ".join(data[start : start + 80].decode("latin-1").split())


def _local(tag: str) -> str:
    return tag.rpartition("}")[2]
