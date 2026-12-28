"""Work out what a file really is from its contents, then compare that with its name.

This module parses untrusted data, so it only ever runs inside the isolated worker.
"""

import codecs
import io
import re
import struct
import unicodedata
import zipfile
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, BinaryIO

import olefile

from tracestatics.filetypes import (
    DECOY_EXTENSIONS,
    FILE_TYPES,
    RUNNABLE_EXTENSIONS,
    SCRIPT_EXTENSIONS,
    TEXT_CATEGORIES,
    FileType,
    types_claimed_by,
)
from tracestatics.findings import Evidence, read_text

HEADER_BYTES = 64 * 1024
MAX_ARCHIVE_ENTRIES = 20_000
MAX_MEMBER_BYTES = 1024 * 1024
# Text may hold a few stray control characters. Without this allowance, adding a single
# one would be enough to make a script look like unknown binary data.
MAX_CONTROL_SHARE = 0.01
MIN_CONTROL_ALLOWANCE = 2

MATCH = "match"
MISMATCH = "mismatch"
NOT_JUDGED = "not_judged"

DIRECTION_CONTROLS = "\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069"


@dataclass(frozen=True)
class Observation:
    code: str
    message: str
    evidence: list[Evidence]


@dataclass(frozen=True)
class Identification:
    type_id: str
    label: str
    category: str
    basis: list[Evidence]
    extension: str
    extension_status: str
    observations: list[Observation] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Any) -> "Identification":
        """Rebuild a worker's answer, rejecting anything with an unexpected shape."""
        try:
            if data["type_id"] not in FILE_TYPES:
                raise ValueError("unknown file type")
            if data["extension_status"] not in (MATCH, MISMATCH, NOT_JUDGED):
                raise ValueError("unknown extension status")
            return cls(
                type_id=data["type_id"],
                label=read_text(data["label"]),
                category=read_text(data["category"]),
                basis=[Evidence.from_dict(item) for item in data["basis"]],
                extension=read_text(data["extension"]),
                extension_status=data["extension_status"],
                observations=[
                    Observation(
                        code=read_text(item["code"]),
                        message=read_text(item["message"]),
                        evidence=[Evidence.from_dict(entry) for entry in item["evidence"]],
                    )
                    for item in data["observations"]
                ],
            )
        except (AttributeError, KeyError, TypeError, ValueError) as error:
            raise ValueError(f"Malformed identification result: {error}") from error


@dataclass(frozen=True)
class Detection:
    file_type: FileType
    basis: list[Evidence]
    label: str | None = None
    observations: list[Observation] = field(default_factory=list)


def identify_file(path: Path, original_name: str) -> Identification:
    extension = extension_of(original_name)
    with path.open("rb") as handle:
        detection = _detect(handle, handle.read(HEADER_BYTES), extension)

    status, mismatch = compare_extension(detection, extension)
    observations = [*detection.observations, *mismatch, *name_observations(original_name)]
    return Identification(
        type_id=detection.file_type.type_id,
        label=detection.label or detection.file_type.label,
        category=detection.file_type.category,
        basis=detection.basis,
        extension=extension,
        extension_status=status,
        observations=observations,
    )


def detect_bytes(data: bytes, name: str = "") -> Detection:
    """Detect the type of something found inside a file."""
    return _detect(io.BytesIO(data), data[:HEADER_BYTES], extension_of(name))


def extension_of(name: str) -> str:
    return Path(name).suffix.lower()


# --- Detection from content -------------------------------------------------------------


def _detect(handle: BinaryIO, header: bytes, extension: str) -> Detection:
    if not header:
        return _found("empty", "The file has no content.")
    for detector in (_detect_signature, _detect_pe, _detect_zip, _detect_ole, _detect_pdf):
        if detection := detector(handle, header):
            return detection
    if detection := _detect_text(header, extension):
        return detection
    return _found("unknown", f"No known signature. First bytes: {_hex(header[:16])}", 0)


# (type, offset, bytes that must appear there, what those bytes are)
_SIGNATURES: tuple[tuple[str, int, bytes, str], ...] = (
    ("elf", 0, b"\x7fELF", "ELF signature"),
    ("macho", 0, b"\xcf\xfa\xed\xfe", "Mach-O 64-bit signature"),
    ("macho", 0, b"\xce\xfa\xed\xfe", "Mach-O 32-bit signature"),
    ("macho", 0, b"\xfe\xed\xfa\xcf", "Mach-O 64-bit signature"),
    ("macho", 0, b"\xfe\xed\xfa\xce", "Mach-O 32-bit signature"),
    (
        "lnk",
        0,
        bytes.fromhex("4c0000000114020000000000c000000000000046"),
        "Shell link header and class ID",
    ),
    ("rtf", 0, b"{\\rt", "RTF signature"),
    ("jpeg", 0, b"\xff\xd8\xff", "JPEG start-of-image marker"),
    ("png", 0, b"\x89PNG\r\n\x1a\n", "PNG signature"),
    ("gif", 0, b"GIF87a", "GIF signature"),
    ("gif", 0, b"GIF89a", "GIF signature"),
    ("tiff", 0, b"II*\x00", "TIFF little-endian signature"),
    ("tiff", 0, b"MM\x00*", "TIFF big-endian signature"),
    ("rar", 0, b"Rar!\x1a\x07", "RAR signature"),
    ("7z", 0, b"7z\xbc\xaf\x27\x1c", "7-Zip signature"),
    ("gzip", 0, b"\x1f\x8b\x08", "Gzip signature"),
    ("bzip2", 0, b"BZh", "Bzip2 signature"),
    ("xz", 0, b"\xfd7zXZ\x00", "XZ signature"),
    ("cab", 0, b"MSCF\x00\x00\x00\x00", "Cabinet signature"),
    ("mp3", 0, b"ID3", "ID3 audio tag"),
    ("font", 0, b"wOFF", "WOFF font signature"),
    ("font", 0, b"wOF2", "WOFF2 font signature"),
    ("font", 0, b"OTTO", "OpenType font signature"),
    ("font", 0, b"ttcf", "Font collection signature"),
    ("bplist", 0, b"bplist0", "Binary property list signature"),
    ("tar", 257, b"ustar", "TAR signature"),
    ("iso", 32769, b"CD001", "ISO 9660 volume descriptor"),
)


def _detect_signature(_handle: BinaryIO, header: bytes) -> Detection | None:
    for type_id, offset, magic, name in _SIGNATURES:
        if header.startswith(magic, offset):
            return _found(type_id, f"{name}: {_hex(magic)}", offset)

    if header.startswith(b"\xca\xfe\xba\xbe") and len(header) >= 8:
        # Java classes share this number. A Mach-O file follows it with a small count of
        # CPU types, a Java class with a version number that is never below 45.
        following = int.from_bytes(header[4:8], "big")
        if 0 < following < 45:
            return _found("macho", f"Mach-O universal signature, {following} CPU types", 0)
        return _found("java_class", f"Java class signature: {_hex(header[:4])}", 0)

    if header.startswith(b"RIFF") and header[8:12] in (b"WEBP", b"WAVE"):
        type_id = "webp" if header[8:12] == b"WEBP" else "wav"
        return _found(type_id, f"RIFF container of type {header[8:12].decode()}", 0)

    if header[4:8] == b"ftyp":
        brand = header[8:12]
        if brand in (b"heic", b"heix", b"hevc", b"hevx", b"mif1", b"msf1"):
            type_id = "heif"
        elif brand in (b"avif", b"avis"):
            type_id = "avif"
        else:
            type_id = "mp4"
        return _found(type_id, f"ftyp box with brand {_printable(brand)}", 4)

    # TrueType starts with a plain number, so the name of its first table must follow it.
    if header.startswith(b"\x00\x01\x00\x00") and re.fullmatch(rb"[A-Za-z/ 0-9]{4}", header[12:16]):
        return _found("font", f"TrueType header, first table {_printable(header[12:16])}", 0)

    # "BM" and the icon signature are weak on their own, so a second field must agree.
    if header.startswith(b"BM") and len(header) >= 18:
        info_size = int.from_bytes(header[14:18], "little")
        if info_size in (12, 40, 52, 56, 64, 108, 124):
            return _found("bmp", f"BMP signature with a {info_size}-byte info header", 0)
    if header.startswith(b"\x00\x00\x01\x00") and len(header) >= 22:
        images = int.from_bytes(header[4:6], "little")
        first_image = int.from_bytes(header[18:22], "little")
        if images and first_image == 6 + 16 * images:
            return _found("ico", f"Icon directory with {images} images", 0)
    return None


def _detect_pe(handle: BinaryIO, header: bytes) -> Detection | None:
    if not header.startswith(b"MZ") or len(header) < 64:
        return None
    dos = Evidence("DOS header signature: 4D 5A (MZ)", 0)
    pe_offset = struct.unpack_from("<I", header, 0x3C)[0]
    handle.seek(pe_offset)
    pe_header = handle.read(24)
    if len(pe_header) == 24 and pe_header.startswith(b"PE\x00\x00"):
        characteristics = struct.unpack_from("<H", pe_header, 22)[0]
        file_type = FILE_TYPES["pe_dll" if characteristics & 0x2000 else "pe_exe"]
        return Detection(file_type, [dos, Evidence("PE signature: 50 45 00 00", pe_offset)])
    return Detection(FILE_TYPES["dos_exe"], [dos, Evidence("No PE header follows it.")])


# Longer names come first, because the first one found in a content type wins.
_OOXML_MAIN_PARTS: tuple[tuple[str, str], ...] = (
    ("ms-word.document.macroenabled.main", "docm"),
    ("ms-word.template.macroenabledtemplate.main", "dotm"),
    ("wordprocessingml.document.main", "docx"),
    ("wordprocessingml.template.main", "dotx"),
    ("ms-excel.sheet.macroenabled.main", "xlsm"),
    ("ms-excel.template.macroenabled.main", "xltm"),
    ("ms-excel.addin.macroenabled.main", "xlam"),
    ("ms-excel.sheet.binary.macroenabled.main", "xlsb"),
    ("spreadsheetml.sheet.main", "xlsx"),
    ("spreadsheetml.template.main", "xltx"),
    ("ms-powerpoint.presentation.macroenabled.main", "pptm"),
    ("ms-powerpoint.slideshow.macroenabled.main", "ppsm"),
    ("ms-powerpoint.template.macroenabled.main", "potm"),
    ("presentationml.presentation.main", "pptx"),
    ("presentationml.slideshow.main", "ppsx"),
    ("presentationml.template.main", "potx"),
)


def _detect_zip(handle: BinaryIO, header: bytes) -> Detection | None:
    if not header.startswith((b"PK\x03\x04", b"PK\x05\x06")):
        return None
    signature = Evidence(f"ZIP signature: {_hex(header[:4])}", 0)
    try:
        with zipfile.ZipFile(handle) as archive:
            names = {info.filename for info in archive.infolist()[:MAX_ARCHIVE_ENTRIES]}
            return _classify_zip(archive, names, signature)
    except (zipfile.BadZipFile, NotImplementedError, RuntimeError, OSError, ValueError) as error:
        problem = Observation(
            "damaged_archive",
            "The file starts like a ZIP archive but its contents cannot be read.",
            [Evidence(f"{type(error).__name__}: {error}")],
        )
        return Detection(FILE_TYPES["zip"], [signature], observations=[problem])


def _classify_zip(archive: zipfile.ZipFile, names: set[str], signature: Evidence) -> Detection:
    if "[Content_Types].xml" in names:
        content_types = _read_member(archive, "[Content_Types].xml")
        for declared in re.findall(r"""ContentType\s*=\s*["']([^"']+)""", _decode(content_types)):
            for marker, type_id in _OOXML_MAIN_PARTS:
                if marker in declared.lower():
                    declared_as = Evidence(f"[Content_Types].xml declares {declared}")
                    return Detection(FILE_TYPES[type_id], [signature, declared_as])
    if "mimetype" in names:
        mimetype = _decode(_read_member(archive, "mimetype")).strip()
        if mimetype.startswith("application/vnd.oasis.opendocument."):
            declared_as = Evidence(f"The mimetype entry declares {mimetype}")
            return Detection(FILE_TYPES["odf"], [signature, declared_as])
    if "AndroidManifest.xml" in names:
        return Detection(FILE_TYPES["apk"], [signature, Evidence("Contains AndroidManifest.xml")])
    if "META-INF/MANIFEST.MF" in names:
        return Detection(FILE_TYPES["jar"], [signature, Evidence("Contains META-INF/MANIFEST.MF")])
    return Detection(FILE_TYPES["zip"], [signature])


def _read_member(archive: zipfile.ZipFile, name: str) -> bytes:
    """Read at most MAX_MEMBER_BYTES, however large the entry claims or turns out to be."""
    with archive.open(name) as member:
        return member.read(MAX_MEMBER_BYTES)


_MSI_CLASS_ID = "000C1084-0000-0000-C000-000000000046"

_OLE_STREAMS: tuple[tuple[str, str], ...] = (
    ("EncryptedPackage", "ooxml_encrypted"),
    ("WordDocument", "doc"),
    ("Workbook", "xls"),
    ("Book", "xls"),
    ("PowerPoint Document", "ppt"),
    ("__properties_version1.0", "outlook_msg"),
)


def _detect_ole(handle: BinaryIO, header: bytes) -> Detection | None:
    if not header.startswith(olefile.MAGIC):
        return None
    signature = Evidence(f"OLE compound file signature: {_hex(olefile.MAGIC)}", 0)
    handle.seek(0)
    try:
        with olefile.OleFileIO(handle) as container:
            for stream, type_id in _OLE_STREAMS:
                if container.exists(stream):
                    return Detection(
                        FILE_TYPES[type_id], [signature, Evidence(f"Contains stream {stream!r}")]
                    )
            if container.root.clsid.upper() == _MSI_CLASS_ID:
                installer = Evidence(f"Root class ID is {_MSI_CLASS_ID}")
                return Detection(FILE_TYPES["msi"], [signature, installer])
    except Exception as error:  # noqa: BLE001 - damaged files make olefile raise many types
        problem = Observation(
            "damaged_ole",
            "The file starts like an OLE document but its contents cannot be read.",
            [Evidence(f"{type(error).__name__}: {error}")],
        )
        return Detection(FILE_TYPES["ole"], [signature], observations=[problem])
    return Detection(FILE_TYPES["ole"], [signature])


def _detect_pdf(_handle: BinaryIO, header: bytes) -> Detection | None:
    # PDF readers accept a header anywhere in the first 1024 bytes, so attackers can put
    # other data in front of it.
    found = re.search(rb"%PDF-\d\.\d", header[:1024])
    if not found:
        return None
    offset = found.start()
    if offset > 0 and not re.search(rb"\d\s{1,20}\d{1,10}\s{1,20}obj\b", header):
        return None  # Text that only mentions a PDF header.
    observations = []
    if header[:offset].strip(b"\xef\xbb\xbf\r\n\t \x00"):
        observations.append(
            Observation(
                "data_before_pdf_header",
                f"There are {offset} bytes of other data before the PDF header.",
                [Evidence(f"First bytes: {_hex(header[:16])}", 0)],
            )
        )
    basis = [Evidence(f"PDF header: {found.group().decode()}", offset)]
    return Detection(FILE_TYPES["pdf"], basis, observations=observations)


# The possessive groups never go back over a comment. Otherwise a file full of comments could
# keep the search busy for years.
_HTML_START = re.compile(
    r"(?>(?><!--.*?-->)\s*)*+(<!doctype html|<html|<head|<body|<script)", re.DOTALL
)
_SVG_START = re.compile(
    r"(?>(?><\?xml[^>]*>|<!--.*?-->|<!doctype svg[^>\[]*(?>\[.*?\]\s*)?>)\s*)*+<svg[\s>]", re.DOTALL
)


def _detect_text(header: bytes, extension: str) -> Detection | None:
    text, encoding = _as_text(header)
    if text is None:
        return None
    start = text.lstrip("\ufeff \t\r\n")
    beginning = start[:1024].lower()
    encoded_as = Evidence(f"Readable {encoding} text throughout the first {len(header)} bytes")

    if start.startswith("#!"):
        interpreter = start.splitlines()[0][:80]
        return Detection(
            FILE_TYPES["script"], [encoded_as, Evidence(f"Interpreter line: {interpreter}", 0)]
        )
    if extension in SCRIPT_EXTENSIONS:
        language = SCRIPT_EXTENSIONS[extension]
        named = Evidence(f"Language taken from the {extension} extension, not proven by content")
        return Detection(FILE_TYPES["script"], [encoded_as, named], label=f"Script ({language})")
    if _HTML_START.match(beginning):
        return Detection(FILE_TYPES["html"], [encoded_as, Evidence("Starts with an HTML tag", 0)])
    if _SVG_START.match(beginning):
        return Detection(FILE_TYPES["svg"], [encoded_as, Evidence("Starts with an <svg> tag", 0)])
    if beginning.startswith("<?xml"):
        return Detection(FILE_TYPES["xml"], [encoded_as, Evidence("Starts with <?xml", 0)])
    return Detection(FILE_TYPES["text"], [encoded_as])


def _as_text(data: bytes) -> tuple[str | None, str]:
    if data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        encodings = ("utf-16",)
    else:
        encodings = ("utf-8", "cp1252")
    for encoding in encodings:
        try:
            # Not "final": the header may end in the middle of a character.
            text = codecs.getincrementaldecoder(encoding)().decode(data)
        except UnicodeDecodeError:
            continue
        control = sum(1 for char in text if ord(char) < 32 and char not in "\t\n\r\f\x1b")
        if "\x00" in text or control > max(MIN_CONTROL_ALLOWANCE, MAX_CONTROL_SHARE * len(text)):
            return None, ""
        if encoding == "cp1252" and sum(byte < 128 for byte in data) < 0.85 * len(data):
            return None, ""  # Nearly any bytes decode as cp1252, so expect mostly ASCII.
        return text, encoding.upper()
    return None, ""


# --- Comparison with the file name ------------------------------------------------------


def compare_extension(detection: Detection, extension: str) -> tuple[str, list[Observation]]:
    detected = detection.file_type
    if not extension or detected.type_id == "empty":
        return NOT_JUDGED, []
    claimed = types_claimed_by(extension)
    if detected in claimed:
        return MATCH, []
    if not claimed and not detected.strict_extension:
        return NOT_JUDGED, []  # An unfamiliar extension makes no claim to contradict.
    if (
        claimed
        and detected.category in TEXT_CATEGORIES
        and all(item.category in TEXT_CATEGORIES for item in claimed)
    ):
        return NOT_JUDGED, []  # One kind of text cannot be told from another reliably.

    label = detection.label or detected.label
    if claimed:
        expected = " or ".join(dict.fromkeys(item.label for item in claimed[:3]))
        message = f"The name says {expected} ({extension}), but the content is: {label}."
    else:
        message = f"The content is: {label}. {extension} is not a normal extension for it."
    return MISMATCH, [Observation("extension_mismatch", message, detection.basis)]


def name_observations(name: str) -> list[Observation]:
    observations = []
    # Spaces are trimmed because "invoice.pdf          .exe" hides its ending in a narrow column.
    parts = [f".{part.strip().lower()}" for part in name.split(".")]
    if len(parts) >= 3 and parts[-1] in RUNNABLE_EXTENSIONS and parts[-2] in DECOY_EXTENSIONS:
        observations.append(
            Observation(
                "double_extension",
                f"The name looks like a {parts[-2]} file but really ends in {parts[-1]}, "
                "which Windows can run.",
                [Evidence(f"File name: {name}")],
            )
        )
    controls = [char for char in name if char in DIRECTION_CONTROLS]
    if controls:
        found = ", ".join(
            f"U+{ord(char):04X} {unicodedata.name(char)}" for char in dict.fromkeys(controls)
        )
        observations.append(
            Observation(
                "text_direction_control",
                "The name contains hidden characters that change text direction. They can make "
                "a name appear to end in a different extension.",
                [Evidence(f"Found {found}")],
            )
        )
    return observations


# --- Helpers ----------------------------------------------------------------------------


def _found(type_id: str, detail: str, offset: int | None = None) -> Detection:
    return Detection(FILE_TYPES[type_id], [Evidence(detail, offset)])


def _hex(data: bytes) -> str:
    return data.hex(" ").upper()


def _printable(data: bytes) -> str:
    return "".join(chr(byte) if 32 <= byte < 127 else "." for byte in data)


def _decode(data: bytes) -> str:
    utf16 = data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE))
    return data.decode("utf-16" if utf16 else "utf-8-sig", "replace")
