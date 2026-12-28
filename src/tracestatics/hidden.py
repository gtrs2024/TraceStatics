"""Find data that does not belong: content after a file's real end, programs inside
other files, and text that is really an encoded file."""

import base64
import binascii
import math
import re
import struct
from collections import Counter
from collections.abc import Iterator

# Filler that programs legitimately leave at the end of files.
_PADDING = b"\x00\xff \t\r\n"
MIN_APPENDED_BYTES = 16

_PE_MACHINES = frozenset({0x014C, 0x8664, 0xAA64, 0x01C0, 0x01C4, 0x0200})

# A long run of Base64 characters, continued over any following lines of them. Lines may be
# indented, as in XML. Read one by one, a piece from the middle can look like something else.
_BASE64 = re.compile(
    rb"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{40,}+(?:\r?\n[ \t]*+[A-Za-z0-9+/]++)*+={0,2}"
)
MAX_BASE64_BLOCKS = 20_000  # Long folder paths look the same, and documents have hundreds.


def entropy(data: bytes) -> float:
    """Shannon entropy in bits per byte: 0 for constant data, 8 for random data.

    Encrypted and compressed data is close to 8. Ordinary text is around 4 to 5.
    """
    if not data:
        return 0.0
    total = len(data)
    result = -sum(n / total * math.log2(n / total) for n in Counter(data).values())
    return round(max(0.0, result), 3)


def appended_start(type_id: str, data: bytes) -> int | None:
    """Where the file format says the file ends, if meaningful data follows that point."""
    finder = _END_FINDERS.get(type_id)
    if finder is None:
        return None
    try:
        end = finder(data)
    except (IndexError, struct.error):
        return None  # Cut short, so there is nothing after the end.
    if end is None:
        return None
    rest = data[end:]
    if len(rest.strip(_PADDING)) < MIN_APPENDED_BYTES:
        return None
    # Keep any FF bytes: a second JPEG would lose its first byte.
    return len(data) - len(rest.lstrip(_PADDING.replace(b"\xff", b"")))


def _png_end(data: bytes) -> int | None:
    position = 8
    while True:
        length, name = struct.unpack_from(">I4s", data, position)
        position += 12 + length
        if name == b"IEND":
            return position


def _jpeg_end(data: bytes) -> int | None:
    position = 2
    while True:
        while data[position] == 0xFF and data[position + 1] == 0xFF:
            position += 1
        if data[position] != 0xFF:
            return None
        marker = data[position + 1]
        position += 2
        if marker == 0xD9:
            return position
        if marker == 0x01 or 0xD0 <= marker <= 0xD7:
            continue
        position += struct.unpack_from(">H", data, position)[0]
        if marker == 0xDA:  # Image data follows, up to the next real marker.
            following = _JPEG_MARKER.search(data, position)
            if following is None:
                return None
            position = following.start()


_JPEG_MARKER = re.compile(rb"\xff[^\x00\xd0-\xd7\xff]")


def _gif_end(data: bytes) -> int | None:
    def color_table(flags: int) -> int:
        return 3 << ((flags & 7) + 1) if flags & 0x80 else 0

    def skip_blocks(position: int) -> int:
        while data[position]:
            position += 1 + data[position]
        return position + 1

    position = 13 + color_table(data[10])
    while True:
        kind = data[position]
        if kind == 0x3B:
            return position + 1
        if kind == 0x21:
            position = skip_blocks(position + 2)
        elif kind == 0x2C:
            position = skip_blocks(position + 11 + color_table(data[position + 9]))
        else:
            return None


def _pdf_end(data: bytes) -> int | None:
    marker = data.rfind(b"%%EOF")
    return None if marker < 0 else marker + 5


def _zip_end(data: bytes) -> int | None:
    marker = data.rfind(b"PK\x05\x06")
    if marker < 0:
        return None
    return marker + 22 + struct.unpack_from("<H", data, marker + 20)[0]


def _pe_end(data: bytes) -> int | None:
    """Where the last section of a Windows program ends. Signatures come after that."""
    header = struct.unpack_from("<I", data, 0x3C)[0]
    count, optional_size = struct.unpack_from("<H12xH", data, header + 6)
    table = header + 24 + optional_size
    ends = [
        size + start
        for size, start in (
            struct.unpack_from("<II", data, table + 40 * index + 16) for index in range(count)
        )
        if size
    ]
    return max(ends, default=None)


def pe_signature_start(data: bytes) -> int | None:
    """Where the signature of a Windows program is stored, if it has one."""
    try:
        header = struct.unpack_from("<I", data, 0x3C)[0]
        wide = struct.unpack_from("<H", data, header + 24)[0] == 0x20B
        start, size = struct.unpack_from("<II", data, header + 24 + (144 if wide else 128))
    except struct.error:
        return None
    return start if size and start < len(data) else None


_END_FINDERS = {
    "pe_exe": _pe_end,
    "pe_dll": _pe_end,
    "png": _png_end,
    "jpeg": _jpeg_end,
    "gif": _gif_end,
    "pdf": _pdf_end,
    "zip": _zip_end,
    "docx": _zip_end,
    "docm": _zip_end,
    "xlsx": _zip_end,
    "xlsm": _zip_end,
    "xlsb": _zip_end,
    "pptx": _zip_end,
    "pptm": _zip_end,
}


def embedded_programs(data: bytes) -> Iterator[int]:
    """Offsets of complete Windows program headers, other than one at the very start."""
    position = data.find(b"MZ", 1)
    while position >= 0:
        if position + 64 <= len(data):
            pe_offset = position + struct.unpack_from("<I", data, position + 0x3C)[0]
            if (
                position + 0x40 <= pe_offset <= position + 0x1000
                and data[pe_offset : pe_offset + 4] == b"PE\x00\x00"
                and pe_offset + 6 <= len(data)
                and struct.unpack_from("<H", data, pe_offset + 4)[0] in _PE_MACHINES
            ):
                yield position
        position = data.find(b"MZ", position + 2)


def base64_blocks(data: bytes) -> Iterator[tuple[int, bytes]]:
    """Decode long runs of Base64. The caller decides whether the result means anything."""
    for match in _BASE64.finditer(data):
        text = re.sub(rb"[\s=]", b"", match.group())
        usable = text[: len(text) // 4 * 4]
        try:
            yield match.start(), base64.b64decode(usable + _missing_padding(text, usable))
        except binascii.Error:
            continue


def _missing_padding(text: bytes, usable: bytes) -> bytes:
    rest = text[len(usable) :]
    return rest + b"=" * (4 - len(rest)) if len(rest) > 1 else b""


def is_wide_text(data: bytes) -> bool:
    """UTF-16 text without a byte order mark, the form PowerShell expects in Base64."""
    sample = data[:512]
    if len(sample) < 16:
        return False
    letters, zeros = sample[::2], sample[1::2]
    printable = sum(32 <= byte < 127 or byte in b"\t\r\n" for byte in letters)
    # One stray character in 40 is allowed. A short text must be clean, or chance matches.
    strays = len(letters) // 40
    return zeros.count(0) >= len(zeros) - strays and printable >= len(letters) - strays
