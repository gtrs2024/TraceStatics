"""Harmless files, built here byte by byte, for the tests, the demo and the evaluation.

None of them can do anything. Programs contain only filler, and every address belongs to the
ranges reserved for documentation, so nothing can be downloaded.
"""

import io
import struct
import zipfile

from PIL import Image

PNG = b"\x89PNG\r\n\x1a\n" + b"\x00\x00\x00\rIHDR" + bytes(17)
JPEG = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00" + bytes(20)


def pdf_file(objects: list[bytes]) -> bytes:
    data, offsets = b"%PDF-1.7\n", []
    for number, content in enumerate(objects, start=1):
        offsets.append(len(data))
        data += b"%d 0 obj\n%s\nendobj\n" % (number, content)
    table = b"".join(b"%010d 00000 n \n" % offset for offset in offsets)
    size = len(objects) + 1
    return data + (
        b"xref\n0 %d\n0000000000 65535 f \n%strailer\n<< /Size %d /Root 1 0 R >>\n"
        b"startxref\n%d\n%%%%EOF\n" % (size, table, size, len(data))
    )


PDF = pdf_file(
    [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 99 99] >>",
        b"42",  # Bare values are allowed as objects, and Apple's PDFs have them.
        b"null",
    ]
)

CONTENT_TYPES = {
    "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml",
    "docm": "application/vnd.ms-word.document.macroEnabled.main+xml",
    "xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml",
    "xlsm": "application/vnd.ms-excel.sheet.macroEnabled.main+xml",
    "xlsb": "application/vnd.ms-excel.sheet.binary.macroEnabled.main",
    "pptx": "application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml",
    "pptm": "application/vnd.ms-powerpoint.presentation.macroEnabled.main+xml",
}


FULL_PNG = PNG + b"\x00\x00\x00\x00IEND\xaeB`\x82"
FULL_JPEG = (
    b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"
    b"\xff\xda\x00\x04\x00\x00\x12\xff\x00\x34\xff\xd0\x56\xff\xd9"
)
FULL_GIF = (
    b"GIF89a\x01\x00\x01\x00\x80\x00\x00\x00\x00\x00\xff\xff\xff"
    b"\x21\xf9\x04\x00\x00\x00\x00\x00"
    b"\x2c\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02\x44\x01\x00\x3b"
)
# Built in pieces so that antivirus software does not report this source file.
EICAR = rb"X5O!P%@AP[4\PZX54(P^)7CC)7}$" + b"EICAR-STANDARD-" + b"ANTIVIRUS-TEST-FILE!$H+H*"


def pe(dll: bool = False, pe_offset: int = 0x80) -> bytes:
    """Only the headers of a Windows program. There is no code in it."""
    dos = b"MZ" + bytes(58) + struct.pack("<I", pe_offset)
    characteristics = 0x2002 if dll else 0x0002
    coff = b"PE\x00\x00" + struct.pack("<HHIIIHH", 0x8664, 0, 0, 0, 0, 0, characteristics)
    return dos.ljust(pe_offset, b"\x00") + coff


def zipped(files: dict[str, bytes | str]) -> bytes:
    """A ZIP that is the same on every run, because its entries carry a fixed date."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, content in files.items():
            entry = zipfile.ZipInfo(name, (2026, 12, 1, 9, 0, 0))
            entry.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(entry, content)
    return buffer.getvalue()


def office(kind: str) -> bytes:
    override = f'<Override PartName="/main.xml" ContentType="{CONTENT_TYPES[kind]}"/>'
    return zipped({"[Content_Types].xml": f'<?xml version="1.0"?><Types>{override}</Types>'})


def ole(stream: str, class_id: bytes = bytes(16)) -> bytes:
    """The smallest valid OLE compound file: a root folder holding one empty stream."""
    end, free, fat_sector, none = 0xFFFFFFFE, 0xFFFFFFFF, 0xFFFFFFFD, 0xFFFFFFFF
    header = bytes.fromhex("d0cf11e0a1b11ae1") + bytes(16)
    header += struct.pack("<HHHHH6x", 0x3E, 3, 0xFFFE, 9, 6)
    header += struct.pack("<IIIIIIIII", 0, 1, 1, 0, 4096, end, 0, end, 0)
    header += struct.pack("<109I", 0, *[free] * 108)
    fat = struct.pack("<128I", fat_sector, end, *[free] * 126)

    def entry(name: str, kind: int, child: int, class_id: bytes = bytes(16)) -> bytes:
        encoded = (name + "\x00").encode("utf-16-le")
        data = encoded.ljust(64, b"\x00") + struct.pack("<HBB", len(encoded), kind, 1)
        data += struct.pack("<III", none, none, child) + class_id
        return data + struct.pack("<I8x8xIQ", 0, end, 0)

    directory = entry("Root Entry", 5, 1, class_id) + entry(stream, 2, none)
    return header + fat + directory.ljust(512, b"\x00")


# --- Office documents -------------------------------------------------------------------

_END, _FREE, _FAT_SECTOR = 0xFFFFFFFE, 0xFFFFFFFF, 0xFFFFFFFD


def ole_file(streams: dict[str, bytes]) -> bytes:
    """An OLE compound file with real content. Paths such as "VBA/dir" create folders."""
    names = ["Root Entry"]
    parents = [None]
    contents: list[bytes | None] = [None]
    index = {"": 0}
    for path, content in streams.items():
        folder = ""
        for piece in path.split("/")[:-1]:
            deeper = f"{folder}{piece}/"
            if deeper not in index:
                index[deeper] = len(names)
                names.append(piece)
                parents.append(index[folder])
                contents.append(None)
            folder = deeper
        names.append(path.split("/")[-1])
        parents.append(index[folder])
        contents.append(content)

    # Small streams share one container, cut into 64-byte pieces.
    container, mini_fat, starts = b"", [], {}
    for number, content in enumerate(contents):
        if content and len(content) < 4096:
            count = -(-len(content) // 64)
            starts[number] = len(mini_fat)
            mini_fat += [*range(len(mini_fat) + 1, len(mini_fat) + count), _END]
            container += content.ljust(count * 64, b"\x00")

    fat, body = [_FAT_SECTOR], b""

    def place(data: bytes) -> int:
        nonlocal body
        if not data:
            return _END
        count = -(-len(data) // 512)
        start = len(fat)
        fat.extend([*range(start + 1, start + count), _END])
        body += data.ljust(count * 512, b"\x00")
        return start

    container_start = place(container)
    mini_fat_data = struct.pack(f"<{len(mini_fat)}I", *mini_fat)
    mini_fat_start = place(mini_fat_data.ljust(-(-len(mini_fat_data) // 512) * 512, b"\xff"))
    for number, content in enumerate(contents):
        if content and len(content) >= 4096:
            starts[number] = place(content)

    directory = b""
    for number, name in enumerate(names):
        children = [i for i, parent in enumerate(parents) if parent == number]
        siblings = [i for i, parent in enumerate(parents) if parent == parents[number]]
        later = [i for i in siblings if i > number and number > 0]
        content = contents[number]
        kind = 5 if number == 0 else 1 if content is None else 2
        encoded = (name + "\x00").encode("utf-16-le")
        size = len(container) if number == 0 else len(content or b"")
        start = container_start if number == 0 else starts.get(number, _END)
        directory += encoded.ljust(64, b"\x00") + struct.pack("<HBB", len(encoded), kind, 1)
        directory += struct.pack(
            "<III", _FREE, later[0] if later else _FREE, children[0] if children else _FREE
        )
        directory += bytes(16) + struct.pack("<I8x8xIQ", 0, start, size)
    directory_start = place(directory)

    header = bytes.fromhex("d0cf11e0a1b11ae1") + bytes(16)
    header += struct.pack("<HHHHH6x", 0x3E, 3, 0xFFFE, 9, 6)
    mini_sectors = -(-len(mini_fat_data) // 512)
    header += struct.pack(
        "<IIIIIIIII", 0, 1, directory_start, 0, 4096, mini_fat_start, mini_sectors, _END, 0
    )
    header += struct.pack("<109I", 0, *[_FREE] * 108)
    if len(fat) > 128:
        raise ValueError("This small builder has a single allocation table.")
    return header + struct.pack("<128I", *fat, *[_FREE] * (128 - len(fat))) + body


def _vba_compress(data: bytes) -> bytes:
    """The container format macros are stored in, using only uncompressed tokens."""
    if len(data) > 3584:
        raise ValueError("Sample macros must be short.")
    result = b"\x01"
    for start in range(0, len(data), 3584):
        chunk = data[start : start + 3584]
        packed = b"".join(b"\x00" + chunk[i : i + 8] for i in range(0, len(chunk), 8))
        result += struct.pack("<H", 0xB000 | (len(packed) - 1)) + packed
    return result


def vba_streams(modules: dict[str, str], prefix: str = "") -> dict[str, bytes]:
    """A complete macro project, laid out the way Office stores one."""

    def record(kind: int, data: bytes = b"") -> bytes:
        return struct.pack("<HI", kind, len(data)) + data

    word = struct.Struct("<H").pack
    long = struct.Struct("<I").pack
    listing = record(1, long(1)) + record(2, long(0x409)) + record(0x14, long(0x409))
    listing += record(3, word(1252)) + record(4, b"VBAProject") + record(5) + record(0x40)
    listing += record(6) + record(0x3D) + record(7, long(0)) + record(8, long(0))
    listing += struct.pack("<HIIH", 9, 4, 1, 1) + record(0xC) + record(0x3C)
    listing += record(0xF, word(len(modules))) + record(0x13, word(0xFFFF))
    streams = {}
    for name, code in modules.items():
        plain, wide = name.encode(), name.encode("utf-16-le")
        listing += record(0x19, plain) + record(0x47, wide) + record(0x1A, plain)
        listing += record(0x32, wide) + record(0x1C) + record(0x48) + record(0x31, long(0))
        listing += record(0x1E, long(0)) + record(0x2C, word(0xFFFF)) + record(0x21) + record(0x2B)
        source = f'Attribute VB_Name = "{name}"\r\n{code}'.replace("\r\n", "\n")
        streams[f"{prefix}VBA/{name}"] = _vba_compress(
            source.replace("\n", "\r\n").encode("cp1252")
        )
    listing += record(0x10)
    project = "".join(f"Module={name}\r\n" for name in modules)
    return {
        f"{prefix}VBA/dir": _vba_compress(listing),
        f"{prefix}VBA/_VBA_PROJECT": bytes.fromhex("cc61ffff000000"),
        **streams,
        f"{prefix}PROJECT": f'ID="{{0}}"\r\n{project}Name="VBAProject"\r\n'.encode(),
    }


def document(kind: str, files: dict[str, bytes | str]) -> bytes:
    override = f'<Override PartName="/main.xml" ContentType="{CONTENT_TYPES[kind]}"/>'
    return zipped({"[Content_Types].xml": f"<Types>{override}</Types>", **files})


def macro_document(modules: dict[str, str]) -> bytes:
    return document("docm", {"word/vbaProject.bin": ole_file(vba_streams(modules))})


def relationship(kind: str, target: str, mode: str = "External") -> str:
    base = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
    return (
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        f'<Relationship Id="rId1" Type="{base}/{kind}" Target="{target}" TargetMode="{mode}"/>'
        "</Relationships>"
    )


def package(name: str, content: bytes, with_size: bool = True) -> bytes:
    """A file dropped into a document, as Office's Package object stores it."""
    path = b"C:\\Users\\sample\\" + name.encode() + b"\x00"
    data = struct.pack("<H", 2) + name.encode() + b"\x00" + path
    data += (
        struct.pack("<II", 0x30000, len(path)) + path + struct.pack("<I", len(content)) + content
    )
    return (struct.pack("<I", len(data)) if with_size else b"") + data


def rtf_with_package(name: str, content: bytes, settings: str = "") -> bytes:
    native = package(name, content, with_size=False)
    data = struct.pack("<III", 0x501, 2, 8) + b"Package\x00" + struct.pack("<II", 0, 0)
    data += struct.pack("<I", len(native)) + native
    return f"{{\\rtf1 {{\\object\\objemb{settings}{{\\*\\objdata {data.hex()}}}}}}}".encode()


def workbook_stream(sheets: list[tuple[int, int]]) -> bytes:
    """The start of an old Excel workbook, listing sheets as (visibility, type)."""
    data = struct.pack("<HHHH4x", 0x0809, 8, 0x0600, 5)
    for state, kind in sheets:
        entry = struct.pack("<IBB", 0, state, kind) + b"\x05\x00Sheet"
        data += struct.pack("<HH", 0x0085, len(entry)) + entry
    return data + struct.pack("<HH", 0x000A, 0)


def summary_information(author: str, program: str) -> bytes:
    """The property stream in which old Office files keep their metadata."""
    values = b""
    listing = []
    for number, text in ((4, author), (18, program)):
        listing.append((number, 8 + 8 * 2 + len(values)))
        raw = text.encode("cp1252") + b"\x00"
        values += struct.pack("<II", 30, len(raw)) + raw.ljust(-(-len(raw) // 4) * 4, b"\x00")
    section = b"".join(struct.pack("<II", *item) for item in listing) + values
    section = struct.pack("<II", 8 + len(section), len(listing)) + section
    format_id = bytes.fromhex("e0859ff2f94f6810ab9108002b27b3d9")
    return (
        struct.pack("<HHI16sI", 0xFFFE, 0, 0x20006, bytes(16), 1)
        + format_id
        + (struct.pack("<I", 48) + section)
    )


# --- Windows programs -------------------------------------------------------------------

CODE, DATA = 0x60000020, 0x40000040  # May run and be read; may only be read.


def program(
    imports: dict[str, list[str]] | None = None,
    version: dict[str, str] | None = None,
    sections: dict[str, tuple[bytes, int]] | None = None,
    built: int = 0,
    repeatable: bool = False,
    after: bytes = b"",
) -> bytes:
    """A well-formed 64-bit Windows program whose code is only filler, so it does nothing."""
    parts = dict(sections or {".text": (b"\xc3" * 512, CODE)})
    address = 0x1000
    for content, _ in parts.values():
        address += -(-max(1, len(content)) // 0x1000) * 0x1000
    directories = [(0, 0)] * 16

    def add(name: str, build, directory: int) -> None:
        nonlocal address
        content, size = build(address)
        parts[name] = (content, DATA)
        directories[directory] = (address, size)
        address += -(-len(content) // 0x1000) * 0x1000

    if imports:
        add(".idata", lambda base: _imports(imports, base), 1)
    if version:
        add(".rsrc", lambda base: _version_resource(version, base), 2)
    if repeatable:
        entry = struct.pack("<IIHHIIII", 0, built, 0, 0, 16, 0, 0, 0)
        add(".debug", lambda _: (entry, len(entry)), 6)

    offset, rva, table, body = 0x600, 0x1000, b"", b""
    for name, (content, flags) in parts.items():
        raw = content.ljust(-(-len(content) // 512) * 512, b"\x00")
        size = max(1, len(content))
        table += name.encode().ljust(8, b"\x00")
        table += struct.pack("<IIII12xI", size, rva, len(raw), offset + len(body), flags)
        body += raw
        rva += -(-size // 0x1000) * 0x1000
    optional = struct.pack("<HBBIIIII", 0x20B, 14, 0, 512, 0, 0, 0x1000, 0x1000)
    optional += struct.pack("<QII", 0x140000000, 0x1000, 512)
    optional += struct.pack("<HHHHHHIIIIHH", 6, 0, 0, 0, 6, 0, 0, rva, offset, 0, 2, 0)
    optional += struct.pack("<QQQQII", 0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
    optional += b"".join(struct.pack("<II", *entry) for entry in directories)
    coff = struct.pack("<HHIIIHH", 0x8664, len(parts), built, 0, 0, len(optional), 0x22)
    headers = b"MZ" + bytes(58) + struct.pack("<I", 0x80)
    headers = headers.ljust(0x80, b"\x00") + b"PE\x00\x00" + coff + optional + table
    if len(headers) > offset:
        raise ValueError("This small builder has room for a few sections only.")
    return headers.ljust(offset, b"\x00") + body + after


def _imports(imports: dict[str, list[str]], base: int) -> tuple[bytes, int]:
    size = 20 * (len(imports) + 1)
    tables, names = b"", b""
    names_start = size + sum(8 * (len(functions) + 1) for functions in imports.values())
    descriptors = b""
    for library, functions in imports.items():
        table = base + size + len(tables)
        for function in functions:
            tables += struct.pack("<Q", base + names_start + len(names))
            names += b"\x00\x00" + function.encode() + b"\x00"
        tables += bytes(8)
        library_name = base + names_start + len(names)
        names += library.encode() + b"\x00"
        descriptors += struct.pack("<IIIII", table, 0, 0, library_name, table)
    return descriptors + bytes(20) + tables + names, size


def _version_resource(values: dict[str, str], base: int) -> tuple[bytes, int]:
    def block(
        key: str, value: bytes, value_length: int, is_text: int, inside: bytes = b""
    ) -> bytes:
        data = struct.pack("<HH", value_length, is_text) + (key + "\x00").encode("utf-16-le")
        data = data.ljust(-(-(len(data) + 2) // 4) * 4 - 2, b"\x00") + value
        if inside:
            data = data.ljust(-(-(len(data) + 2) // 4) * 4 - 2, b"\x00") + inside
        return struct.pack("<H", len(data) + 2) + data

    def joined(blocks: list[bytes]) -> bytes:
        return b"".join(item.ljust(-(-len(item) // 4) * 4, b"\x00") for item in blocks)

    strings = [
        block(key, (text + "\x00").encode("utf-16-le"), len(text) + 1, 1)
        for key, text in values.items()
    ]
    table = block("StringFileInfo", b"", 0, 1, block("040904b0", b"", 0, 1, joined(strings)))
    fixed = struct.pack("<II", 0xFEEF04BD, 0x10000) + bytes(44)
    content = block("VS_VERSION_INFO", fixed, len(fixed), 0, table)

    def folder(number: int, target: int) -> bytes:
        return bytes(12) + struct.pack("<HHII", 0, 1, number, target)

    tree = folder(16, 0x80000000 | 24) + folder(1, 0x80000000 | 48) + folder(1033, 72)
    tree += struct.pack("<IIII", base + 88, len(content), 0, 0)
    return tree + content, len(tree) + len(content)


# --- Pictures ---------------------------------------------------------------------------


def camera_details(
    tags: dict[int, object], camera: dict[int, object] | None = None, gps: dict | None = None
) -> bytes:
    """The block of tags that cameras store, as EXIF defines it."""
    exif = Image.Exif()
    exif.update(tags)
    if camera:
        exif[0x8769] = camera
    if gps:
        exif[0x8825] = gps
    return exif.tobytes().removeprefix(b"Exif\x00\x00")


def photo(exif: bytes = b"", xmp: str = "") -> bytes:
    """A JPEG with one pixel's worth of filler, and the given details."""
    segments = b""
    for start, content in ((b"Exif\x00\x00", exif), (XMP_MARKER, xmp.encode())):
        if content:
            body = start + content
            segments += b"\xff\xe1" + struct.pack(">H", len(body) + 2) + body
    size = b"\xff\xc0\x00\x0b\x08\x00\x30\x00\x40\x01\x01\x11\x00"  # 64 wide and 48 high.
    return FULL_JPEG[:20] + segments + size + FULL_JPEG[20:]


XMP_MARKER = b"http://ns.adobe.com/xap/1.0/\x00"


def xmp(attributes: str = "", inside: str = "") -> str:
    return (
        '<x:xmpmeta xmlns:x="adobe:ns:meta/">'
        '<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"'
        ' xmlns:xmp="http://ns.adobe.com/xap/1.0/"'
        ' xmlns:xmpMM="http://ns.adobe.com/xap/1.0/mm/"'
        ' xmlns:stEvt="http://ns.adobe.com/xap/1.0/sType/ResourceEvent#">'
        f"<rdf:Description {attributes}>{inside}</rdf:Description></rdf:RDF></x:xmpmeta>"
    )
