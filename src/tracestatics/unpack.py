"""Open up a file: the entries of an archive, data after the end, and encoded blocks.

Everything here is bounded, because a tiny archive can expand to fill a disk.
"""

import io
import lzma
import zipfile
import zlib
from collections import deque
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

import olefile

from tracestatics import hidden, images, office
from tracestatics.context import DocumentContext, Results
from tracestatics.filetypes import (
    ARCHIVE,
    DOCUMENT,
    EXECUTABLE,
    IMAGE,
    MEDIA,
    OTHER,
    RUNNABLE_EXTENSIONS,
    SCRIPT,
)
from tracestatics.findings import Evidence, Severity
from tracestatics.identify import Detection, detect_bytes, name_observations

MIB = 1024 * 1024
MAX_PARTS = 2000
MAX_DEPTH = 6
MAX_PART_BYTES = 32 * MIB
MAX_TOTAL_BYTES = 128 * MIB
BOMB_BYTES = 100 * MIB
BOMB_RATIO = 100

FILE = "file"
ENTRY = "entry"
APPENDED = "appended"
ENCODED = "encoded"
ATTACHED = "attached"  # Embedded in a document, sometimes with a name of its own.

PROGRAM_TYPES = frozenset({"pe_exe", "pe_dll", "elf", "macho", "lnk", "msi"})

_UNREADABLE = (
    zipfile.BadZipFile,
    zlib.error,
    lzma.LZMAError,
    NotImplementedError,
    RuntimeError,
    EOFError,
    OSError,
    ValueError,
)


@dataclass(frozen=True)
class Part:
    data: bytes
    name: str | None  # Where it was found. None is the file itself.
    label: str  # Its own name, such as an archive entry's.
    origin: str
    detection: Detection
    holders: tuple[Detection, ...] = ()  # What contains it, nearest first.

    @property
    def carrier(self) -> Detection:
        """The nearest holder that is more than a wrapper, or else the wrapper itself.

        A program in a Word file is suspicious even if that Word file is inside a ZIP.
        """
        for holder in self.holders:
            if holder.file_type.category != ARCHIVE and holder.file_type.type_id != "ole":
                return holder
        return self.holders[0]


class Unpacker:
    def __init__(self, results: Results) -> None:
        self._results = results
        self._findings = results.findings
        self._queue: deque[Part] = deque()
        self._parts = 0
        self._unpacked_bytes = 0
        self._skipped = 0
        self._unreadable = 0

    def walk(self, data: bytes, detection: Detection, file_name: str = "") -> Iterator[Part]:
        """Yield the file, then every part found inside it, however deeply nested."""
        self._queue.append(Part(data, None, file_name, FILE, detection))
        while self._queue:
            part = self._queue.popleft()
            self._parts += 1
            yield part
            self._open(part)

    @property
    def limits(self) -> list[str]:
        """What was left out, so that a gap is never mistaken for a clean result."""
        notes = []
        if self._skipped:
            notes.append(f"{self._skipped} inner parts were not examined: a safety limit applies.")
        if self._unreadable:
            notes.append(f"{self._unreadable} inner parts could not be read.")
        return [*notes, *dict.fromkeys(self._results.notes)]

    def _open(self, part: Part) -> None:
        type_id = part.detection.file_type.type_id
        start = hidden.appended_start(type_id, part.data)
        if start is not None:
            self._report_appended(part, start)
        if part.data.startswith(b"PK\x03\x04"):
            opened = self._open_zip(part)
        else:
            opened = type_id == "gzip" and self._open_gzip(part)
        if not opened:  # An archive's entries are searched one by one instead.
            self._open_base64(part)
        self._inspect_document(part)

    def _inspect_document(self, part: Part) -> None:
        def emit(label: str, data: bytes, file_name: str) -> str:
            name = f"{part.name} > {label}" if part.name else label
            if self._allowed_bytes(part) < max(1, len(data)):
                self._skipped += 1
            else:
                detection = detect_bytes(data, file_name)
                self._enqueue(part, data, label, ATTACHED, detection, file_name)
            return name

        context = DocumentContext(self._results, part.name, emit)
        type_id = part.detection.file_type.type_id
        holder = part.holders[0].file_type.type_id if part.holders else ""
        if part.data.startswith(olefile.MAGIC):
            office.inspect_ole(part.data, context)
        elif type_id == "rtf":
            office.inspect_rtf(part.data, context)
        elif type_id == "pdf":
            from tracestatics import pdf  # Slow to load, so only when a file needs it.

            pdf.inspect_pdf(part.data, context)
        elif type_id in ("pe_exe", "pe_dll"):
            from tracestatics import programs

            programs.inspect_pe(part.data, _own_name(part), context)
        elif type_id in images.IMAGE_TYPES:
            images.inspect_image(type_id, part.data, context)
        elif part.origin == ENTRY and holder in office.OOXML_TYPES:
            office.inspect_ooxml_entry(part.label, part.data, context)
        elif part.origin == ENTRY and holder == "odf":
            office.inspect_odf_entry(part.label, part.data, context)

    def _enqueue(
        self,
        parent: Part,
        data: bytes,
        label: str,
        origin: str,
        detection: Detection,
        file_name: str | None = None,
    ) -> None:
        self._unpacked_bytes += len(data)
        name = f"{parent.name} > {label}" if parent.name else label
        holders = (parent.detection, *parent.holders)
        own_name = label if file_name is None else file_name
        self._queue.append(Part(data, name, own_name, origin, detection, holders))

    def _allowed_bytes(self, parent: Part) -> int:
        """How much more may be unpacked. Zero means this part must be skipped."""
        if len(parent.holders) >= MAX_DEPTH or self._parts + len(self._queue) >= MAX_PARTS:
            return 0
        return min(MAX_PART_BYTES, MAX_TOTAL_BYTES - self._unpacked_bytes)

    # --- Archives -----------------------------------------------------------------------

    def _open_zip(self, part: Part) -> bool:
        try:
            archive = zipfile.ZipFile(io.BytesIO(part.data))
        except _UNREADABLE:
            return False  # Identification already reports a damaged archive.
        with archive:
            for info in archive.infolist():
                if not info.is_dir():
                    self._open_entry(part, archive, info)
        return True

    def _open_entry(self, part: Part, archive: zipfile.ZipFile, info: zipfile.ZipInfo) -> None:
        label = _storable(info.filename)[:200]
        where = Evidence(f"Entry: {label}", part=part.name)
        if info.flag_bits & 1:
            self._findings.add(
                "encrypted_archive",
                "Password-protected archive",
                Severity.LOW,
                "The entries cannot be examined without the password. Attackers use this to get "
                "past scanners, and give the password in the message.",
                [where],
            )
            if Path(label.strip().lower()).suffix in RUNNABLE_EXTENSIONS:
                self._findings.add(
                    "locked_program",
                    "Program inside a password-protected archive",
                    Severity.MEDIUM,
                    "The name shows that Windows can run this entry, but the password keeps "
                    "scanners from checking it. Some companies send their own programs this way.",
                    [where],
                )
            for observation in name_observations(label):
                self._findings.add(*judged_name(observation.code), observation.evidence)
            return
        if info.file_size > BOMB_BYTES and info.file_size > BOMB_RATIO * info.compress_size:
            self._findings.add(
                "decompression_bomb",
                "Entry that expands to an extreme size",
                Severity.MEDIUM,
                "A small archive that expands enormously can be meant to crash the program that "
                "opens it.",
                [
                    Evidence(
                        f"{label}: {info.compress_size:,} bytes expand to {info.file_size:,}",
                        part=part.name,
                    )
                ],
            )
        allowed = self._allowed_bytes(part)
        if info.file_size > allowed or allowed <= 0:
            self._skipped += 1
            return
        try:
            with archive.open(info) as entry:
                data = entry.read(allowed + 1)
        except _UNREADABLE:
            self._unreadable += 1
            return
        if len(data) > allowed:
            self._skipped += 1
            return
        self._enqueue(part, data, label, ENTRY, detect_bytes(data, label))

    def _open_gzip(self, part: Part) -> bool:
        allowed = self._allowed_bytes(part)
        if allowed <= 0:
            self._skipped += 1
            return False
        stream = zlib.decompressobj(wbits=31)
        try:
            data = stream.decompress(part.data, allowed)
        except zlib.error:
            self._unreadable += 1
            return False
        if stream.unconsumed_tail:
            self._skipped += 1  # Only the beginning is examined.
        self._enqueue(part, data, "decompressed content", ENTRY, detect_bytes(data))
        return True

    # --- Data after the end -------------------------------------------------------------

    def _report_appended(self, part: Part, start: int) -> None:
        type_id = part.detection.file_type.type_id
        is_program = type_id in ("pe_exe", "pe_dll")
        data = part.data[start : hidden.pe_signature_start(part.data) if is_program else None]
        if len(data) < hidden.MIN_APPENDED_BYTES:
            return  # Only the program's signature.
        detection = detect_bytes(data)
        kind = detection.file_type
        host = part.detection.file_type.label
        evidence = [
            Evidence(f"{len(data):,} bytes after the end of the {host}", start, part.name),
            Evidence(f"They are: {kind.label}", start, part.name),
        ]
        if is_program:
            self._findings.add(
                "data_after_program",
                "Data kept behind the program",
                Severity.INFO,
                "Windows ignores it, but the program can read it. Installers keep their files "
                "there, and some malware keeps its settings there.",
                evidence,
            )
        elif kind.category in (EXECUTABLE, SCRIPT):
            self._findings.add(
                "appended_program",
                "Program hidden after the end of the file",
                Severity.HIGH,
                "The file opens normally, so nobody notices the program behind it. Another "
                "program can then extract and run it.",
                evidence,
            )
        elif kind.category in (ARCHIVE, DOCUMENT):
            self._findings.add(
                "appended_archive",
                "Another file hidden after the end of the file",
                Severity.MEDIUM,
                "Viewers ignore whatever follows the end, which makes it a simple hiding place.",
                evidence,
            )
        elif kind.category in (IMAGE, MEDIA):
            self._findings.add(
                "appended_media",
                "Picture or video after the end of the file",
                Severity.INFO,
                "Phones store motion photos and extra image versions this way.",
                evidence,
            )
        else:
            self._findings.add(
                "appended_data",
                "Extra data after the end of the file",
                Severity.LOW,
                "Viewers ignore it, so it can hide something. Some cameras and editors also leave "
                "their own data there.",
                evidence,
            )
        if self._allowed_bytes(part) >= len(data):
            self._enqueue(part, data, f"data after the end of the {host}", APPENDED, detection)
        else:
            self._skipped += 1

    # --- Encoded blocks -----------------------------------------------------------------

    def _open_base64(self, part: Part) -> None:
        if part.origin == APPENDED:
            return  # The part it came from has already been searched.
        for index, (offset, data) in enumerate(hidden.base64_blocks(part.data)):
            if index >= hidden.MAX_BASE64_BLOCKS:
                self._skipped += 1
                return
            detection = detect_bytes(data)
            wide = hidden.is_wide_text(data)
            kind = detection.file_type
            if kind.category == OTHER and not wide:
                continue  # Not Base64 of anything recognisable.
            evidence = [
                Evidence(f"Decodes to {len(data):,} bytes: {kind.label}", offset, part.name)
            ]
            if kind.type_id in PROGRAM_TYPES:
                self._findings.add(
                    "program_encoded_as_text",
                    "Program hidden as encoded text",
                    Severity.HIGH,
                    "Writing a program as Base64 text gets it past filters that look for programs. "
                    "A script can turn it back and run it.",
                    evidence,
                )
            elif wide:
                self._findings.add(
                    "encoded_wide_text",
                    "Encoded text in the form PowerShell runs",
                    Severity.MEDIUM,
                    "This is Base64 of UTF-16 text, the exact form that PowerShell's encoded "
                    "commands need. Little else uses it.",
                    [Evidence(f"Decodes to: {_wide_preview(data)}", offset, part.name)],
                )
            if self._allowed_bytes(part) < len(data):
                self._skipped += 1
                continue
            self._enqueue(part, data, f"Base64 text at byte {offset:,}", ENCODED, detection)


def judged_name(code: str) -> tuple[str, str, Severity, str]:
    """The finding for a deceptive file name, wherever that name was seen."""
    if code == "double_extension":
        return (
            code,
            "Name disguised with a double extension",
            Severity.HIGH,
            "Windows hides known extensions by default, so a name like invoice.pdf.exe is shown "
            "as invoice.pdf. There is almost no innocent reason to name a file this way.",
        )
    return (
        code,
        "Name containing hidden direction characters",
        Severity.HIGH,
        "These invisible characters reverse part of the name on screen, so a program can appear "
        "to end in a harmless extension.",
    )


def _own_name(part: Part) -> str:
    """The part's file name. Labels such as "decompressed content" are only descriptions."""
    if part.origin not in (FILE, ENTRY, ATTACHED):
        return ""
    return part.label.replace("\\", "/").rsplit("/", 1)[-1]


def _wide_preview(data: bytes) -> str:
    return data[:240].decode("utf-16-le", "replace").replace("\r", " ").replace("\n", " ")


def _storable(name: str) -> str:
    return name.encode("utf-8", "backslashreplace").decode("utf-8")
