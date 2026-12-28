"""The bytes of a file as rows of hexadecimal text, with the evidence marked."""

import re
from dataclasses import dataclass
from itertools import groupby
from typing import TYPE_CHECKING

from tracestatics.presentation import serious_signs

if TYPE_CHECKING:
    from tracestatics.workspace import EvidenceItem

BYTES_IN_ROW = 16
BYTES_SHOWN = 12 * BYTES_IN_ROW
_ROWS_BEFORE = 2


@dataclass(frozen=True)
class Mark:
    """A place in the file itself that a finding or the type detection points to."""

    offset: int
    name: str
    level: str  # A severity, or "signature".


@dataclass(frozen=True)
class Run:
    """Neighbouring bytes that look the same."""

    style: str
    hex: str
    text: str


@dataclass(frozen=True)
class ByteView:
    rows: list[tuple[str, list[Run]]]
    marks: list[Mark]
    start: int
    end: int
    size: int

    @property
    def previous(self) -> int | None:
        return max(0, self.start - BYTES_SHOWN) if self.start else None

    @property
    def following(self) -> int | None:
        return self.end if self.end < self.size else None


def window_before(offset: int) -> int:
    """Where to start showing bytes, so that a place in the file has some context above it."""
    return max(0, offset // BYTES_IN_ROW - _ROWS_BEFORE) * BYTES_IN_ROW


def window_start(at: int, size: int) -> int:
    """The first byte to show: at the start of a row, and never past the end of the file."""
    return min(max(0, at), max(0, size - 1)) // BYTES_IN_ROW * BYTES_IN_ROW


def byte_view(item: "EvidenceItem", data: bytes, start: int) -> ByteView:
    details = _marked_places(item)
    styles = [_byte_style(value) for value in data]
    for mark, detail in reversed(details):  # The most serious is painted last.
        first = mark.offset - start
        if 0 <= first < len(data):
            last = min(first + _marked_length(detail, data[first:]), len(data))
            styles[first:last] = [f"mark mark-{mark.level}"] * (last - first)
    rows = []
    for row in range(0, len(data), BYTES_IN_ROW):
        cells = list(zip(styles, data, strict=True))[row : row + BYTES_IN_ROW]
        runs = []
        for style, group in groupby(cells, key=lambda cell: cell[0]):
            values = bytes(value for _, value in group)
            text = "".join(chr(value) if 0x20 <= value < 0x7F else "·" for value in values)
            runs.append(Run(style, values.hex(" "), text))
        rows.append((f"{start + row:06x}", runs))
    marks = {mark.offset: mark for mark, _ in reversed(details)}
    ordered = [marks[offset] for offset in sorted(marks)]
    return ByteView(rows, ordered, start, start + len(data), item.size_bytes)


def _marked_places(item: "EvidenceItem") -> list[tuple[Mark, str]]:
    """Most serious first, then the file signatures. Offsets in inner parts do not count."""
    places = [
        (Mark(entry.offset, finding.title, finding.severity), entry.detail)
        for finding in (item.analysis.findings if item.analysis else [])
        for entry in finding.evidence
        if entry.part is None and entry.offset is not None
    ]
    basis = item.identification.basis if item.identification else []
    places += [
        (Mark(entry.offset, entry.detail.partition(":")[0], "signature"), entry.detail)
        for entry in basis
        if entry.offset is not None
    ]
    return places


def _marked_length(detail: str, data: bytes) -> int:
    """How many bytes the evidence covers, if its text says so. Otherwise, only the first."""
    quoted = detail.partition(": ")[2] or detail
    in_hex = re.match(r"(?:[0-9A-F]{2}(?: |$))+", quoted)
    for wanted in (bytes.fromhex(in_hex[0]) if in_hex else b"", quoted.encode()):
        if wanted and data.startswith(wanted[: len(data)]):
            return len(wanted)
    return 1


def _byte_style(value: int) -> str:
    if value == 0:
        return "zero"
    if 0x20 <= value < 0x7F:
        return "printable"
    return "high-byte" if value >= 0x80 else "control"


def main_evidence(item: "EvidenceItem") -> tuple[str, int] | None:
    """The most serious finding that points into the file itself, and where it points."""
    for finding in serious_signs(item):
        for entry in finding.evidence:
            if entry.part is None and entry.offset is not None:
                return finding.code, entry.offset
    return None
