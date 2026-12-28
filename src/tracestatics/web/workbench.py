"""What the workbench shows about a case: the filter, the sign map and connections.

Everything here is worked out from saved results. No file is read.
"""

import re
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass, replace
from urllib.parse import urlencode

from tracestatics.display import visible
from tracestatics.findings import Finding
from tracestatics.presentation import (
    KINDS,
    KINDS_ALWAYS_SHOWN,
    Place,
    kind_of,
    level_of,
    main_reason,
    named_hosts,
    notable_links,
    serious_signs,
    trace,
)
from tracestatics.workspace import EvidenceItem

# --- The state of the page, kept in its address -----------------------------------------


@dataclass(frozen=True)
class View:
    """What is filtered, sorted and open. The address holds it, so Back and reload work."""

    path: str
    q: str = ""
    sort: str = ""
    open: str | None = None  # None: not chosen yet. Empty: closed on purpose.
    at: int = 0

    def to(self, **changes: str | int | None) -> str:
        new = replace(self, **changes)
        values = {"q": new.q, "sort": new.sort, "at": new.at}
        query = {name: value for name, value in values.items() if value}
        if new.open is not None:
            query["open"] = new.open
        return new.path + ("?" + urlencode(query) if query else "")

    def sorted_by(self, name: str) -> str:
        """The address for a click on a column heading. A second click reverses the order."""
        return self.to(sort=f"-{name}" if (self.sort or "level") == name else name)


# --- Filter and order -------------------------------------------------------------------

_LEVEL_ORDER = ["high", "medium", "low", "none", "unknown"]
_HASH_START = re.compile(r"[0-9a-f]{4,64}")


def select(items: list[EvidenceItem], query: str, sort: str) -> list[EvidenceItem]:
    """The items that match every word of the filter, in the chosen order."""
    words = query.lower().split()
    found = [item for item in items if all(_matches(item, word) for word in words)]
    keys = {
        "item": lambda item: item.id,
        "name": lambda item: item.original_name.lower(),
        "level": lambda item: _LEVEL_ORDER.index(level_of(item.analysis)),
        "type": lambda item: _type_name(item).lower(),
        "modified": lambda item: item.source_modified_at or "",
        "size": lambda item: item.size_bytes,
    }
    key = keys.get(sort.removeprefix("-"), keys["level"])
    return sorted(found, key=key, reverse=sort.startswith("-"))


def _matches(item: EvidenceItem, word: str) -> bool:
    field, separator, value = word.partition(":")
    if separator and value:
        match field:
            case "level":
                return level_of(item.analysis) == value
            case "type":
                return value == category_of(item) or value in _type_name(item).lower()
            case "sign":
                findings = serious_signs(item)
                return any(value == kind_of(finding) for finding in findings)
            case "link":
                links = notable_links(item.analysis) if item.analysis else []
                return any(value in link.value.lower() for link in links)
            case "hash":
                return _has_hash(item, value)
    text = (item.label, item.original_name, _type_name(item), main_reason(item.analysis))
    if any(word in part.lower() for part in text):
        return True
    return _HASH_START.fullmatch(word) is not None and _has_hash(item, word)


def _has_hash(item: EvidenceItem, start: str) -> bool:
    return any(value.startswith(start) for value in (item.sha256, item.sha1, item.md5))


def _type_name(item: EvidenceItem) -> str:
    return item.identification.label if item.identification else "Unknown"


def category_of(item: EvidenceItem) -> str:
    return item.identification.category if item.identification else "other"


# --- Sign map ---------------------------------------------------------------------------

MAX_COLUMNS = 60


@dataclass(frozen=True)
class Cell:
    item: EvidenceItem
    findings: list[Finding]  # Most serious first. Empty when there is no sign of this kind.

    @property
    def level(self) -> str:
        return self.findings[0].severity if self.findings else "none"


@dataclass(frozen=True)
class SignMap:
    items: list[EvidenceItem]
    rows: list[tuple[str, str, list[Cell]]]  # The kind, its name, and one cell for each item.
    left_out: int
    headline: str


def sign_map(items: list[EvidenceItem]) -> SignMap:
    """Which kinds of sign each file shows: one row for each kind, one column for each file."""
    shown = items
    if len(items) > MAX_COLUMNS:
        shown = sorted(select(items, "", "level")[:MAX_COLUMNS], key=lambda item: item.id)
    files = Counter(
        kind for item in items for kind in {kind_of(sign) for sign in serious_signs(item)}
    )
    rows = []
    for index, (kind, name) in enumerate(KINDS.items()):
        if index >= KINDS_ALWAYS_SHOWN and not files[kind]:
            continue
        cells = [
            Cell(item, [s for s in serious_signs(item) if kind_of(s) == kind]) for item in shown
        ]
        rows.append((kind, name, cells))
    headline = ""
    if files:
        kind = max(KINDS, key=lambda name: files[name])  # The first of equals.
        number = files[kind]
        total = f"{len(items)} file" if len(items) == 1 else f"{len(items)} files"
        headline = f"Most common: {KINDS[kind].lower()}, in {number} of {total}"
    return SignMap(shown, rows, len(items) - len(shown), headline)


# --- Connections ------------------------------------------------------------------------

_MAX_IN_COLUMN = 4
_WIDTH, _ROW_HEIGHT, _TOP = 480, 76, 52
_MAX_NAME = 19


@dataclass(frozen=True)
class Node:
    kind: str  # "part", "file", "address" or "other"
    name: str
    full_name: str
    level: str
    href: str
    x: int
    y: int


@dataclass(frozen=True)
class Connections:
    headings: list[tuple[int, str]]
    nodes: list[Node]
    edges: list[tuple[str, str]]  # The kind of line, and its path.
    width: int
    height: int
    left_out: int


def connections(
    item: EvidenceItem, items: list[EvidenceItem], case_path: str
) -> Connections | None:
    """What is inside a file, which addresses it names, and which other files name them too.

    Drawn from left to right, one column for each. None if there is nothing to connect.
    """
    findings = serious_signs(item)
    parts = list(_parts_with_signs(trace(item.original_name, findings)))
    parts.sort(key=lambda entry: -max(sign.severity.rank for sign in entry[1].findings))
    hosts = named_hosts(item)
    sharing = (
        [(other, named_hosts(other)) for other in items if other.id != item.id] if hosts else []
    )
    # Shared addresses come first, as they are what ties a case together.
    ordered = sorted(hosts, key=lambda host: not any(host in known for _, known in sharing))
    shown_hosts = ordered[:_MAX_IN_COLUMN]
    others = [(other, known) for other, known in sharing if known.keys() & set(shown_hosts)]
    if not parts and not hosts:
        return None

    columns = [("part", "Inside it", len(parts)), ("file", "This file", 1)]
    columns += [("address", "Mentions", len(hosts)), ("other", "Also in", len(others))]
    columns = [column for column in columns if column[2]]
    x_of = {
        kind: round(_WIDTH * (index + 0.5) / len(columns))
        for index, (kind, _, _) in enumerate(columns)
    }
    tallest = max(min(count, _MAX_IN_COLUMN) for _, _, count in columns)

    def y_of(index: int, count: int) -> int:
        offset = (tallest - min(count, _MAX_IN_COLUMN)) / 2
        return round(_TOP + _ROW_HEIGHT * (index + offset))

    centre = Node(
        "file", _short(item.original_name), item.original_name, level_of(item.analysis),
        f"{case_path}/evidence/{item.label}", x_of["file"], y_of(0, 1),
    )  # fmt: skip
    nodes, edges = [centre], []
    for index, (full_name, place) in enumerate(parts[:_MAX_IN_COLUMN]):
        sign = place.findings[0]
        node = Node(
            "part", _short(place.name), full_name, sign.severity,
            f"#{sign.code}", x_of["part"], y_of(index, len(parts)),
        )  # fmt: skip
        nodes.append(node)
        edges.append(("inside", _curve(node, centre)))
    addresses = {}
    for index, host in enumerate(shown_hosts):
        node = Node(
            "address", _short(hosts[host]), hosts[host], "none",
            f"{case_path}?{urlencode({'q': f'link:{host}'})}",
            x_of["address"], y_of(index, len(hosts)),
        )  # fmt: skip
        addresses[host] = node
        nodes.append(node)
        edges.append(("names", _curve(centre, node)))
    for index, (other, known) in enumerate(others[:_MAX_IN_COLUMN]):
        full_name = f"{other.label} {other.original_name}"
        node = Node(
            "other", _short(full_name), full_name, level_of(other.analysis),
            f"{case_path}?open={other.label}", x_of["other"], y_of(index, len(others)),
        )  # fmt: skip
        nodes.append(node)
        edges += [
            ("names", _curve(address, node)) for host, address in addresses.items() if host in known
        ]
    return Connections(
        headings=[(x_of[kind], heading) for kind, heading, _ in columns],
        nodes=nodes,
        edges=edges,
        width=_WIDTH,
        height=_TOP + _ROW_HEIGHT * tallest - 14,
        left_out=sum(max(0, count - _MAX_IN_COLUMN) for _, _, count in columns),
    )


def _parts_with_signs(place: Place, above: tuple[str, ...] = ()) -> Iterator[tuple[str, Place]]:
    for name, inner in place.inside.items():
        path = (*above, name)
        if inner.findings:
            yield " > ".join(path), inner
        yield from _parts_with_signs(inner, path)


def _short(name: str) -> str:
    """Keep the start and the end, because the ending of a file name matters."""
    name = visible(name)
    if len(name) <= _MAX_NAME:
        return name
    return f"{name[: _MAX_NAME - 7]}…{name[-6:]}"


def _curve(start: Node, end: Node) -> str:
    middle = (start.x + end.x) // 2
    return f"M{start.x} {start.y}C{middle} {start.y} {middle} {end.y} {end.x} {end.y}"
