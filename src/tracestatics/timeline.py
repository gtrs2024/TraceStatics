"""Put every date of a case in order, and point out dates that cannot all be true.

There are three kinds of dates, and they do not deserve the same trust:

RECORDED  Written by TraceStatics and sealed in the custody log.
DISK      The file's own dates. Copying a file changes them, and anyone can set them.
INSIDE    Claims stored in the content by the program, camera or signing service.

Many dates do not say which time zone they mean. Such a date stands for every moment it could
be, from UTC+14 to UTC-12. A contradiction is only reported if no time zone could explain it.

Everything here is worked out from recorded values, so the same case always gives the same
result. A contradiction never changes a file's rating: it is about trust, not danger.
"""

from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from itertools import pairwise
from typing import TYPE_CHECKING

from tracestatics.findings import MetadataEntry
from tracestatics.presentation import trail

if TYPE_CHECKING:
    from tracestatics.workspace import EvidenceItem

RECORDED = "recorded"
DISK = "disk"
INSIDE = "inside"
SOURCES = {
    RECORDED: "Recorded by TraceStatics",
    DISK: "Date of the file",
    INSIDE: "Inside the file",
}

CLOCK_ERROR = timedelta(hours=1)
ONE_DAY = timedelta(days=1)
_FURTHEST_EAST, _FURTHEST_WEST = timedelta(hours=14), timedelta(hours=12)
MAX_FACTS = 6

RECEIVED, DISK_CREATED, DISK_MODIFIED = "Received", "Disk created", "Disk modified"
_EVENTS = {
    RECEIVED: "Received as evidence",
    DISK_CREATED: "File created on its disk",
    DISK_MODIFIED: "File last changed on its disk",
    "Created": "Content created",
    "Modified": "Content last saved",
    "Last printed": "Last printed",
    "Taken": "Picture taken",
    "Digitized": "Picture digitized",
    "Satellite time": "Satellite time stored",
    "Saved": "Saved by an editor",
    "Built": "Program built",
    "Signed": "Program signed",
}

# When each version could first be used, counting public test versions. Office 2013 calls
# itself 15 and Office 2016 calls itself 16, as does every version since.
_OFFICE_VERSIONS = {
    12: ("Office 2007", datetime(2005, 11, 1, tzinfo=UTC)),
    14: ("Office 2010", datetime(2009, 7, 1, tzinfo=UTC)),
    15: ("Office 2013", datetime(2012, 7, 1, tzinfo=UTC)),
    16: ("Office 2016", datetime(2015, 1, 1, tzinfo=UTC)),
}
_PDF_VERSIONS = {
    "1.4": datetime(2001, 1, 1, tzinfo=UTC),
    "1.5": datetime(2003, 1, 1, tzinfo=UTC),
    "1.6": datetime(2004, 6, 1, tzinfo=UTC),
    "1.7": datetime(2006, 1, 1, tzinfo=UTC),
    "2.0": datetime(2017, 1, 1, tzinfo=UTC),
}
_OFFICE_XML_START = datetime(2005, 11, 1, tzinfo=UTC)
_WINDOWS_PROGRAM_START = datetime(1992, 1, 1, tzinfo=UTC)
_OFFICE_DETAILS = ("docprops/core.xml", "docprops/app.xml", "meta.xml")


@dataclass(frozen=True)
class Moment:
    """One date, and where it comes from."""

    name: str
    source: str
    when: datetime  # In UTC. If the zone is not known, the local time as it was written.
    zone_known: bool
    label: str
    file_name: str
    part: str | None = None

    @property
    def event(self) -> str:
        return _EVENTS[self.name]

    @property
    def earliest(self) -> datetime:
        return self.when if self.zone_known else self.when - _FURTHEST_EAST

    @property
    def latest(self) -> datetime:
        return self.when if self.zone_known else self.when + _FURTHEST_WEST

    @property
    def clock_text(self) -> str:
        return f"{self.when:%Y-%m-%d %H:%M:%S}{' UTC' if self.zone_known else ''}"

    @property
    def time_text(self) -> str:
        return self.clock_text + ("" if self.zone_known else ", zone not known")

    def surely_after(self, other: "Moment", margin: timedelta) -> bool:
        return self.earliest > other.latest + margin


@dataclass(frozen=True)
class Fact:
    """One side of a contradiction, in words."""

    detail: str
    part: str | None = None


@dataclass(frozen=True)
class Contradiction:
    code: str
    title: str
    why: str
    facts: list[Fact]
    moments: list[Moment]


@dataclass(frozen=True)
class ItemTimeline:
    label: str
    file_name: str
    moments: list[Moment]
    contradictions: list[Contradiction]

    @property
    def disputed(self) -> set[Moment]:
        return {moment for item in self.contradictions for moment in item.moments}


def item_timeline(item: "EvidenceItem") -> ItemTimeline:
    moments = sorted(_moments(item), key=_order)
    return ItemTimeline(item.label, item.original_name, moments, list(_judge(item, moments)))


def merged(timelines: Iterable[ItemTimeline]) -> list[Moment]:
    return sorted((moment for entry in timelines for moment in entry.moments), key=_order)


def _order(moment: Moment) -> tuple[datetime, str, int]:
    return moment.when, moment.label, list(_EVENTS).index(moment.name)


# --- Collecting the dates ---------------------------------------------------------------


def _moments(item: "EvidenceItem") -> Iterator[Moment]:
    def moment(name: str, source: str, text: str | None, part: str | None = None) -> list[Moment]:
        parsed = read_date(text)
        if parsed is None:
            return []
        when, zone_known = parsed
        return [Moment(name, source, when, zone_known, item.label, item.original_name, part)]

    yield from moment(RECEIVED, RECORDED, item.received_at)
    yield from moment(DISK_CREATED, DISK, item.source_created_at)
    yield from moment(DISK_MODIFIED, DISK, item.source_modified_at)
    seen = set()
    for entry in item.analysis.metadata if item.analysis else []:
        if entry.name not in _EVENTS:
            continue
        for found in moment(entry.name, INSIDE, entry.value, entry.part):
            if found not in seen:
                seen.add(found)
                yield found


def read_date(text: str | None) -> tuple[datetime, bool] | None:
    """A date in UTC, and whether its time zone was given. None if it is not a full date."""
    if not text or len(text) < 16:  # A day without a time is too vague to compare.
        return None
    try:
        parsed = datetime.fromisoformat(text)
        if parsed.tzinfo is None:
            result = parsed.replace(tzinfo=UTC), False
        else:
            result = parsed.astimezone(UTC), True
    except (ValueError, OverflowError):
        return None
    # Leave room for comparisons, which add and subtract days.
    return result if 1 < result[0].year < 9999 else None


# --- Finding contradictions -------------------------------------------------------------


@dataclass
class _Content:
    """The file itself, or one file inside it, with the dates and details it states."""

    owner: tuple[str, ...]
    moments: dict[str, list[Moment]] = field(default_factory=dict)
    details: dict[str, MetadataEntry] = field(default_factory=dict)

    def last(self, *names: str) -> Moment | None:
        found = [moment for name in names for moment in self.moments.get(name, [])]
        return max(found, key=lambda moment: moment.when, default=None)

    @property
    def finished(self) -> Moment | None:
        """When the content says it reached its present state."""
        if modified := self.last("Modified", "Saved"):
            return modified
        # A PDF is written in one go, so without a later date it was finished when created.
        return self.last("Created") if "PDF version" in self.details else None

    @property
    def newest(self) -> Moment | None:
        return self.last("Modified", "Saved", "Created", "Taken", "Built", "Signed")


def _owner(part: str | None) -> tuple[str, ...]:
    """Office keeps a document's details in an inner part. They describe the document."""
    steps = trail(part)
    if steps and steps[-1].lower().lstrip("/") in _OFFICE_DETAILS:
        steps = steps[:-1]
    return tuple(steps)


def _judge(item: "EvidenceItem", moments: list[Moment]) -> Iterator[Contradiction]:
    contents: dict[tuple[str, ...], _Content] = {}
    for moment in moments:
        if moment.source == INSIDE:
            content = contents.setdefault(_owner(moment.part), _Content(_owner(moment.part)))
            content.moments.setdefault(moment.name, []).append(moment)
    for entry in item.analysis.metadata if item.analysis else []:
        owner = _owner(entry.part)
        contents.setdefault(owner, _Content(owner)).details.setdefault(entry.name, entry)

    checks = (
        _dated_after_received(moments),
        _file_older_than_content(moments, contents.get(())),
        *(check for content in contents.values() for check in _within(content)),
        _newer_inside(contents),
    )
    by_code: dict[str, Contradiction] = {}
    for found in checks:
        if found is None:
            continue
        if known := by_code.get(found.code):
            known.facts.extend(fact for fact in found.facts if fact not in known.facts)
            known.moments.extend(found.moments)
        else:
            by_code[found.code] = found
    for found in by_code.values():
        del found.facts[MAX_FACTS:]
        yield found


def _fact(moment: Moment) -> Fact:
    return Fact(f"{moment.event}: {moment.time_text}", moment.part)


def _pair(code: str, title: str, why: str, *moments: Moment) -> Contradiction:
    return Contradiction(code, title, why, [_fact(item) for item in moments], list(moments))


def _dated_after_received(moments: list[Moment]) -> Contradiction | None:
    received = next((item for item in moments if item.name == RECEIVED), None)
    if received is None:
        return None
    late = [item for item in moments if item.surely_after(received, CLOCK_ERROR)]
    if not late:
        return None
    return _pair(
        "dated_after_received",
        "Dated later than it was received",
        "Nothing can happen to a file after we already have it. The clock of the computer that "
        "wrote the date was wrong, or someone changed the date.",
        received,
        *late,
    )


def _file_older_than_content(
    moments: list[Moment], content: _Content | None
) -> Contradiction | None:
    changed = next((item for item in moments if item.name == DISK_MODIFIED), None)
    newest = content.newest if content else None
    if changed is None or newest is None or not newest.surely_after(changed, ONE_DAY):
        return None
    return _pair(
        "file_older_than_content",
        "File date is older than the content",
        "The content was made after the file was last changed, which is not possible. Someone "
        "may have set the file date back. A wrong clock has the same effect.",
        changed,
        newest,
    )


def _within(content: _Content) -> Iterator[Contradiction | None]:
    modified = content.last("Modified")
    started = [
        moment
        for name in ("Created", "Taken", "Digitized")
        for moment in content.moments.get(name, [])
        if modified and moment.surely_after(modified, CLOCK_ERROR)
    ]
    if modified and started:
        yield _pair(
            "saved_before_created",
            "Last saved before it was created",
            "The two dates cannot both be right. A clock was changed in between, or one of the "
            "dates was edited.",
            *started,
            modified,
        )
    built, signed = content.last("Built"), content.last("Signed")
    if built and signed and built.surely_after(signed, ONE_DAY):
        yield _pair(
            "built_after_signed",
            "Built after it was signed",
            "A program has to exist before it can be signed. The build date is easy to change, "
            "so it is the more likely one to be wrong.",
            built,
            signed,
        )
    taken, satellite = content.last("Taken"), content.last("Satellite time")
    if taken and satellite:
        first, second = sorted((taken, satellite), key=lambda moment: moment.when)
        if second.surely_after(first, ONE_DAY):
            yield _pair(
                "camera_and_satellite_differ",
                "Camera clock and satellite time do not agree",
                "Satellites send the exact time, and a different time zone cannot explain this "
                "gap. The camera's clock was wrong, or one of the dates was changed.",
                taken,
                satellite,
            )
    yield _too_early(content)


def _too_early(content: _Content) -> Contradiction | None:
    """A date from before the program or format existed."""
    built = content.last("Built")
    if built and built.latest < _WINDOWS_PROGRAM_START:
        return _anachronism(built, "Windows programs of this kind appeared in 1993")
    finished = content.finished
    if finished is None:
        return None
    program, version = content.details.get("Program"), content.details.get("Program version")
    if program and version and program.value.startswith("Microsoft"):
        known = _OFFICE_VERSIONS.get(_major(version.value))
        if known and finished.latest < known[1]:
            detail = f"Saved by version {version.value}: {known[0]}, first seen in {known[1].year}"
            return _anachronism(finished, detail, version.part)
    if version and _is_office_xml(finished) and finished.latest < _OFFICE_XML_START:
        return _anachronism(finished, "This Office format first appeared in 2005")
    if pdf := content.details.get("PDF version"):
        start = _PDF_VERSIONS.get(pdf.value)
        if start and finished.latest < start:
            detail = f"PDF version {pdf.value} first appeared in {start.year}"
            return _anachronism(finished, detail, pdf.part)
    return None


def _is_office_xml(moment: Moment) -> bool:
    return (moment.part or "").lower().endswith("docprops/core.xml")


def _anachronism(moment: Moment, detail: str, part: str | None = None) -> Contradiction:
    return Contradiction(
        "older_than_its_program",
        "Dated before its program or format existed",
        "The file cannot have reached its present form on that date. The date was changed, the "
        "clock was wrong, or a tool rewrote the file and kept the old date.",
        [_fact(moment), Fact(detail, part)],
        [moment],
    )


def _major(version: str) -> int:
    digits = version.split(".")[0].strip()
    return int(digits) if digits.isascii() and digits.isdigit() and len(digits) < 4 else 0


def _newer_inside(contents: dict[tuple[str, ...], _Content]) -> Contradiction | None:
    """A file cannot have been finished before something that is inside it."""
    involved: list[Moment] = []
    for owner, content in contents.items():
        newest = content.newest
        if not owner or newest is None:
            continue
        for depth in range(len(owner) - 1, -1, -1):
            holder = contents.get(owner[:depth])
            if holder is None or holder.finished is None:
                continue
            if newest.surely_after(holder.finished, ONE_DAY):
                involved += [holder.finished, newest]
            break
    if not involved:
        return None
    return _pair(
        "newer_than_its_container",
        "Contains something newer than itself",
        "A document cannot have been finished before a file that is inside it. The date of the "
        "document was probably changed.",
        *dict.fromkeys(involved),
    )


# --- Showing it -------------------------------------------------------------------------

MAX_LISTED = 500
MAX_ROWS = 40
MAX_TICKS = 8
# A date outside this window is listed, but it would squeeze all others into one spot.
_CHART_FIRST, _CHART_LAST = datetime(1970, 1, 1, tzinfo=UTC), datetime(2100, 1, 1, tzinfo=UTC)

NO_CONTRADICTIONS = "No contradictions were found. That does not prove that the dates are right."


def contradiction_summary(timelines: Iterable[ItemTimeline]) -> str:
    number = sum(1 for entry in timelines if entry.contradictions)
    if not number:
        return NO_CONTRADICTIONS
    return f"In {number} {'file' if number == 1 else 'files'}, dates contradict each other."


def listed(timelines: list[ItemTimeline], limit: int = MAX_LISTED) -> tuple[list[Moment], int]:
    """The dates in order. If there are too many, those that matter most are kept."""
    disputed = {moment for entry in timelines for moment in entry.disputed}
    ranked = sorted(
        merged(timelines), key=lambda moment: (moment not in disputed, moment.source == INSIDE)
    )
    return sorted(ranked[:limit], key=_order), max(0, len(ranked) - limit)


@dataclass(frozen=True)
class Mark:
    moment: Moment
    position: float  # From 0 at the left edge to 1 at the right.
    disputed: bool


@dataclass(frozen=True)
class Row:
    timeline: ItemTimeline
    marks: list[Mark]  # Disputed ones last, so that they are drawn on top.
    spans: list[tuple[float, float]]  # One line for each contradiction between two dates.


@dataclass(frozen=True)
class Break:
    """A long stretch without any date, drawn short and labelled with its real length."""

    start: float
    end: float
    label: str


@dataclass(frozen=True)
class Chart:
    ticks: list[tuple[float, str]]
    breaks: list[Break]
    rows: list[Row]
    rows_left_out: int
    outside: int  # Dates too far away to be drawn.


def chart(timelines: list[ItemTimeline], max_rows: int = MAX_ROWS) -> Chart | None:
    """Where each date lies on one common scale. Files with contradictions come first."""
    ranked = sorted(timelines, key=lambda entry: not entry.contradictions)
    shown = sorted(ranked[:max_rows], key=timelines.index)
    everything = merged(shown)
    drawn = [moment.when for moment in everything if _CHART_FIRST <= moment.when <= _CHART_LAST]
    if not drawn:
        return None
    scale = _Scale(drawn)
    rows = []
    for entry in shown:
        marks = [
            Mark(moment, scale.position(moment.when), moment in entry.disputed)
            for moment in entry.moments
            if drawn[0] <= moment.when <= drawn[-1]
        ]
        places = {mark.moment: mark.position for mark in marks}
        spans = []
        for found in entry.contradictions:
            ends = [places[moment] for moment in found.moments if moment in places]
            if len(ends) > 1:
                spans.append((min(ends), max(ends)))
        rows.append(Row(entry, sorted(marks, key=lambda mark: mark.disputed), spans))
    return Chart(
        scale.ticks(),
        scale.breaks(),
        rows,
        len(timelines) - len(shown),
        len(everything) - len(drawn),
    )


MAX_BREAKS = 3
_BREAK_WIDTH, _SMALLEST_PIECE = 0.09, 0.1


@dataclass(frozen=True)
class _Piece:
    """A part of the scale without a break."""

    start: datetime
    end: datetime
    left: float
    width: float


class _Scale:
    """A time axis that shortens long empty stretches.

    One wrong date years away would otherwise squeeze all others into a single spot.
    """

    def __init__(self, dates: list[datetime]) -> None:
        """`dates` are in order."""
        groups = [dates]
        while len(groups) <= MAX_BREAKS:
            gap, group, cut = max(
                (
                    (later - earlier, number, index)
                    for number, group in enumerate(groups)
                    for index, (earlier, later) in enumerate(pairwise(group), start=1)
                ),
                default=(timedelta(0), 0, 0),
            )
            length = sum((group[-1] - group[0] for group in groups), timedelta(0))
            if gap < ONE_DAY or gap < length / 2:
                break
            groups[group : group + 1] = [groups[group][:cut], groups[group][cut:]]

        margins = [max((group[-1] - group[0]) * 0.04, timedelta(minutes=30)) for group in groups]
        edges = [
            (group[0] - margin, group[-1] + margin)
            for group, margin in zip(groups, margins, strict=True)
        ]
        # Every piece has room for one label. What is left is shared by length.
        spare = 1 - _BREAK_WIDTH * (len(groups) - 1) - _SMALLEST_PIECE * len(groups)
        total = sum((end - start for start, end in edges), timedelta(0))
        self.pieces: list[_Piece] = []
        left = 0.0
        for start, end in edges:
            width = _SMALLEST_PIECE + spare * ((end - start) / total)
            self.pieces.append(_Piece(start, end, left, width))
            left += width + _BREAK_WIDTH

    def position(self, when: datetime) -> float:
        piece = next(piece for piece in self.pieces if when <= piece.end)
        share = (when - piece.start) / (piece.end - piece.start)
        return round(piece.left + piece.width * share, 4)

    def ticks(self) -> list[tuple[float, str]]:
        found = []
        for piece in self.pieces:
            room = max(1, int(piece.width * MAX_TICKS))
            ticks = _ticks(piece.start, piece.end, room)
            if not ticks or (len(self.pieces) > 1 and piece.width < 2 * _SMALLEST_PIECE):
                middle = piece.start + (piece.end - piece.start) / 2
                ticks = [(middle, middle.strftime("%Y-%m-%d"))]
            found += [(self.position(when), label) for when, label in ticks]
        return found

    def breaks(self) -> list[Break]:
        return [
            Break(
                round(before.left + before.width, 4),
                round(after.left, 4),
                _length(after.start - before.end),
            )
            for before, after in pairwise(self.pieces)
        ]


def _length(duration: timedelta) -> str:
    days = duration.days
    for size, name in ((365.25, "year"), (30.44, "month"), (1, "day")):
        number = round(days / size)
        if number >= (2 if name != "day" else 0):
            return f"{number} {name if number == 1 else name + 's'}"
    return ""


_MINUTE, _HOUR, _DAY = 60, 3600, 86400
_STEPS = [
    *((seconds, "%m-%d %H:%M") for seconds in (10 * _MINUTE, _HOUR, 6 * _HOUR)),
    *((seconds, "%Y-%m-%d") for seconds in (_DAY, 2 * _DAY, 7 * _DAY, 14 * _DAY)),
]
_MONTH_STEPS = [1, 3, 6, 12, 24, 60, 120, 240]


def _ticks(start: datetime, end: datetime, most: int) -> list[tuple[datetime, str]]:
    """Round moments between two dates, as close together as the space allows."""
    for step, form in _STEPS:
        first = -(-int(start.timestamp()) // step) * step
        moments = range(first, int(end.timestamp()) + 1, step)
        if min(2, most) <= len(moments) <= most:
            found = [datetime.fromtimestamp(moment, UTC) for moment in moments]
            return [(moment, moment.strftime(form)) for moment in found]
    first_month, last_month = (moment.year * 12 + moment.month - 1 for moment in (start, end))
    for step in _MONTH_STEPS:
        months = [
            datetime(month // 12, month % 12 + 1, 1, tzinfo=UTC)
            for month in range(-(-first_month // step) * step, last_month + 1, step)
        ]
        found = [moment for moment in months if start <= moment <= end]
        if len(found) <= most:
            form = "%Y" if step >= 12 else "%Y-%m"
            return [(moment, moment.strftime(form)) for moment in found]
    return []
