"""Findings: what was noticed, how serious it is, why, and the evidence for it.

Severity is a fixed scale, not a score, so every level can be explained:

HIGH    Rarely has an innocent explanation. Examine it before anyone opens the file.
MEDIUM  Common in attacks, but also has ordinary uses.
LOW     Weak on its own. It matters mainly alongside other findings.
INFO    Context only. It never raises the level of a file.

A file's level is that of its most serious finding. Nothing is added up or averaged.
"""

from dataclasses import asdict, dataclass, field
from enum import StrEnum
from typing import Any

MAX_EVIDENCE = 10

NOTE_STANDARD = "standard format link"
NOTE_PRIVATE = "private network address"


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"

    @property
    def rank(self) -> int:
        return list(Severity).index(self)


@dataclass(frozen=True)
class Evidence:
    """One fact that supports a conclusion, and where it was seen.

    The offset counts from the start of `part`, or of the file itself if part is None.
    """

    detail: str
    offset: int | None = None
    part: str | None = None

    @classmethod
    def from_dict(cls, data: Any) -> "Evidence":
        offset, part = data["offset"], data.get("part")
        if offset is not None:
            offset = read_count(offset)
        return cls(read_text(data["detail"]), offset, None if part is None else read_text(part))


@dataclass(frozen=True)
class Finding:
    code: str
    title: str
    severity: Severity
    why: str
    evidence: list[Evidence]
    count: int  # Every occurrence. Only the first MAX_EVIDENCE are kept as evidence.


@dataclass(frozen=True)
class Indicator:
    """A link or address found in the file. Not suspicious in itself."""

    kind: str
    value: str
    note: str
    evidence: list[Evidence]
    count: int


@dataclass(frozen=True)
class MetadataEntry:
    """Something a document says about itself. Easy to fake, so it is a clue, not proof."""

    name: str
    value: str
    part: str | None = None


@dataclass(frozen=True)
class Analysis:
    findings: list[Finding]
    indicators: list[Indicator]
    entropy: float
    parts_examined: int
    rule_count: int
    rules_sha256: str
    limits: list[str] = field(default_factory=list)
    metadata: list[MetadataEntry] = field(default_factory=list)

    @property
    def level(self) -> Severity | None:
        """The most serious finding decides. None means nothing suspicious was found."""
        serious = [item.severity for item in self.findings if item.severity != Severity.INFO]
        return max(serious, key=lambda severity: severity.rank, default=None)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Any) -> "Analysis":
        """Rebuild a worker's answer, rejecting anything with an unexpected shape."""
        try:
            entropy = data["entropy"]
            if not isinstance(entropy, int | float) or not 0 <= entropy <= 8:
                raise ValueError("bad entropy")
            return cls(
                findings=[
                    Finding(
                        code=read_text(item["code"]),
                        title=read_text(item["title"]),
                        severity=Severity(item["severity"]),
                        why=read_text(item["why"]),
                        evidence=[Evidence.from_dict(entry) for entry in item["evidence"]],
                        count=read_count(item["count"]),
                    )
                    for item in data["findings"]
                ],
                indicators=[
                    Indicator(
                        kind=read_text(item["kind"]),
                        value=read_text(item["value"]),
                        note=read_text(item["note"]),
                        evidence=[Evidence.from_dict(entry) for entry in item["evidence"]],
                        count=read_count(item["count"]),
                    )
                    for item in data["indicators"]
                ],
                entropy=float(entropy),
                parts_examined=read_count(data["parts_examined"]),
                rule_count=read_count(data["rule_count"]),
                rules_sha256=read_text(data["rules_sha256"]),
                limits=[read_text(item) for item in data["limits"]],
                metadata=[  # Absent from results of early versions.
                    MetadataEntry(
                        name=read_text(item["name"]),
                        value=read_text(item["value"]),
                        part=None if item["part"] is None else read_text(item["part"]),
                    )
                    for item in data.get("metadata", [])
                ],
            )
        except (AttributeError, KeyError, TypeError, ValueError) as error:
            raise ValueError(f"Malformed analysis result: {error}") from error


class FindingCollector:
    """Gathers findings, merging repeats of the same one into a single entry."""

    def __init__(self) -> None:
        self._found: dict[str, Finding] = {}

    def add(
        self, code: str, title: str, severity: Severity, why: str, evidence: list[Evidence]
    ) -> None:
        known = self._found.get(code)
        if known is None:
            self._found[code] = Finding(code, title, severity, why, evidence[:MAX_EVIDENCE], 1)
            return
        if severity.rank < known.severity.rank:
            title, severity, why = known.title, known.severity, known.why
        merged = [*known.evidence, *(item for item in evidence if item not in known.evidence)]
        self._found[code] = Finding(
            code, title, severity, why, merged[:MAX_EVIDENCE], known.count + 1
        )

    def results(self) -> list[Finding]:
        """Most serious first."""
        return sorted(self._found.values(), key=lambda item: (-item.severity.rank, item.code))


def read_text(value: Any) -> str:
    if not isinstance(value, str):
        raise ValueError("expected text")
    return value


def read_count(value: Any) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise ValueError("expected a whole number")
    return value
