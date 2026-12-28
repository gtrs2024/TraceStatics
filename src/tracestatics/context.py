"""What a document inspector can do with the things it finds."""

from collections.abc import Callable
from dataclasses import dataclass, field

from tracestatics.findings import Evidence, FindingCollector, MetadataEntry, Severity
from tracestatics.indicators import IndicatorCollector

MAX_METADATA = 200
MAX_METADATA_TEXT = 500


@dataclass
class Results:
    """Everything collected from one evidence file."""

    findings: FindingCollector
    indicators: IndicatorCollector
    metadata: list[MetadataEntry] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class DocumentContext:
    results: Results
    part: str | None
    # Queue content for every other check: (label, content, its own file name). Returns the
    # full name of the new part, for use in evidence.
    emit: Callable[[str, bytes, str], str]

    def add(
        self, code: str, title: str, severity: Severity, why: str, evidence: list[Evidence]
    ) -> None:
        self.results.findings.add(code, title, severity, why, evidence)

    def here(self, detail: str, offset: int | None = None) -> Evidence:
        return Evidence(detail[:400], offset, self.part)

    def add_link(self, url: str, place: str) -> None:
        self.results.indicators.add_link(url, f"{self.part} > {place}" if self.part else place)

    def describe(self, name: str, value: object) -> None:
        """Record one item of document metadata. Empty values are skipped."""
        text = str(value if value is not None else "").replace("\x00", "").strip()
        if text and len(self.results.metadata) < MAX_METADATA:
            entry = MetadataEntry(name, text[:MAX_METADATA_TEXT], self.part)
            if entry not in self.results.metadata:
                self.results.metadata.append(entry)

    def not_covered(self, note: str) -> None:
        where = f" ({self.part})" if self.part else ""
        self.results.notes.append(f"{note}{where}")
