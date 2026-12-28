"""Measure how often TraceStatics raises an alarm on files whose nature is already known.

A file counts as flagged if it is rated medium or high. Low is defined as "weak on its own",
so it does not count. Every file goes through the same isolated analysis as real evidence.
Nothing is stored in a case, and no file is changed.
"""

import csv
import hashlib
import math
import os
import tempfile
from collections import Counter
from collections.abc import Callable, Iterable, Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path

from tracestatics.config import Settings
from tracestatics.errors import AnalysisError, TraceStaticsError
from tracestatics.findings import Analysis, Severity
from tracestatics.hashing import hash_file
from tracestatics.identify import Identification
from tracestatics.imitations import Imitation, imitations
from tracestatics.isolation import run_isolated
from tracestatics.presentation import level_of

CLEAN, SUSPICIOUS = "clean", "suspicious"
FLAGGED = frozenset({Severity.HIGH, Severity.MEDIUM})
NOT_ANALYZED = "failed"


@dataclass(frozen=True)
class Outcome:
    """What the analysis said about one file."""

    group: str
    name: str
    sha256: str
    kind: str
    level: str
    findings: tuple[str, ...]
    problem: str = ""

    @property
    def is_flagged(self) -> bool:
        return self.level in FLAGGED


@dataclass(frozen=True)
class Rate:
    count: int
    total: int

    @property
    def share(self) -> float:
        return self.count / self.total if self.total else 0.0

    @property
    def interval(self) -> tuple[float, float]:
        """Where the true rate lies with 95% confidence (Wilson's method).

        Ten hits in ten files do not prove a rate of 100%. The interval shows how much a
        small sample leaves open.
        """
        if not self.total:
            return 0.0, 1.0
        z = 1.96
        spread = z * z / self.total
        middle = (self.share + spread / 2) / (1 + spread)
        half = z * math.sqrt(self.share * (1 - self.share) / self.total + spread / (4 * self.total))
        half /= 1 + spread
        return max(0.0, middle - half), min(1.0, middle + half)

    def __str__(self) -> str:
        low, high = self.interval
        return (
            f"{self.count:,} of {self.total:,} ({self.share:.1%}, "
            f"95% interval {low:.1%} to {high:.1%})"
        )


def files_in(place: Path) -> list[Path]:
    """All files in a folder, or the files named in a text file, one path on each line."""
    if place.is_file():
        lines = place.read_text(encoding="utf-8").splitlines()
        return [Path(line) for line in lines if line.strip()]
    if not place.is_dir():
        raise TraceStaticsError(f"There is no folder or list at {place}.")
    found = []
    for folder, _, names in os.walk(place):
        found += [Path(folder, name) for name in names]
    return sorted(found)


def evaluate(
    group: str,
    paths: Iterable[Path],
    settings: Settings,
    workers: int = 4,
    progress: Callable[[], None] = lambda: None,
) -> list[Outcome]:
    """Analyze each different file once. Copies would count the same answer twice."""
    unique: dict[str, Path] = {}
    for path in paths:
        if path.is_symlink() or not path.is_file():
            continue
        if 0 < path.stat().st_size <= settings.max_file_bytes:
            unique.setdefault(hash_file(path).sha256, path)

    def one(entry: tuple[str, Path]) -> Outcome:
        sha256, path = entry
        try:
            return _examine(group, path, sha256, settings)
        finally:
            progress()

    with ThreadPoolExecutor(workers) as pool:
        return list(pool.map(one, unique.items()))


def evaluate_imitations(
    which: str, settings: Settings, workers: int = 4, progress: Callable[[], None] = lambda: None
) -> list[tuple[Imitation, Outcome]]:
    """Measure the built-in imitations. They exist on the disk only while this runs."""
    entries = imitations(which)
    with tempfile.TemporaryDirectory(prefix="tracestatics-") as folder:
        paths = [Path(folder, entry.name) for entry in entries]
        for path, entry in zip(paths, entries, strict=True):
            path.write_bytes(entry.content)
        outcomes = evaluate(which, paths, settings, workers, progress)
    return list(zip(entries, outcomes, strict=True))


def _examine(group: str, path: Path, sha256: str, settings: Settings) -> Outcome:
    try:
        answer = run_isolated("examine", path, path.name, settings)
    except AnalysisError as error:
        return Outcome(group, path.name, sha256, "unknown", NOT_ANALYZED, (), str(error))
    kind = Identification.from_dict(answer["type"]).category
    analysis = Analysis.from_dict(answer["analysis"])
    codes = tuple(item.code for item in analysis.findings if item.severity != Severity.INFO)
    return Outcome(group, path.name, sha256, kind, level_of(analysis), codes)


def flagged(outcomes: Iterable[Outcome]) -> Rate:
    """Files that could not be analyzed raised no alarm, so they count as not flagged."""
    outcomes = list(outcomes)
    return Rate(sum(item.is_flagged for item in outcomes), len(outcomes))


def by_kind(outcomes: Iterable[Outcome]) -> Iterator[tuple[str, Counter[str]]]:
    """How many files of each kind got each rating."""
    table: dict[str, Counter[str]] = {}
    for item in outcomes:
        table.setdefault(item.kind, Counter())[item.level] += 1
    yield from sorted(table.items())


def write_csv(outcomes: Iterable[Outcome], path: Path) -> None:
    """One line for each file, so that every number can be checked by hand."""
    with path.open("w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file)
        writer.writerow(["group", "name", "sha256", "kind", "level", "findings", "problem"])
        for item in outcomes:
            writer.writerow(
                [
                    item.group,
                    _plain_cell(item.name),
                    item.sha256,
                    item.kind,
                    item.level,
                    " ".join(item.findings),
                    _plain_cell(item.problem),
                ]
            )


def _plain_cell(text: str) -> str:
    """A spreadsheet runs a cell that starts like a formula. File names are not trusted."""
    return f"'{text}" if text.startswith(("=", "+", "-", "@", "\t", "\r")) else text


def fingerprint(outcomes: Iterable[Outcome]) -> str:
    """Identifies a set of files, so that a result can be tied to what was measured."""
    joined = "\n".join(sorted(item.sha256 for item in outcomes))
    return hashlib.sha256(joined.encode()).hexdigest()
