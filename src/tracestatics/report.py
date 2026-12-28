"""Build the investigation report and typeset it as a PDF.

Typst does the typesetting. The template is fixed and the case data reaches it as JSON
text, so nothing in a file name or a finding can be read as a typesetting command.
"""

import json
from importlib import resources
from typing import TYPE_CHECKING, Any

from tracestatics import __version__, timeline
from tracestatics.custody import CustodyEntry
from tracestatics.display import file_size, visible
from tracestatics.errors import TraceStaticsError
from tracestatics.findings import Evidence, Severity
from tracestatics.hexview import BYTES_IN_ROW, ByteView, main_evidence
from tracestatics.indicators import defang, defang_schemes
from tracestatics.presentation import (
    KINDS,
    KINDS_ALWAYS_SHOWN,
    LEVEL_MEANINGS,
    LEVEL_NAMES,
    describe_entry,
    extension_statement,
    kind_of,
    level_of,
    main_reason,
    named_hosts,
    notable_links,
    serious_signs,
    short_time,
    summary,
    trail,
)

if TYPE_CHECKING:
    from tracestatics.workspace import Case, EvidenceItem, VerificationReport

MAX_LINKS = 100
MAX_METADATA = 60
MAX_SHARED = 20
MAX_DATES = 120
MAX_CHART_ROWS = 30
EXCERPT_LENGTH = 8 * BYTES_IN_ROW


def report_data(
    label: str,
    created_at: str,
    case: "Case",
    items: list["EvidenceItem"],
    log: list[CustodyEntry],
    verification: "VerificationReport",
    conclusion: str,
    excerpts: dict[str, ByteView],
) -> dict[str, Any]:
    problems = [
        f"{check.label} ({check.original_name}): {problem}"
        for check in [*verification.evidence, *verification.reports]
        for problem in check.problems
    ]
    used = {kind_of(finding) for item in items for finding in serious_signs(item)}
    kinds = [
        (kind, name)
        for index, (kind, name) in enumerate(KINDS.items())
        if index < KINDS_ALWAYS_SHOWN or kind in used
    ]
    shared = _shared_addresses(items)
    timelines = [timeline.item_timeline(item) for item in items]
    return _shown(
        {
            "label": label,
            "created_at": short_time(created_at),
            "tool_version": __version__,
            "case": {
                "number": case.number,
                "title": case.title,
                "examiner": case.examiner,
                "created_at": short_time(case.created_at),
                "description": _paragraphs(case.description),
            },
            "summary": summary([item.analysis for item in items]),
            "conclusion": _paragraphs(conclusion),
            "integrity": {
                "intact": verification.intact,
                "problems": problems + verification.log_problems,
                "items": len(verification.evidence),
                "log_length": verification.log_length,
                "latest_hash": verification.latest_hash,
            },
            "levels": [
                {"level": level, "name": LEVEL_NAMES[level], "meaning": meaning}
                for level, meaning in LEVEL_MEANINGS.items()
            ],
            "kinds": [name for _, name in kinds],
            "items": [
                {
                    **_item(item),
                    "signs": _signs(item, [kind for kind, _ in kinds]),
                    "excerpt": _excerpt(item, excerpts.get(item.label)),
                    "contradictions": [found.title for found in entry.contradictions],
                }
                for item, entry in zip(items, timelines, strict=True)
            ],
            "timeline": _timeline(timelines),
            "rule_sets": _rule_sets(items),
            "shared": shared[:MAX_SHARED],
            "shared_left_out": max(0, len(shared) - MAX_SHARED),
            "log": [
                {
                    "seq": entry.seq,
                    "time": short_time(entry.recorded_at).removesuffix(" UTC"),
                    "actor": entry.actor,
                    "item": entry.evidence_label or "",
                    "text": describe_entry(entry),
                    "hash": entry.entry_hash,
                }
                for entry in log
            ],
        }
    )


def typeset(data: dict[str, Any]) -> bytes:
    import typst  # Slow to load, so only when a report is made.

    template = resources.files("tracestatics").joinpath("report.typ").read_bytes()
    inputs = {"data": json.dumps(data)}
    try:
        try:
            # PDF/A is the archive form of PDF: everything needed to show it is inside.
            return typst.compile(template, sys_inputs=inputs, pdf_standards="a-2b")
        except typst.TypstError:
            # PDF/A refuses characters that no installed font can draw.
            return typst.compile(template, sys_inputs=inputs)
    except typst.TypstError as error:
        raise TraceStaticsError(f"The report could not be typeset: {error}") from error


def _item(item: "EvidenceItem") -> dict[str, Any]:
    result, analysis = item.identification, item.analysis
    level = level_of(analysis)
    values = {
        "label": item.label,
        "name": item.original_name,
        "path": item.original_path or "Not known, because it was added through the browser",
        "level": level,
        "level_name": LEVEL_NAMES[level],
        "main_reason": main_reason(analysis),
        "type": result.label if result else "Could not be determined",
        "basis": [_evidence(entry) for entry in result.basis] if result else [],
        "extension": extension_statement(result) if result else "Not judged",
        "size": file_size(item.size_bytes),
        "received_at": short_time(item.received_at),
        "modified_at": short_time(item.source_modified_at),
        "created_at": short_time(item.source_created_at),
        "sha256": item.sha256,
        "sha1": item.sha1,
        "md5": item.md5,
        "analyzed": analysis is not None,
    }
    if analysis is None:
        return values
    links = notable_links(analysis)
    return {
        **values,
        "findings": [
            {
                "level": finding.severity,
                "level_name": LEVEL_NAMES[Severity(finding.severity)],
                "number": f"{item.label}-{number}",
                "title": finding.title,
                "why": finding.why,
                "code": finding.code,
                "count": finding.count,
                "evidence": [_evidence(entry) for entry in finding.evidence],
            }
            for number, finding in enumerate(analysis.findings, start=1)
        ],
        "metadata": [
            {"name": entry.name, "value": entry.value, "trail": trail(entry.part)}
            for entry in analysis.metadata[:MAX_METADATA]
        ],
        "metadata_left_out": max(0, len(analysis.metadata) - MAX_METADATA),
        "links": [
            {
                "value": defang(link.kind, link.value),
                "note": link.note,
                **_place(link.evidence[0]),
            }
            for link in links[:MAX_LINKS]
        ],
        "links_left_out": max(0, len(links) - MAX_LINKS),
        "limits": analysis.limits,
        "parts": analysis.parts_examined,
        "rules": analysis.rule_count,
    }


def _timeline(timelines: list[timeline.ItemTimeline]) -> dict[str, Any]:
    disputed = {moment for entry in timelines for moment in entry.disputed}
    moments, left_out = timeline.listed(timelines, MAX_DATES)
    chart = timeline.chart(timelines, MAX_CHART_ROWS)
    return {
        "summary": timeline.contradiction_summary(timelines),
        "sources": [{"source": key, "name": name} for key, name in timeline.SOURCES.items()],
        "contradictions": [
            {
                "item": entry.label,
                "name": entry.file_name,
                "title": found.title,
                "why": found.why,
                "facts": [
                    {"detail": fact.detail, "trail": trail(fact.part), "offset": None}
                    for fact in found.facts
                ],
            }
            for entry in timelines
            for found in entry.contradictions
        ],
        "dates": [
            {
                "time": moment.clock_text,
                "zone_known": moment.zone_known,
                "item": moment.label,
                "event": moment.event,
                "source": moment.source,
                "trail": trail(moment.part),
                "offset": None,
                "disputed": moment in disputed,
            }
            for moment in moments
        ],
        "dates_left_out": left_out,
        "chart": chart
        and {
            "ticks": [{"position": place, "name": name} for place, name in chart.ticks],
            "breaks": [
                {"start": gap.start, "end": gap.end, "name": gap.label} for gap in chart.breaks
            ],
            "rows": [
                {
                    "item": row.timeline.label,
                    "marks": [
                        {
                            "position": mark.position,
                            "source": mark.moment.source,
                            "disputed": mark.disputed,
                        }
                        for mark in row.marks
                    ],
                    "spans": [list(span) for span in row.spans],
                }
                for row in chart.rows
            ],
            "rows_left_out": chart.rows_left_out,
            "outside": chart.outside,
        },
    }


def _signs(item: "EvidenceItem", kinds: list[str]) -> list[str]:
    """The most serious level of each kind of sign, or "none"."""
    levels: dict[str, str] = {}
    for finding in serious_signs(item):  # Most serious first.
        levels.setdefault(kind_of(finding), finding.severity)
    return [levels.get(kind, "none") for kind in kinds]


def _rule_sets(items: list["EvidenceItem"]) -> list[dict[str, Any]]:
    """Which rules each file was examined with. One entry, unless the rules have changed."""
    found: dict[str, dict[str, Any]] = {}
    for item in items:
        if item.analysis:
            sha256 = item.analysis.rules_sha256
            entry = {"sha256": sha256, "rules": item.analysis.rule_count, "items": []}
            found.setdefault(sha256, entry)["items"].append(item.label)
    return list(found.values())


def _shared_addresses(items: list["EvidenceItem"]) -> list[dict[str, Any]]:
    """Addresses that more than one file names, those in the most files first."""
    found: dict[str, dict[str, Any]] = {}
    for item in items:
        for host, shown in named_hosts(item).items():
            found.setdefault(host, {"address": shown, "items": []})["items"].append(item.label)
    shared = [entry for entry in found.values() if len(entry["items"]) > 1]
    return sorted(shared, key=lambda entry: -len(entry["items"]))


def _excerpt(item: "EvidenceItem", view: ByteView | None) -> dict[str, Any] | None:
    found = main_evidence(item)
    if found is None or view is None or not view.rows:
        return None
    return {
        "finding": found[0],
        "rows": [
            {
                "address": address,
                "runs": [
                    {"style": run.style.rpartition(" ")[2], "hex": run.hex, "text": run.text}
                    for run in runs
                ],
            }
            for address, runs in view.rows
        ],
        "marks": [
            {"level": mark.level, "name": mark.name, "offset": mark.offset}
            for mark in view.marks
            if view.start <= mark.offset < view.end
        ],
        "first": view.start,
        "last": view.end - 1,
        "size": view.size,
    }


def _evidence(entry: Evidence) -> dict[str, Any]:
    return {"detail": defang_schemes(entry.detail), **_place(entry)}


def _place(entry: Evidence) -> dict[str, Any]:
    offset = None if entry.offset is None else f"byte {entry.offset:,}"
    return {"trail": trail(entry.part), "offset": offset}


def _paragraphs(text: str) -> list[str]:
    return [line.strip() for line in text.splitlines() if line.strip()]


def _shown(value: Any) -> Any:
    """Make hidden characters visible in every piece of text, however deeply nested."""
    if isinstance(value, str):
        return visible(value)
    if isinstance(value, dict):
        return {key: _shown(entry) for key, entry in value.items()}
    if isinstance(value, list):
        return [_shown(entry) for entry in value]
    return value
