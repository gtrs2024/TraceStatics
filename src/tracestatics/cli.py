"""The command line interface."""

from collections.abc import Iterator
from contextlib import contextmanager
from itertools import count
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.table import Column, Table
from rich.text import Text

from tracestatics import __version__, evaluate, timeline
from tracestatics.config import load_settings
from tracestatics.display import file_size, visible
from tracestatics.errors import TraceStaticsError
from tracestatics.findings import NOTE_STANDARD, Analysis, Evidence, Severity
from tracestatics.identify import MATCH, MISMATCH
from tracestatics.imitations import EXAM, LOOKALIKE, PRACTICE, Imitation
from tracestatics.indicators import defang, defang_schemes
from tracestatics.workspace import Case, EvidenceItem, Workspace
from tracestatics.yara_rules import RuleError, load_rules

app = typer.Typer(
    help="Examine suspicious files without running them, and keep a record of every step.",
    no_args_is_help=True,
    pretty_exceptions_show_locals=False,
)
case_app = typer.Typer(help="Create and look at cases.", no_args_is_help=True)
app.add_typer(case_app, name="case")

console = Console(highlight=False)
error_console = Console(stderr=True, highlight=False)

SEVERITY_STYLES = {
    Severity.HIGH: "bold red",
    Severity.MEDIUM: "bold yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim",
}
MAX_LISTED_INDICATORS = 30
MAX_LISTED_METADATA = 40

CaseNumber = Annotated[str, typer.Argument(help="Case number, for example TS-2026-0001.")]
Actor = Annotated[
    str | None,
    typer.Option("--by", help="Who is doing this. Defaults to the case's examiner."),
]


@contextmanager
def open_workspace() -> Iterator[Workspace]:
    try:
        with Workspace(load_settings()) as workspace:
            yield workspace
    except TraceStaticsError as error:
        show_error(error)
        raise typer.Exit(1) from error


def show_error(error: Exception) -> None:
    error_console.print(Text.assemble(("Error: ", "bold red"), visible(str(error))))


def say(text: str) -> None:
    """Print without breaking long lines, so that links stay whole."""
    console.print(text, soft_wrap=True)


def field_table() -> Table:
    table = Table.grid(padding=(0, 2))
    table.add_column(style="dim", no_wrap=True)
    table.add_column(overflow="fold")
    return table


@app.command()
def version() -> None:
    """Show the installed version."""
    console.print(f"TraceStatics {__version__}")


@case_app.command("new")
def case_new(
    title: Annotated[str, typer.Argument(help="Short name for the case.")],
    examiner: Annotated[str, typer.Option("--examiner", "-e", help="Who is responsible for it.")],
    description: Annotated[str, typer.Option("--description", "-d")] = "",
) -> None:
    """Create a case."""
    with open_workspace() as workspace:
        case = workspace.create_case(title, examiner, description)
    console.print(Text.assemble("Created case ", (case.number, "bold green"), "."))


@case_app.command("list")
def case_list() -> None:
    """List all cases."""
    with open_workspace() as workspace:
        cases = workspace.list_cases()
    if not cases:
        console.print(
            'There are no cases yet. Create one with: tracestatics case new "Title" -e "Name"'
        )
        return
    table = Table("Case", "Title", "Examiner", "Created (UTC)")
    for case in cases:
        table.add_row(
            case.number,
            Text(visible(case.title)),
            Text(visible(case.examiner)),
            short_time(case.created_at),
        )
    console.print(table)


@case_app.command("show")
def case_show(number: CaseNumber) -> None:
    """Show a case and its evidence."""
    with open_workspace() as workspace:
        case = workspace.get_case(number)
        items = workspace.list_evidence(number)
    print_case(case)
    if not items:
        console.print("\nNo evidence yet.")
        return
    table = Table("Item", "Name", "Real type", "Level")
    for item in items:
        table.add_row(
            item.label,
            Text(visible(item.original_name), overflow="fold"),
            Text(visible(item.identification.label) if item.identification else "Unknown"),
            level_text(item.analysis),
        )
    console.print(table)


@app.command()
def show(
    number: CaseNumber,
    label: Annotated[str, typer.Argument(help="Evidence label, for example E001.")],
) -> None:
    """Show everything known about one item."""
    with open_workspace() as workspace:
        item = workspace.get_evidence(number, label)
    print_evidence(item)
    print_analysis(item)


@app.command()
def add(
    number: CaseNumber,
    files: Annotated[list[Path], typer.Argument(help="Files to take in as evidence.")],
    by: Actor = None,
) -> None:
    """Take files into a case: copy, hash and identify them."""
    failed = False
    with open_workspace() as workspace:
        workspace.get_case(number)
        for file in files:
            try:
                item = workspace.add_evidence(number, file, by)
            except TraceStaticsError as error:
                show_error(error)
                failed = True
            else:
                print_evidence(item)
    console.print(f"\nTo examine what was added: tracestatics analyze {visible(number)}")
    if failed:
        raise typer.Exit(1)


@app.command()
def analyze(
    number: CaseNumber,
    labels: Annotated[
        list[str] | None, typer.Argument(help="Items to analyze. Leave out for all of them.")
    ] = None,
    by: Actor = None,
) -> None:
    """Look for suspicious signs: links, hidden data and YARA rule matches."""
    failed = False
    with open_workspace() as workspace:
        chosen = labels or [item.label for item in workspace.list_evidence(number)]
        if not chosen:
            console.print("This case has no evidence yet.")
        for label in chosen:
            try:
                item = workspace.analyze_evidence(number, label, by)
            except TraceStaticsError as error:
                show_error(error)
                failed = True
            else:
                console.print()
                console.print(
                    Text.assemble(
                        (item.label, "bold cyan"), "  ", (visible(item.original_name), "bold")
                    )
                )
                print_analysis(item)
    if failed:
        raise typer.Exit(1)


@app.command()
def identify(
    number: CaseNumber,
    label: Annotated[str, typer.Argument(help="Evidence label, for example E001.")],
    by: Actor = None,
) -> None:
    """Run file type detection again on a stored item."""
    with open_workspace() as workspace:
        item = workspace.identify_evidence(number, label, by)
    print_evidence(item)
    if item.identification is None:
        raise typer.Exit(1)


@app.command()
def log(number: CaseNumber) -> None:
    """Show the custody log of a case."""
    with open_workspace() as workspace:
        entries = workspace.custody_log(number)
    table = Table("#", "Time (UTC)", "By", "Action", "Item", "Entry hash")
    for entry in entries:
        table.add_row(
            str(entry.seq),
            short_time(entry.recorded_at),
            Text(visible(entry.actor)),
            entry.action,
            entry.evidence_label or "",
            f"{entry.entry_hash[:16]}…",
        )
    console.print(table)


@app.command("timeline")
def show_timeline(number: CaseNumber) -> None:
    """Show every date of a case in order, and dates that contradict each other."""
    with open_workspace() as workspace:
        timelines = [timeline.item_timeline(item) for item in workspace.list_evidence(number)]
    if not timelines:
        console.print("This case has no evidence yet.")
        return
    disputed = {moment for entry in timelines for moment in entry.disputed}
    moments, left_out = timeline.listed(timelines)
    table = Table("", Column("Time", min_width=23), "Item", "What happened", "Who says so")
    for moment in moments:
        table.add_row(
            Text("!", style="bold") if moment in disputed else "",
            moment.clock_text + ("" if moment.zone_known else "\nzone not known"),
            moment.label,
            moment.event,
            Text(
                timeline.SOURCES[moment.source]
                + (f"\n{visible(moment.part)}" if moment.part else ""),
                overflow="fold",
            ),
        )
    console.print(table)
    if left_out:
        console.print(f"… and {left_out:,} more.")
    console.print()
    console.print(timeline.contradiction_summary(timelines))
    for entry in timelines:
        if entry.contradictions:
            console.print()
            console.print(
                Text.assemble((entry.label, "bold cyan"), "  ", (visible(entry.file_name), "bold"))
            )
            print_contradictions(entry)


@app.command()
def verify(number: CaseNumber, by: Actor = None) -> None:
    """Check that no evidence file or log entry has changed."""
    with open_workspace() as workspace:
        report = workspace.verify_case(number, by)
    for item in [*report.evidence, *report.reports]:
        mark = ("CHANGED  ", "bold red") if item.problems else ("OK       ", "green")
        console.print(Text.assemble(mark, f"{item.label}  {visible(item.original_name)}"))
        for problem in item.problems:
            console.print(Text(f"         {problem}", style="red"))
    log_mark = ("BROKEN   ", "bold red") if report.log_problems else ("OK       ", "green")
    console.print(Text.assemble(log_mark, "Custody log"))
    for problem in report.log_problems:
        console.print(Text(f"         {problem}", style="red"))

    console.print(f"\nLatest log hash (entry {report.log_length}): {report.latest_hash}")
    if report.intact:
        console.print(Text("Everything matches the state recorded at intake.", style="green"))
    else:
        console.print(Text("The integrity check FAILED.", style="bold red"))
        raise typer.Exit(1)


@app.command("report")
def make_report(
    number: CaseNumber,
    conclusion: Annotated[
        str, typer.Option("--conclusion", "-c", help="Your own conclusion, printed as yours.")
    ] = "",
    by: Actor = None,
) -> None:
    """Check a case's integrity and create its PDF report."""
    with open_workspace() as workspace:
        saved = workspace.create_report(number, conclusion, by)
        path = workspace.open_report(number, saved.label)
    table = field_table()
    table.add_row("Report", Text(saved.label, style="bold"))
    table.add_row("File", Text(str(path)))
    table.add_row("SHA-256", saved.sha256)
    console.print(table)


@app.command("evaluate")
def measure(
    clean: Annotated[
        Path | None,
        typer.Option(help="Folder of files known to be harmless, or a text file listing them."),
    ] = None,
    suspicious: Annotated[
        Path | None,
        typer.Option(help="Folder of files known to be malicious. Only in a virtual machine!"),
    ] = None,
    csv: Annotated[Path | None, typer.Option(help="Save one line for each file here.")] = None,
    workers: Annotated[int, typer.Option(min=1, max=32, help="Files examined at once.")] = 4,
) -> None:
    """Measure detection and false alarms. Without folders, use the built-in imitations."""
    settings = load_settings()
    outcomes: list[evaluate.Outcome] = []
    try:
        if csv and csv.exists():
            raise TraceStaticsError(f"{csv} exists already. Choose another name.")
        rules = load_rules(settings.rules_dir)
        with console.status("Examining files") as status:
            done = count(1)

            def progress() -> None:
                status.update(f"Examining files: {next(done):,} done")

            for group, place in ((evaluate.CLEAN, clean), (evaluate.SUSPICIOUS, suspicious)):
                if place:
                    paths = evaluate.files_in(place)
                    result = evaluate.evaluate(group, paths, settings, workers, progress)
                    print_outcomes(group, result)
                    outcomes += result
            if not clean and not suspicious:
                for which in (PRACTICE, EXAM, LOOKALIKE):
                    pairs = evaluate.evaluate_imitations(which, settings, workers, progress)
                    print_imitations(which, pairs)
                    outcomes += [outcome for _, outcome in pairs]
        if csv:
            evaluate.write_csv(outcomes, csv)
            console.print(f"\nOne line for each file is in {visible(str(csv))}", soft_wrap=True)
    except (TraceStaticsError, RuleError, OSError, UnicodeDecodeError) as error:
        show_error(error)
        raise typer.Exit(1) from error
    console.print(
        Text(
            f"\nTraceStatics {__version__} with {rules.count} rules ({rules.sha256[:16]}), "
            f"{len(outcomes):,} files ({evaluate.fingerprint(outcomes)[:16]})",
            style="dim",
        )
    )


def print_outcomes(group: str, outcomes: list[evaluate.Outcome]) -> None:
    heading = "Harmless files" if group == evaluate.CLEAN else "Malicious files"
    console.print(Text(f"\n{heading}", style="bold"))
    if not outcomes:
        console.print("No readable files were found.")
        return
    word = "False alarms" if group == evaluate.CLEAN else "Detected"
    console.print(f"{word}: {evaluate.flagged(outcomes)}")
    columns = [Severity.HIGH, Severity.MEDIUM, Severity.LOW, evaluate.NOT_ANALYZED]
    table = Table("Kind", *[Column(name.capitalize(), justify="right") for name in columns])
    table.add_column("No signs", justify="right")
    for kind, counts in evaluate.by_kind(outcomes):
        unmarked = sum(counts.values()) - sum(counts[level] for level in columns)
        table.add_row(kind.capitalize(), *[f"{counts[x]:,}" for x in columns], f"{unmarked:,}")
    console.print(table)


def print_imitations(which: str, pairs: list[tuple[Imitation, evaluate.Outcome]]) -> None:
    heading, word = {
        PRACTICE: ("Practice set: imitated attacks used to improve the rules", "Noticed"),
        EXAM: ("Exam set: the same techniques in another form, only measured", "Noticed"),
        LOOKALIKE: ("Look-alikes: harmless files that resemble an attack", "False alarms"),
    }[which]
    console.print(Text(f"\n{heading}", style="bold"))
    console.print(f"{word}: {evaluate.flagged(outcome for _, outcome in pairs)}")
    wrong_answer = which == LOOKALIKE
    for imitation, outcome in pairs:
        if outcome.is_flagged == wrong_answer:
            text = f"  {'False alarm' if wrong_answer else 'Missed'}: {imitation.title}"
            number = f" ({imitation.technique})" if imitation.technique else ""
            console.print(Text(f"{text}{number}, rated {outcome.level}", style="dim"))


@app.command()
def web(
    port: Annotated[int, typer.Option(help="Port to use on this computer.")] = 8321,
    browser: Annotated[bool, typer.Option(help="Open the browser as well.")] = True,
) -> None:
    """Start the web interface. Only this computer can reach it."""
    from tracestatics.web.server import serve  # Slow to load, so only when needed.

    try:
        serve(load_settings(), port, browser, say)
    except TraceStaticsError as error:
        show_error(error)
        raise typer.Exit(1) from error


@app.command("demo")
def open_demo(
    port: Annotated[int, typer.Option(help="Port to use on this computer.")] = 8322,
    browser: Annotated[bool, typer.Option(help="Open the browser as well.")] = True,
) -> None:
    """Open three made-up cases with harmless files, kept apart from your own."""
    from tracestatics import demo  # These are slow to load, so only when needed.
    from tracestatics.web.server import serve

    settings = demo.demo_settings(load_settings())
    try:
        with console.status("Preparing the demo cases") as status:
            demo.prepare(settings, lambda title: status.update(f"Preparing {title}"))
        console.print(f"The demo cases are in {visible(str(settings.data_dir))}", soft_wrap=True)
        console.print("To start again with fresh ones, delete that folder.")
        serve(settings, port, browser, say)
    except TraceStaticsError as error:
        show_error(error)
        raise typer.Exit(1) from error


def print_case(case: Case) -> None:
    console.print(Text.assemble((case.number, "bold"), "  ", visible(case.title)))
    table = field_table()
    table.add_row("Examiner", Text(visible(case.examiner)))
    table.add_row("Created", short_time(case.created_at) + " UTC")
    if case.description:
        table.add_row("Description", Text(visible(case.description)))
    console.print(table)


def print_evidence(item: EvidenceItem) -> None:
    console.print()
    console.print(
        Text.assemble((item.label, "bold cyan"), "  ", (visible(item.original_name), "bold"))
    )
    table = field_table()
    result = item.identification
    if result is None:
        table.add_row(
            "Real type", Text("Could not be determined. See the custody log.", style="red")
        )
    else:
        table.add_row("Real type", Text(visible(result.label), style="bold"))
        for evidence in result.basis:
            table.add_row("", evidence_text(evidence))
        status = {
            MATCH: Text("Matches the content", style="green"),
            MISMATCH: Text("Does not match the content", style="bold red"),
        }.get(result.extension_status, Text("Not judged"))
        table.add_row("Extension", Text.assemble(visible(result.extension) or "none", "  ", status))
    table.add_row("Size", file_size(item.size_bytes))
    modified = item.source_modified_at
    table.add_row("Modified", short_time(modified) + " UTC" if modified else "Not known")
    table.add_row("SHA-256", item.sha256)
    table.add_row("SHA-1", item.sha1)
    table.add_row("MD5", item.md5)
    console.print(table)
    if item.analysis is not None:
        return  # The findings cover these observations, with a severity and a reason.
    for observation in result.observations if result else []:
        console.print(Text.assemble(("! ", "bold yellow"), visible(observation.message)))
        for evidence in observation.evidence:
            console.print(Text.assemble("    ", evidence_text(evidence)))


def print_analysis(item: EvidenceItem) -> None:
    analysis = item.analysis
    if analysis is None:
        console.print("\nNot analyzed yet.")
        return
    console.print(Text.assemble("Level  ", level_text(analysis)))
    if analysis.level is None:
        console.print("No suspicious signs were found. That does not prove the file is safe.")
    for finding in analysis.findings:
        times = f"  (seen {finding.count:,} times)" if finding.count > 1 else ""
        console.print()
        console.print(
            Text.assemble(
                (f"{finding.severity.upper():<7}", SEVERITY_STYLES[finding.severity]),
                (visible(finding.title), "bold"),
                times,
            )
        )
        details = Table.grid(padding=(0, 1))
        details.add_column(width=6)
        details.add_column(style="dim", no_wrap=True)
        details.add_column(overflow="fold")
        details.add_row("", "Why", Text(visible(finding.why)))
        for index, evidence in enumerate(finding.evidence):
            details.add_row("", "" if index else "Evidence", evidence_text(evidence))
        details.add_row("", "Rule", Text(visible(finding.code), style="dim"))
        console.print(details)

    print_metadata(analysis)
    print_contradictions(timeline.item_timeline(item))
    print_indicators(analysis)
    console.print()
    console.print(
        Text(
            f"Examined {analysis.parts_examined:,} part(s) with {analysis.rule_count} YARA rules. "
            f"Entropy {analysis.entropy:.2f} of 8.",
            style="dim",
        )
    )
    for limit in analysis.limits:
        console.print(Text.assemble(("Not covered: ", "yellow"), visible(limit)))


def print_contradictions(entry: timeline.ItemTimeline) -> None:
    for found in entry.contradictions:
        console.print()
        console.print(Text.assemble(("Dates  ", "bold reverse"), " ", (found.title, "bold")))
        details = Table.grid(padding=(0, 1))
        details.add_column(width=6)
        details.add_column(overflow="fold")
        details.add_row("", found.why)
        for fact in found.facts:
            place = f"  in {fact.part}" if fact.part else ""
            details.add_row("", Text(visible(fact.detail + place)))
        console.print(details)


def print_metadata(analysis: Analysis) -> None:
    if not analysis.metadata:
        return
    console.print()
    console.print(Text("What the file says about itself", style="bold"))
    table = Table.grid(padding=(0, 2))
    table.add_column(style="dim", no_wrap=True)
    table.add_column(overflow="fold")
    table.add_column(style="dim", overflow="fold")
    for entry in analysis.metadata[:MAX_LISTED_METADATA]:
        table.add_row(entry.name, Text(visible(entry.value)), Text(visible(entry.part or "")))
    console.print(table)
    if len(analysis.metadata) > MAX_LISTED_METADATA:
        console.print(f"… and {len(analysis.metadata) - MAX_LISTED_METADATA} more.")


def print_indicators(analysis: Analysis) -> None:
    listed = [item for item in analysis.indicators if item.note != NOTE_STANDARD]
    standard = len(analysis.indicators) - len(listed)
    if listed:
        console.print()
        console.print(Text(f"Links and addresses ({len(listed)})", style="bold"))
        table = Table.grid(padding=(0, 2))
        table.add_column(style="dim", no_wrap=True)
        table.add_column(overflow="fold")
        table.add_column(style="dim")
        for item in listed[:MAX_LISTED_INDICATORS]:
            place = item.evidence[0].part or f"byte {item.evidence[0].offset or 0:,}"
            table.add_row(
                item.kind,
                Text(visible(defang(item.kind, item.value))),
                Text(visible(f"{place}  {item.note}".strip()), overflow="fold"),
            )
        console.print(table)
    if len(listed) > MAX_LISTED_INDICATORS:
        console.print(f"… and {len(listed) - MAX_LISTED_INDICATORS} more.")
    if standard:
        console.print(Text(f"{standard} standard file format link(s) not listed.", style="dim"))


def level_text(analysis: Analysis | None) -> Text:
    if analysis is None:
        return Text("Not analyzed", style="dim")
    if analysis.level is None:
        return Text("NONE", style="green")
    return Text(analysis.level.upper(), style=SEVERITY_STYLES[analysis.level])


def evidence_text(evidence: Evidence) -> Text:
    where = []
    if evidence.offset is not None:
        where.append(f"at byte {evidence.offset:,}")
    if evidence.part:
        where.append(f"in {evidence.part}")
    place = f"  ({' '.join(where)})" if where else ""
    return Text(visible(defang_schemes(evidence.detail) + place), style="dim")


def short_time(timestamp: str) -> str:
    return timestamp[:19].replace("T", " ")


if __name__ == "__main__":
    app()
