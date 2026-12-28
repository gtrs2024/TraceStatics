"""The pages. Each handler reads or changes the workspace, then fills in a template."""

import math
from collections import Counter
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import replace
from typing import Annotated, Any

from fastapi import FastAPI, File, Form, Query, Request, UploadFile
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, HTMLResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from jinja2 import Environment, PackageLoader, StrictUndefined
from markupsafe import Markup
from starlette.exceptions import HTTPException
from starlette.types import ASGIApp

from tracestatics import __version__, custody, hexview, presentation
from tracestatics import timeline as dates
from tracestatics.config import MIB, Settings
from tracestatics.display import file_size, visible
from tracestatics.errors import NotFoundError, TraceStaticsError
from tracestatics.indicators import defang, defang_schemes
from tracestatics.web import workbench
from tracestatics.web.guard import LocalOnly
from tracestatics.web.jobs import AnalysisQueue
from tracestatics.web.workbench import View
from tracestatics.workspace import Case, EvidenceItem, Workspace

MAX_UPLOAD_BYTES = 1024 * MIB
MAX_TEXT = 10_000
MAX_LISTED_LINKS = 200
MAX_OFFSET = 2**53
CATEGORY_NAMES = {
    "document": "Documents",
    "executable": "Programs",
    "script": "Scripts",
    "archive": "Archives",
    "image": "Images",
    "media": "Audio and video",
    "text": "Text",
    "other": "Other",
}


def create_app(settings: Settings, access_key: str) -> ASGIApp:
    queue = AnalysisQueue(settings)
    render = _renderer()

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        yield
        queue.close()

    # The automatic API pages are off: they load code from other websites.
    app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
    app.mount("/static", StaticFiles(packages=[("tracestatics.web", "static")]), name="static")

    def case_frame(workspace: Workspace, case: Case) -> dict[str, Any]:
        """What every page of a case needs, including its side bar and search."""
        # Asked first: a job that ends in between is then shown as pending once more, and
        # the page refreshes. The other way round, its result could be missed.
        pending = queue.pending(case.number)
        items = workspace.list_evidence(case.number)
        log = workspace.custody_log(case.number)
        timelines = {item.label: dates.item_timeline(item) for item in items}
        return {
            "case": case,
            "items": items,
            "pending": pending,
            "log": log,
            "timelines": timelines,
            "disputed": sum(1 for entry in timelines.values() if entry.contradictions),
            "failures": _analysis_failures(log),
            "last_check": _last_check(log),
            "reports": workspace.list_reports(case.number)[::-1],
            "levels": Counter(presentation.level_of(item.analysis) for item in items),
            "categories": Counter(workbench.category_of(item) for item in items),
        }

    # --- Cases --------------------------------------------------------------------------

    @app.get("/")
    def home() -> HTMLResponse:
        with Workspace(settings) as workspace:
            cases = [
                {"case": case, "items": workspace.list_evidence(case.number)}
                for case in reversed(workspace.list_cases())
            ]
        urgent = [
            {"case": entry["case"], "item": item}
            for entry in cases
            for item in entry["items"]
            if presentation.level_of(item.analysis) == "high"
        ]
        return render("home.html", cases=cases, urgent=urgent)

    @app.get("/new-case")
    def new_case() -> HTMLResponse:
        values = {"title": "", "examiner": "", "description": ""}
        return render("new_case.html", values=values, problem=None)

    @app.post("/new-case")
    def create_case(
        title: Annotated[str, Form(max_length=300)] = "",
        examiner: Annotated[str, Form(max_length=300)] = "",
        description: Annotated[str, Form(max_length=MAX_TEXT)] = "",
    ) -> Response:
        try:
            with Workspace(settings) as workspace:
                case = workspace.create_case(title, examiner, description)
        except TraceStaticsError as error:
            values = {"title": title, "examiner": examiner, "description": description}
            return render("new_case.html", 400, values=values, problem=str(error))
        return _go(f"/cases/{case.number}")

    def item_details(
        workspace: Workspace, frame: dict[str, Any], item: EvidenceItem, view: View
    ) -> dict[str, Any]:
        """Everything shown about one file, beside the list or on its own page."""
        analysis, case = item.analysis, frame["case"]
        links = presentation.notable_links(analysis) if analysis else []
        start = hexview.window_start(view.at, item.size_bytes)
        problem, data = "", b""
        try:
            data = workspace.read_bytes(case.number, item.label, start, hexview.BYTES_SHOWN)
        except TraceStaticsError as error:
            problem = str(error)
        return {
            "item": item,
            "view": view,
            "is_pending": item.label in frame["pending"],
            "failure": frame["failures"].get(item.label),
            "links": links[:MAX_LISTED_LINKS],
            "links_left_out": max(0, len(links) - MAX_LISTED_LINKS),
            "timeline": frame["timelines"][item.label],
            "graph": workbench.connections(item, frame["items"], f"/cases/{case.number}"),
            "bytes": hexview.byte_view(item, data, start),
            "bytes_problem": problem,
        }

    def case_page(
        number: str,
        status: int = 200,
        problems: tuple[str, ...] = (),
        conclusion: str = "",
        done: str = "",
        **state: Any,
    ) -> HTMLResponse:
        with Workspace(settings) as workspace:
            case = workspace.get_case(number)
            frame = case_frame(workspace, case)
            view = View(f"/cases/{case.number}", **state)
            listed = workbench.select(frame["items"], view.q, view.sort)
            item = None
            if view.open:
                item = workspace.get_evidence(case.number, view.open)
            elif view.open is None and listed:  # Nothing chosen yet, so show the first one.
                item = listed[0]
            details = None
            if item:
                opened = replace(view, open=item.label)
                details = item_details(workspace, frame, item, opened)
        return render(
            "case.html",
            status,
            **frame,
            view=view,
            listed=listed,
            details=details,
            map=workbench.sign_map(frame["items"]),
            problems=problems,
            conclusion=conclusion,
            done=next((saved for saved in frame["reports"] if saved.label == done), None),
        )

    @app.get("/cases/{number}")
    def show_case(
        number: str,
        q: Annotated[str, Query(max_length=300)] = "",
        sort: Annotated[str, Query(max_length=20)] = "",
        open: Annotated[str | None, Query(max_length=20)] = None,
        at: Annotated[int, Query(ge=0, le=MAX_OFFSET)] = 0,
        done: Annotated[str, Query(max_length=20)] = "",
    ) -> HTMLResponse:
        return case_page(number, done=done, q=q, sort=sort, open=open, at=at)

    # --- Evidence -----------------------------------------------------------------------

    @app.post("/cases/{number}/evidence")
    def add_evidence(
        number: str,
        files: Annotated[list[UploadFile], File()],
        modified: Annotated[str, Form(max_length=100_000)] = "",
    ) -> Response:
        """Take in each file on its own, so that one bad file does not stop the others."""
        times = _browser_times(modified, len(files))
        added, problems = [], []
        with Workspace(settings) as workspace:
            case = workspace.get_case(number)
            for file, modified_at in zip(files, times, strict=True):
                try:
                    if not file.filename:
                        raise TraceStaticsError("Choose at least one file to add.")
                    item = workspace.add_upload(case.number, file.file, file.filename, modified_at)
                    added.append(item.label)
                except TraceStaticsError as error:
                    problems.append(str(error))
        queue.add(case.number, added)
        if problems:
            return case_page(case.number, 400, tuple(problems))
        return _go(f"/cases/{case.number}")

    @app.post("/cases/{number}/analysis")
    def analyze(number: str, label: Annotated[str, Form(max_length=20)] = "") -> Response:
        """Analyze one item, or everything that has no result yet."""
        with Workspace(settings) as workspace:
            case = workspace.get_case(number)
            if label:
                item = workspace.get_evidence(case.number, label)
                queue.add(case.number, [item.label])
                return _go(f"/cases/{case.number}/evidence/{item.label}")
            waiting = [
                item.label for item in workspace.list_evidence(case.number) if item.analysis is None
            ]
        queue.add(case.number, waiting)
        return _go(f"/cases/{case.number}")

    @app.get("/cases/{number}/evidence/{label}")
    def show_evidence(
        number: str, label: str, at: Annotated[int, Query(ge=0, le=MAX_OFFSET)] = 0
    ) -> HTMLResponse:
        with Workspace(settings) as workspace:
            case = workspace.get_case(number)
            frame = case_frame(workspace, case)
            item = workspace.get_evidence(case.number, label)
            view = View(f"/cases/{case.number}/evidence/{item.label}", at=at)
            details = item_details(workspace, frame, item, view)
        findings = item.analysis.findings if item.analysis else []
        return render(
            "evidence.html",
            **frame,
            details=details,
            root=presentation.trace(item.original_name, findings),
            history=[entry for entry in frame["log"] if entry.evidence_label == item.label],
        )

    # --- Integrity and reports ----------------------------------------------------------

    @app.get("/cases/{number}/log")
    def show_log(number: str) -> HTMLResponse:
        with Workspace(settings) as workspace:
            frame = case_frame(workspace, workspace.get_case(number))
        return render("log.html", **frame, on_log=True)

    @app.get("/cases/{number}/timeline")
    def show_timeline(number: str) -> HTMLResponse:
        with Workspace(settings) as workspace:
            frame = case_frame(workspace, workspace.get_case(number))
        timelines = list(frame["timelines"].values())
        moments, left_out = dates.listed(timelines)
        return render(
            "timeline.html",
            **frame,
            on_timeline=True,
            summary_text=dates.contradiction_summary(timelines),
            chart=dates.chart(timelines),
            moments=moments,
            moments_left_out=left_out,
            all_disputed={moment for entry in timelines for moment in entry.disputed},
        )

    @app.post("/cases/{number}/integrity")
    def check_integrity(number: str) -> HTMLResponse:
        with Workspace(settings) as workspace:
            case = workspace.get_case(number)
            result = workspace.verify_case(case.number)
            return render("integrity.html", **case_frame(workspace, case), result=result)

    @app.post("/cases/{number}/reports")
    def create_report(
        number: str, conclusion: Annotated[str, Form(max_length=MAX_TEXT)] = ""
    ) -> Response:
        with Workspace(settings) as workspace:
            case = workspace.get_case(number)
            try:
                if queue.pending(case.number):
                    raise TraceStaticsError("Wait until every file has been analyzed.")
                saved = workspace.create_report(case.number, conclusion)
            except NotFoundError:
                raise
            except TraceStaticsError as error:
                return case_page(case.number, 400, (str(error),), conclusion)
        return _go(f"/cases/{case.number}?done={saved.label}")

    @app.get("/cases/{number}/reports/{label}")
    def open_report(number: str, label: str) -> FileResponse:
        with Workspace(settings) as workspace:
            path = workspace.open_report(number, label)
        return FileResponse(
            path,
            media_type="application/pdf",
            filename=path.name,
            content_disposition_type="inline",
        )

    # --- Errors -------------------------------------------------------------------------

    @app.exception_handler(TraceStaticsError)
    def expected_error(_request: Request, error: TraceStaticsError) -> HTMLResponse:
        missing = isinstance(error, NotFoundError)
        title = "Not found" if missing else "That did not work"
        return render("error.html", 404 if missing else 400, title=title, message=str(error))

    @app.exception_handler(HTTPException)
    def http_error(_request: Request, error: HTTPException) -> HTMLResponse:
        missing = error.status_code in (404, 405)  # 405: a form's address, opened directly.
        title = "Not found" if missing else "That did not work"
        message = "There is no such page." if missing else str(error.detail)
        return render("error.html", error.status_code, title=title, message=message)

    @app.exception_handler(RequestValidationError)
    def bad_form(_request: Request, _error: RequestValidationError) -> HTMLResponse:
        message = "A field is missing or too long. Go back and check the form."
        return render("error.html", 422, title="That did not work", message=message)

    @app.exception_handler(Exception)
    def unexpected_error(_request: Request, _error: Exception) -> HTMLResponse:
        message = "Something unexpected went wrong. The terminal shows the details."
        return render("error.html", 500, title="That did not work", message=message)

    # Outside everything else, so that it also covers the page for unexpected errors.
    return LocalOnly(app, MAX_UPLOAD_BYTES, access_key)


def _renderer():
    environment = Environment(
        loader=PackageLoader("tracestatics.web"),
        autoescape=True,
        undefined=StrictUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
        # Applied to every value on every page, so none can hide characters.
        finalize=lambda value: (
            visible(value) if isinstance(value, str) and not isinstance(value, Markup) else value
        ),
    )
    environment.filters.update(
        defang=defang_schemes,
        size=file_size,
        time=presentation.short_time,
        level=presentation.level_of,
        reason=presentation.main_reason,
        trail=presentation.trail,
        entry=presentation.describe_entry,
        extension=presentation.extension_statement,
        category=workbench.category_of,
    )
    environment.globals.update(
        version=__version__,
        defang_link=defang,
        level_names=presentation.LEVEL_NAMES,
        level_meanings=presentation.LEVEL_MEANINGS,
        no_signs=presentation.NO_SIGNS,
        category_names=CATEGORY_NAMES,
        source_names=dates.SOURCES,
        View=View,
        window_before=hexview.window_before,
        summary=lambda items: presentation.summary([item.analysis for item in items]),
    )

    def render(name: str, status: int = 200, **values: Any) -> HTMLResponse:
        return HTMLResponse(environment.get_template(name).render(values), status)

    return render


def _go(address: str) -> RedirectResponse:
    """Send the browser to a page, so that reloading it does not repeat the action."""
    return RedirectResponse(address, status_code=303)


def _browser_times(text: str, count: int) -> list[float | None]:
    """Modification times in milliseconds, as reported by the page's script, in file order."""
    times: list[float | None] = []
    for piece in text.split(","):
        try:
            seconds = float(piece) / 1000
        except ValueError:
            seconds = math.nan
        times.append(seconds if math.isfinite(seconds) and seconds > 0 else None)
    return times if len(times) == count else [None] * count


def _analysis_failures(log: list[custody.CustodyEntry]) -> dict[str, str]:
    """Items whose most recent analysis failed, with the reason."""
    failures: dict[str, str] = {}
    for entry in log:
        if entry.action == custody.ANALYSIS_FAILED:
            reason = presentation.readable_details(entry).get("reason", "")
            failures[entry.evidence_label or ""] = str(reason)
        elif entry.action == custody.ANALYSIS_COMPLETED:
            failures.pop(entry.evidence_label or "", None)
    return failures


def _last_check(log: list[custody.CustodyEntry]) -> custody.CustodyEntry | None:
    checks = (custody.INTEGRITY_VERIFIED, custody.INTEGRITY_FAILED)
    return next((entry for entry in reversed(log) if entry.action in checks), None)
