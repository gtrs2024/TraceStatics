"""Inspect PDF files: scripts, automatic actions, attachments and metadata.

A PDF is a set of numbered objects. Dangerous ones can be compressed, unused by any page,
or have disguised names, so every object is visited rather than only what a reader shows.
"""

import base64
import io
import re
import zlib
from datetime import datetime, timedelta, timezone

import pikepdf

from tracestatics.context import DocumentContext
from tracestatics.filetypes import ARCHIVE, DOCUMENT, EXECUTABLE
from tracestatics.findings import Severity
from tracestatics.identify import detect_bytes
from tracestatics.office import report_attachment, report_network_share, report_password

MIB = 1024 * 1024
MAX_OBJECTS = 200_000
MAX_NESTING = 12
MAX_STREAM_BYTES = 32 * MIB
PEEK_BYTES = 64 * 1024
MAX_LIBRARY_INPUT = 256 * 1024  # Its old LZW format can expand over 1,000 times.
MAX_SCRIPTS = 200
MAX_RAW_STREAMS = 300

# Names that lead to active content. Written plainly, they have no reason to be disguised.
_ACTIVE_NAMES = frozenset(
    "JavaScript JS OpenAction AA Launch EmbeddedFile EmbeddedFiles RichMedia SubmitForm URI".split()
)
_ESCAPED_NAME = re.compile(rb"/(?:[A-Za-z]|#[0-9A-Fa-f]{2}){2,40}")
_RAW_STREAM = re.compile(rb"stream\r?\n")

# When each additional action happens. The rest need the user to do something.
_AUTOMATIC_TRIGGERS = frozenset({"/O", "/PO", "/PV", "/WC", "/WS", "/DS", "/WP", "/DP"})


def inspect_pdf(data: bytes, context: DocumentContext) -> None:
    _find_disguised_names(data, context)
    try:
        pdf = pikepdf.open(io.BytesIO(data))
    except pikepdf.PasswordError:
        report_password(context, "The PDF needs a password to open")
        return
    except Exception as error:  # noqa: BLE001 - damaged files make the library raise many types
        _inspect_damaged(data, str(error), context)
        return
    with pdf:
        _PdfInspector(pdf, context).run()
        _metadata(pdf, data, context)


class _PdfInspector:
    def __init__(self, pdf: pikepdf.Pdf, context: DocumentContext) -> None:
        self._pdf = pdf
        self._context = context
        self._scripts: dict[bytes, str] = {}
        self._attached: set[tuple[int, int]] = set()
        self._unreadable = 0

    def run(self) -> None:
        for index, item in enumerate(self._pdf.objects):
            if index >= MAX_OBJECTS:
                self._context.not_covered(f"Only the first {MAX_OBJECTS:,} PDF objects were read.")
                break
            if not isinstance(item, pikepdf.Object):
                continue  # A bare number, true, false or null.
            try:
                self._visit(item, _place(item), 0)
            except Exception as error:  # noqa: BLE001 - one bad object must not hide the others
                self._context.not_covered(f"{_place(item)} could not be read: {error}"[:200])
        self._inspect_catalog()
        self._sweep_streams()

    # --- Every object -------------------------------------------------------------------

    def _visit(self, item: object, place: str, depth: int) -> None:
        if depth > MAX_NESTING:
            return
        if isinstance(item, pikepdf.Array):
            children = list(item)
        elif isinstance(item, pikepdf.Dictionary | pikepdf.Stream):
            if "/S" in item:
                self._inspect_action(item, place)
            if "/EF" in item:
                self._inspect_attachment(item, place)
            if str(item.get("/Subtype", "")) in ("/RichMedia", "/3D", "/Screen", "/Movie"):
                self._context.add(
                    "pdf_rich_media",
                    "Contains video, 3D or Flash content",
                    Severity.LOW,
                    "Media players inside PDFs have had serious flaws. Interactive brochures and "
                    "technical drawings use them normally.",
                    [self._context.here(f"{place} is of type {item.get('/Subtype')}")],
                )
            children = [value for _, value in item.items()]
        else:
            return
        for child in children:
            # Numbered objects are visited on their own, so only direct children are followed.
            if isinstance(child, pikepdf.Object) and not child.is_indirect:
                self._visit(child, place, depth + 1)

    def _inspect_action(self, action: pikepdf.Object, place: str) -> None:
        kind = str(action.get("/S"))
        if kind == "/JavaScript":
            part = self._script_part(action, place)
            self._context.add(
                "pdf_javascript",
                "Contains JavaScript",
                Severity.LOW,
                "Forms use small scripts to check input. Attacks on PDF readers nearly always "
                "need a script too.",
                [self._context.here(f"Script in {place}, see {part}")],
            )
        elif kind == "/Launch":
            self._context.add(
                "pdf_launch",
                "Tries to start a program",
                Severity.HIGH,
                "A launch action asks the reader to run a program or open a file on the computer. "
                "Ordinary documents do not need this.",
                [self._context.here(f"{place}: {_launch_target(action)}")],
            )
        elif kind == "/URI":
            uri = _text(action.get("/URI"))
            self._context.add_link(uri, place)
            if uri.lower().startswith(("file://", "\\\\")):
                report_network_share(self._context, f"{place}: link to {uri}")
        elif kind == "/SubmitForm":
            target = _file_name(action.get("/F"))
            self._context.add_link(target, place)
            self._context.add(
                "pdf_submits_form",
                "Form that sends what is typed to a website",
                Severity.LOW,
                "Real forms do this. So do fake login pages made as PDFs.",
                [self._context.here(f"{place}: sends to {target or 'an unnamed address'}")],
            )
        elif kind in ("/GoToR", "/GoToE"):
            target = _file_name(action.get("/F"))
            if target.startswith(("\\\\", "//")) or "://" in target:
                report_network_share(self._context, f"{place}: opens {target}")

    def _script_part(self, action: pikepdf.Object, place: str) -> str:
        code = _script_bytes(action.get("/JS"))
        if code not in self._scripts and len(self._scripts) < MAX_SCRIPTS:
            self._scripts[code] = self._context.emit(f"JavaScript in {place}", code, "")
        return self._scripts.get(code, "script not extracted")

    def _inspect_attachment(self, spec: pikepdf.Object, place: str) -> None:
        name = _file_name(spec)
        for _, stream in spec["/EF"].items():
            if not isinstance(stream, pikepdf.Stream) or stream.objgen in self._attached:
                continue
            self._attached.add(stream.objgen)
            content = _read_stream(stream, MAX_STREAM_BYTES)
            if content is None:
                self._context.not_covered(f"The attachment {name!r} could not be read.")
            else:
                report_attachment(self._context, name, content, f"Attachment in {place}")

    # --- What happens without a click ---------------------------------------------------

    def _inspect_catalog(self) -> None:
        root = self._pdf.Root
        if "/OpenAction" in root:
            self._report_automatic(root["/OpenAction"], "when the document opens")
        for item in self._pdf.objects:
            if isinstance(item, pikepdf.Dictionary) and isinstance(
                actions := item.get("/AA"), pikepdf.Dictionary
            ):
                for trigger, action in actions.items():
                    if trigger in _AUTOMATIC_TRIGGERS:
                        self._report_automatic(action, f"by trigger {trigger} in {_place(item)}")
        names = root.get("/Names")
        if isinstance(names, pikepdf.Dictionary) and "/JavaScript" in names:
            self._automatic_script("in the document's script list, which runs on opening")
        form = root.get("/AcroForm")
        if isinstance(form, pikepdf.Dictionary) and "/XFA" in form:
            self._context.add(
                "pdf_xfa_form",
                "Contains an XFA form",
                Severity.LOW,
                "This older form type has its own script language, which has been attacked. Some "
                "government forms still use it.",
                [self._context.here("The document's form has an XFA entry")],
            )

    def _report_automatic(self, action: object, when: str) -> None:
        for _ in range(MAX_NESTING):  # One action can lead to the next.
            if not isinstance(action, pikepdf.Dictionary):
                return  # A plain page position, which is harmless.
            kind = str(action.get("/S"))
            if kind == "/JavaScript":
                self._automatic_script(when)
            elif kind in ("/URI", "/SubmitForm", "/GoToR", "/GoToE"):
                self._context.add(
                    "pdf_automatic_link",
                    "Opens a link or file by itself",
                    Severity.MEDIUM,
                    "The reader is sent somewhere without clicking. Normal documents wait for a "
                    "click.",
                    [self._context.here(f"{kind[1:]} action runs {when}")],
                )
            action = action.get("/Next")

    def _automatic_script(self, when: str) -> None:
        self._context.add(
            "pdf_automatic_javascript",
            "JavaScript that runs by itself",
            Severity.MEDIUM,
            "The script starts without the reader doing anything, which is what an attack needs. "
            "Some forms prepare their fields this way.",
            [self._context.here(f"Script runs {when}")],
        )

    # --- Files stored without being declared --------------------------------------------

    def _sweep_streams(self) -> None:
        """Look for programs and archives stored as ordinary PDF data."""
        for item in self._pdf.objects:
            if (
                not isinstance(item, pikepdf.Stream)
                or item.objgen in self._attached
                or str(item.get("/Subtype", "")) == "/Image"
                or str(item.get("/Type", "")) in ("/ObjStm", "/XRef", "/Metadata")
            ):
                continue
            start = _read_stream(item, PEEK_BYTES, partial=True)
            if start is None:
                self._unreadable += 1
                continue
            category = detect_bytes(start).file_type.category
            if category in (EXECUTABLE, ARCHIVE, DOCUMENT):
                content = _read_stream(item, MAX_STREAM_BYTES)
                if content is None:
                    self._context.not_covered(f"{_place(item)} could not be read in full.")
                    continue
                part = self._context.emit(f"data in {_place(item)}", content, "")
                self._context.add(
                    "pdf_undeclared_file",
                    "File hidden in the PDF's data",
                    Severity.MEDIUM,
                    "It is stored like page content but is a complete file, and the PDF does not "
                    "list it as an attachment.",
                    [self._context.here(f"{_place(item)}, see {part}")],
                )
        if self._unreadable:
            self._context.not_covered(
                f"PDF data that could not be decompressed: {self._unreadable} objects."
            )


# --- Names, damaged files and metadata ---------------------------------------------------


def _find_disguised_names(data: bytes, context: DocumentContext) -> None:
    for match in _ESCAPED_NAME.finditer(data):
        raw = match.group()
        if b"#" not in raw:
            continue
        name = re.sub(rb"#([0-9A-Fa-f]{2})", lambda code: bytes([int(code.group(1), 16)]), raw[1:])
        if name.decode("latin-1") in _ACTIVE_NAMES:
            context.add(
                "pdf_disguised_name",
                "Disguised command name",
                Severity.HIGH,
                "PDF lets letters be written as codes, so /JavaScript can be spelled in a way "
                "that simple scanners miss. Normal software never writes these names like that.",
                [context.here(f"{raw.decode('latin-1')} means /{name.decode()}", match.start())],
            )


def _inspect_damaged(data: bytes, problem: str, context: DocumentContext) -> None:
    """The structure cannot be read, so search whatever streams can be decompressed."""
    # The library names the file by its memory address, which differs on every run.
    problem = re.sub(r"<[^>]* object at 0x[0-9a-f]+>", "the file", problem.split("\n")[0])
    context.add(
        "damaged_pdf",
        "Damaged or deliberately broken PDF",
        Severity.LOW,
        "Its structure cannot be read. Usually this is an incomplete download, but some malware "
        "breaks its own structure to confuse analysis tools.",
        [context.here(problem)],
    )
    context.not_covered("The PDF structure could not be read, so only its raw data was searched.")
    for index, match in enumerate(_RAW_STREAM.finditer(data)):
        if index >= MAX_RAW_STREAMS:
            break
        content = _inflate(data[match.end() : match.end() + MIB], MIB, partial=True)
        if content:
            context.emit(f"stream at byte {match.start():,}", content, "")


def _metadata(pdf: pikepdf.Pdf, data: bytes, context: DocumentContext) -> None:
    info = pdf.trailer.get("/Info")
    if isinstance(info, pikepdf.Dictionary):
        for key, name in (
            ("/Title", "Title"),
            ("/Subject", "Subject"),
            ("/Author", "Author"),
            ("/Keywords", "Keywords"),
            ("/Creator", "Program"),
            ("/Producer", "PDF made by"),
        ):
            context.describe(name, _text(info.get(key)))
        context.describe("Created", _date(_text(info.get("/CreationDate"))))
        context.describe("Modified", _date(_text(info.get("/ModDate"))))
    context.describe("PDF version", pdf.pdf_version)
    try:
        context.describe("Pages", len(pdf.pages))
    except Exception:  # noqa: BLE001 - a broken page tree
        context.not_covered("The PDF's page list could not be read.")
    # Editors append changes to the end, so each extra ending is one more saved version.
    # A file arranged for fast web viewing has one extra ending from the start.
    versions = len(re.findall(rb"startxref\s+\d+\s+%%EOF", data)) - int(pdf.is_linearized)
    if versions > 1:
        context.describe("Saved versions", versions)
    if pdf.is_encrypted:
        context.describe("Encryption", "Restricted, but opens without a password")


def _date(text: str) -> str:
    """Turn D:20261228093000+05'30' into 2026-12-28T09:30:00+05:30. The zone is evidence too."""
    match = re.match(
        r"(?:D:)?(\d{4})(\d\d)?(\d\d)?(\d\d)?(\d\d)?(\d\d)?\s*(?:(Z)|([+-])(\d\d)'?(\d\d)?)?", text
    )
    if not match:
        return text
    year, month, day, hour, minute, second = (match.group(i) for i in range(1, 7))
    zone = None
    if match.group(7):
        zone = timezone.utc  # noqa: UP017 - matches the constructor below
    elif match.group(8):
        offset = timedelta(hours=int(match.group(9)), minutes=int(match.group(10) or 0))
        zone = timezone(-offset if match.group(8) == "-" else offset)
    try:
        return datetime(
            int(year),
            int(month or 1),
            int(day or 1),
            int(hour or 0),
            int(minute or 0),
            int(second or 0),
            tzinfo=zone,
        ).isoformat()
    except ValueError:
        return text


# --- Reading objects ---------------------------------------------------------------------


def _place(item: pikepdf.Object) -> str:
    return f"object {item.objgen[0]}"


def _text(value: object) -> str:
    return "" if value is None else str(value)


def _file_name(spec: object) -> str:
    """A file can be given as plain text or as a dictionary with several names."""
    if isinstance(spec, pikepdf.Dictionary):
        for key in ("/UF", "/F", "/Unix", "/DOS", "/Mac"):
            if key in spec:
                return _text(spec[key])
        return ""
    return _text(spec)


def _launch_target(action: pikepdf.Object) -> str:
    windows = action.get("/Win")
    if isinstance(windows, pikepdf.Dictionary):
        return f"{_text(windows.get('/F'))} {_text(windows.get('/P'))}".strip()
    return _file_name(action.get("/F")) or "no target given"


def _script_bytes(source: object) -> bytes:
    if isinstance(source, pikepdf.Stream):
        content = _read_stream(source, MAX_STREAM_BYTES) or b""
        if content.startswith((b"\xfe\xff", b"\xff\xfe")):
            return content.decode("utf-16", "replace").encode("utf-8", "replace")
        return content
    return _text(source).encode("utf-8", "replace")


def _read_stream(stream: pikepdf.Stream, limit: int, partial: bool = False) -> bytes | None:
    """Decompress a stream without letting it expand past the limit.

    The library has no limit of its own, so it is only used where that is known to be safe.
    """
    filters = stream.get("/Filter")
    names = [] if filters is None else filters if isinstance(filters, pikepdf.Array) else [filters]
    try:
        content = stream.read_raw_bytes()
        for name in map(str, names):
            if name in ("/FlateDecode", "/Fl"):
                content = _inflate(content, limit, partial)
            elif name in ("/ASCIIHexDecode", "/AHx"):
                digits = re.sub(rb"[^0-9A-Fa-f]", b"", content.partition(b">")[0])
                content = bytes.fromhex((digits + b"0" * (len(digits) % 2)).decode())
            elif name in ("/ASCII85Decode", "/A85"):
                content = base64.a85decode(content.partition(b"~>")[0].removeprefix(b"<~"))
            elif len(content) <= MAX_LIBRARY_INPUT:
                content = stream.read_bytes()
                break
            else:
                return None
            if content is None:
                return None
        if "/DecodeParms" in stream and names and len(content) < limit:
            content = stream.read_bytes()  # Known to fit. This also undoes any row filter.
    except Exception:  # noqa: BLE001 - unsupported or damaged filters
        return None
    return content[:limit] if partial or len(content) <= limit else None


def _inflate(raw: bytes, limit: int, partial: bool = False) -> bytes | None:
    decompressor = zlib.decompressobj()
    try:
        content = decompressor.decompress(raw, limit)
    except zlib.error:
        return None
    return content if partial or not decompressor.unconsumed_tail else None
