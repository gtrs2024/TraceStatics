"""Inspect Office documents: macros, remote content, embedded files and metadata.

There are three families: the older binary formats (OLE), the newer ones (a ZIP of XML
files, seen here one entry at a time), and Rich Text.
"""

import io
import re
import xml.etree.ElementTree as ElementTree
from datetime import datetime

import olefile

from tracestatics.context import DocumentContext
from tracestatics.findings import Severity
from tracestatics.macros import MacroModule, has_code, judge_macros

OOXML_TYPES = frozenset(
    "docx docm dotx dotm xlsx xlsm xltx xltm xlsb xlam pptx pptm ppsx ppsm potx potm".split()
)

MAX_RTF_BYTES = 32 * 1024 * 1024
MAX_EMBEDDED_OBJECTS = 200

# "file:///C:/x" is on this computer. "file://server/x" and "\\server\x" are not.
_SHARE = r"\\\\|//|file:(?://[^/\\]|/{4,}|/{0,3}\\\\)"
_NETWORK_SHARE = re.compile(rf"(?i)^(?:{_SHARE})")
_REMOTE = re.compile(rf"(?i)^(?:(?:https?|ftp|mhtml|mk|ms-its|!?x-usc):|{_SHARE})")
_DDE_FIELD = re.compile(r"(?i)\bDDE(?:AUTO)?\b")
_DDE_BINARY = re.compile(
    rb"(?i)\x13\x00?(?:\s\x00?){0,10}D\x00?D\x00?E\x00?(?:A\x00?U\x00?T\x00?O\x00?)?\s"
    rb"[^\x14\x15]{0,200}"
)
_SHELL_PROGRAMS = frozenset({"cmd", "powershell", "mshta", "wscript", "cscript", "rundll32"})


class UnsafeXml(ValueError):
    """The XML defines its own entities, which Office never does."""


def read_xml(data: bytes) -> ElementTree.Element:
    plain = data.replace(b"\x00", b"")  # The XML may be UTF-16.
    if b"<!DOCTYPE" in plain or b"<!ENTITY" in plain:
        raise UnsafeXml("it contains a document type definition")
    return ElementTree.fromstring(data)  # noqa: S314 - definitions are refused above


# --- Binary documents and VBA projects ---------------------------------------------------


def inspect_ole(data: bytes, context: DocumentContext) -> None:
    try:
        container = olefile.OleFileIO(io.BytesIO(data))
        streams = ["/".join(path) for path in container.listdir(streams=True, storages=False)]
    except Exception as error:  # noqa: BLE001 - damaged files make olefile raise many types
        context.not_covered(f"An OLE container could not be read: {error}")
        return
    with container:
        try:
            _ole_metadata(container, context)
        except Exception as error:  # noqa: BLE001
            context.not_covered(f"The document's properties could not be read: {error}")
        for stream in streams:
            # Each on its own, so that one broken stream cannot shield the others.
            try:
                _inspect_ole_stream(container, stream, context)
            except Exception as error:  # noqa: BLE001
                context.not_covered(f"The stream {stream!r} could not be read: {error}")
    names = {stream.upper().rsplit("/", 1)[-1] for stream in streams}
    if "_VBA_PROJECT" in names or "PowerPoint Document" in streams:
        _inspect_macros(data, "_VBA_PROJECT" in names, context)


def _inspect_macros(data: bytes, has_project: bool, context: DocumentContext) -> None:
    from oletools import olevba  # Slow to load, so only when a document needs it.

    modules = []
    total = 0
    try:
        parser = olevba.VBA_Parser("part", data=data)
        for _file, _stream, name, code in parser.extract_macros():
            source = code if isinstance(code, str) else code.decode("utf-8", "replace")
            total += 1
            if has_code(source):
                part = context.emit(f"macro {name}", source.encode("utf-8", "replace"), "")
                modules.append(MacroModule(name, source, part))
    except Exception as error:  # noqa: BLE001 - olevba raises many types on damaged projects
        context.not_covered(f"Some macros could not be read: {error}")
    if has_project and total == 0:
        context.add(
            "macro_source_missing",
            "Macros whose source code cannot be read",
            Severity.HIGH,
            "The document has a macro project, but no readable source. The file may be damaged. "
            "But Office can also run the compiled copy alone, so removing the source is a way to "
            "hide what a macro does.",
            [context.here("A _VBA_PROJECT stream exists without any readable module")],
        )
    judge_macros(modules, context)


def _inspect_ole_stream(
    container: olefile.OleFileIO, stream: str, context: DocumentContext
) -> None:
    name = stream.rsplit("/", 1)[-1].lower()
    if name == "\x01ole10native":
        _inspect_package(container.openstream(stream).read(), context)
    elif name == "equation native":
        _report_equation(context, f"Stream {stream!r}")
    elif name in ("workbook", "book"):
        _inspect_xls_sheets(container.openstream(stream).read(), context)
    elif name == "encryptedpackage":
        report_password(context, "The document is stored encrypted")
    elif name == "worddocument":
        content = container.openstream(stream).read()
        if len(content) > 11 and content[11] & 1:
            report_password(context, "The document's header marks its text as encrypted")
        for match in list(_DDE_BINARY.finditer(content))[:5]:
            command = match.group().replace(b"\x00", b"").decode("latin-1").strip("\x13 ")
            _report_dde(context, command)


def _inspect_package(data: bytes, context: DocumentContext) -> None:
    from oletools.oleobj import OleNativeStream

    try:
        package = OleNativeStream(bindata=data)
        content, name = package.data or b"", str(package.filename or "")
        # This often holds the name of the user who built the document.
        context.describe("Attached file came from", package.src_path)
    except Exception as error:  # noqa: BLE001 - damaged packages raise many types
        context.not_covered(f"An embedded package could not be read: {error}")
        return
    if isinstance(content, bytes) and content:
        report_attachment(context, name, content, "Embedded package")


def report_attachment(context: DocumentContext, name: str, content: bytes, how: str) -> None:
    label = name.replace("\\", "/").rsplit("/", 1)[-1][:200]
    part = context.emit(f"attached file {label or 'without a name'}", content, label)
    context.add(
        "attached_file",
        "Another file is attached inside the document",
        Severity.LOW,
        "Attached files can be useful extras, but they also carry malware past people who trust "
        "the document.",
        [context.here(f"{how}: {label or 'no name'} ({len(content):,} bytes), see {part}")],
    )


def _inspect_xls_sheets(data: bytes, context: DocumentContext) -> None:
    """Read the sheet list. Excel 4.0 macros live in sheets of their own type."""
    position = 0
    visibility = {0: "visible", 1: "hidden", 2: "hidden so that Excel's menus do not show it"}
    while position + 4 <= len(data):
        record = int.from_bytes(data[position : position + 2], "little")
        length = int.from_bytes(data[position + 2 : position + 4], "little")
        if record == 0x0085 and length >= 6:
            state, kind = data[position + 8] & 3, data[position + 9]
            if kind == 1:
                detail = f"Macro sheet, {visibility.get(state, 'hidden')}"
                _report_excel4(context, detail, hidden=state > 0)
        elif record == 0x002F:
            report_password(context, "The workbook's header marks its content as encrypted")
        elif record == 0x000A:  # End of the workbook's own section.
            return
        position += 4 + length


def _ole_metadata(container: olefile.OleFileIO, context: DocumentContext) -> None:
    properties = container.get_metadata()
    for name, value in (
        ("Title", properties.title),
        ("Subject", properties.subject),
        ("Author", properties.author),
        ("Last saved by", properties.last_saved_by),
        ("Created", properties.create_time),
        ("Modified", properties.last_saved_time),
        ("Last printed", properties.last_printed),
        ("Revision", properties.revision_number),
        ("Program", properties.creating_application),
        ("Company", properties.company),
        ("Manager", properties.manager),
        ("Template", properties.template),
        ("Comments", properties.comments),
    ):
        if isinstance(value, datetime):
            # The format stores UTC. Unset dates show up as the year 1601.
            if value.year > 1980:
                context.describe(name, value.strftime("%Y-%m-%dT%H:%M:%SZ"))
        elif isinstance(value, bytes):
            context.describe(name, _decode_bytes(value, properties.codepage))
        else:
            context.describe(name, value)


def _decode_bytes(value: bytes, codepage: int | None) -> str:
    for encoding in (f"cp{codepage}", "utf-8"):
        try:
            return value.decode(encoding)
        except (LookupError, UnicodeDecodeError):
            continue
    return value.decode("latin-1")


# --- Entries of the newer formats --------------------------------------------------------


def inspect_ooxml_entry(name: str, data: bytes, context: DocumentContext) -> None:
    lowered = name.lower().lstrip("/")
    try:
        if lowered.endswith(".rels"):
            _inspect_relationships(read_xml(data), context)
        elif lowered == "docprops/core.xml":
            _xml_metadata(read_xml(data), _CORE_NAMES, context)
        elif lowered == "docprops/app.xml":
            _xml_metadata(read_xml(data), _APP_NAMES, context)
        elif lowered.endswith(".xml"):
            # Office lets these parts have any name, so go by what they contain.
            plain = data.replace(b"\x00", b"")
            if b"instrText" in plain or b"fldSimple" in plain:
                _inspect_fields(read_xml(data), context)
            if b"definedName" in plain or b"veryHidden" in plain:
                _inspect_workbook(read_xml(data), context)
            if b"ddeLink" in plain:
                _inspect_external_link(read_xml(data), context)
    except (ElementTree.ParseError, UnsafeXml, LookupError, ValueError) as error:
        context.not_covered(f"An XML part could not be read: {error}")
    if lowered.startswith(("xl/macrosheets/", "xl/intlmacrosheets/")) and "_rels" not in lowered:
        _report_excel4(context, "Macro sheet stored in the workbook", hidden=False)
    if "/activex/" in lowered and lowered.endswith(".xml") and "_rels" not in lowered:
        context.add(
            "activex_control",
            "Contains an ActiveX control",
            Severity.LOW,
            "These interactive controls can be used to trigger macros. Older office forms use "
            "them for buttons and lists.",
            [context.here("ActiveX control")],
        )


_CORE_NAMES = {
    "title": "Title",
    "subject": "Subject",
    "creator": "Author",
    "lastModifiedBy": "Last saved by",
    "created": "Created",
    "modified": "Modified",
    "lastPrinted": "Last printed",
    "revision": "Revision",
    "keywords": "Keywords",
    "description": "Comments",
}
_APP_NAMES = {
    "Application": "Program",
    "AppVersion": "Program version",
    "Company": "Company",
    "Manager": "Manager",
    "Template": "Template",
    "TotalTime": "Editing time (minutes)",
    "HyperlinkBase": "Link base",
}
_ODF_NAMES = {
    "title": "Title",
    "initial-creator": "Author",
    "creator": "Last saved by",
    "creation-date": "Created",
    "date": "Modified",
    "generator": "Program",
    "editing-cycles": "Revision",
}


def _xml_metadata(
    root: ElementTree.Element, names: dict[str, str], context: DocumentContext
) -> None:
    for element in root.iter():
        if label := names.get(_local(element.tag)):
            context.describe(label, element.text)


def inspect_odf_entry(name: str, data: bytes, context: DocumentContext) -> None:
    lowered = name.lower()
    if lowered == "meta.xml":
        try:
            _xml_metadata(read_xml(data), _ODF_NAMES, context)
        except (ElementTree.ParseError, UnsafeXml, LookupError, ValueError) as error:
            context.not_covered(f"An XML part could not be read: {error}")
    elif lowered.startswith(("basic/", "scripts/")) and not lowered.endswith(
        ("script-lb.xml", "script-lc.xml")
    ):
        context.add(
            "macros",
            "Contains macros",
            Severity.LOW,
            "Macros are programs stored in a document. Many offices use them, and so do attackers.",
            [context.here("OpenDocument macro file")],
        )


def _inspect_relationships(root: ElementTree.Element, context: DocumentContext) -> None:
    for relation in root.iter():
        if (
            _local(relation.tag) != "Relationship"
            or relation.get("TargetMode", "").lower() != "external"
        ):
            continue
        target = relation.get("Target", "").strip()
        kind = relation.get("Type", "").rsplit("/", 1)[-1]
        evidence = [context.here(f"{kind} loaded from {target}")]
        if kind == "hyperlink":
            continue  # Only followed if clicked. The link itself is listed separately.
        if not _REMOTE.match(target):
            if kind == "attachedTemplate":
                context.describe("Template path", target)
            continue
        if kind == "attachedTemplate":
            _report_remote_template(context, target)
        elif kind in ("oleObject", "frame", "subDocument", "aFChunk"):
            context.add(
                "remote_object",
                "Loads an object from another computer when opened",
                Severity.HIGH,
                "The document looks harmless because the dangerous part is fetched later. Several "
                "well-known Office attacks work this way.",
                evidence,
            )
        elif _NETWORK_SHARE.match(target):
            report_network_share(context, f"{kind} loaded from {target}")
        else:
            context.add(
                "remote_content",
                "Loads content from the internet when opened",
                Severity.LOW,
                "It tells the sender that the document was opened, and from which address. "
                "Newsletters and shared workbooks do this too.",
                evidence,
            )


def _inspect_fields(root: ElementTree.Element, context: DocumentContext) -> None:
    """Word can split one field over many pieces, so they are joined before searching."""
    pieces = []
    for element in root.iter():
        name = _local(element.tag)
        if name == "instrText":
            pieces.append(element.text or "")
        elif name == "fldSimple":
            pieces.append(
                " " + next((v for k, v in element.attrib.items() if _local(k) == "instr"), "") + " "
            )
        elif name == "fldChar":
            pieces.append(
                "\n" if any(v in ("begin", "end") for v in element.attrib.values()) else ""
            )
    for line in "".join(pieces).split("\n"):
        if _DDE_FIELD.search(line):
            _report_dde(context, " ".join(line.split()))


def _inspect_workbook(root: ElementTree.Element, context: DocumentContext) -> None:
    for element in root.iter():
        name = _local(element.tag)
        if name == "sheet" and element.get("state") == "veryHidden":
            context.add(
                "very_hidden_sheet",
                "Sheet that Excel's menus do not show",
                Severity.LOW,
                "It can only be revealed with a macro or an editor. Add-ins keep settings this "
                "way, and attackers keep code this way.",
                [context.here(f"Sheet {element.get('name', '')!r} is very hidden")],
            )
        elif name == "definedName" and "auto_open" in element.get("name", "").lower():
            context.add(
                "excel4_auto_run",
                "Old-style Excel macro that runs by itself",
                Severity.HIGH,
                "Excel 4.0 macros are a format from 1992. Attackers use them because many tools "
                "do not look inside, and this one starts when the workbook is opened.",
                [context.here(f"{element.get('name')} refers to {element.text}")],
            )


def _inspect_external_link(root: ElementTree.Element, context: DocumentContext) -> None:
    for element in root.iter():
        if _local(element.tag) != "ddeLink":
            continue
        service, topic = element.get("ddeService", ""), element.get("ddeTopic", "")
        program = service.lower().replace("\\", "/").rsplit("/", 1)[-1].removesuffix(".exe")
        if program in _SHELL_PROGRAMS:
            _report_dde(context, f"{service} | {topic}")
        else:
            context.add(
                "live_data_link",
                "Live data link to another program",
                Severity.LOW,
                "The workbook asks another program for data. Financial data feeds use this, but "
                "it can also start programs.",
                [context.here(f"{service} | {topic}")],
            )


# --- Rich Text ---------------------------------------------------------------------------

_RTF_TEMPLATE = re.compile(rb"\\\*\s?\\template\b\s*([^{}]{4,4000})")
_RTF_ESCAPE = re.compile(r"\\(?:'([0-9a-fA-F]{2})|u(-?\d{1,6}) ?\??|([\\{}])|[a-z]+-?\d* ?|\*)")
_RTF_INFO = (
    ("Author", re.compile(rb"\{\\author\s++([^{}]{1,300})\}")),
    ("Last saved by", re.compile(rb"\{\\operator\s++([^{}]{1,300})\}")),
    ("Company", re.compile(rb"\{\\\*\\company\s++([^{}]{1,300})\}")),
    ("Title", re.compile(rb"\{\\title\s++([^{}]{1,300})\}")),
    ("Program", re.compile(rb"\{\\\*\\generator\s++([^{};]{1,300});?\}")),
)
_RTF_DATE = re.compile(
    rb"\{\\(creatim|revtim)\\yr(\d{4})\\mo(\d{1,2})\\dy(\d{1,2})(?:\\hr(\d{1,2}))?(?:\\min(\d{1,2}))?"
)


def inspect_rtf(data: bytes, context: DocumentContext) -> None:
    for name, pattern in _RTF_INFO:
        if match := pattern.search(data):
            context.describe(name, _rtf_text(match.group(1)))
    for kind, *numbers in _RTF_DATE.findall(data)[:4]:
        year, month, day, hour, minute = (int(number or 0) for number in numbers)
        context.describe(
            "Created" if kind == b"creatim" else "Modified",
            f"{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}",
        )
    for match in _RTF_TEMPLATE.finditer(data):
        target = _rtf_text(match.group(1))
        if _REMOTE.match(target):
            _report_remote_template(context, target)
    if b"\\obj" not in data:
        return
    if len(data) > MAX_RTF_BYTES:
        context.not_covered("Objects in this large Rich Text file were not examined.")
        return
    _inspect_rtf_objects(data, context)


def _rtf_text(raw: bytes) -> str:
    """Undo Rich Text's ways of writing characters as codes, which also disguise addresses."""

    def plain(match: re.Match) -> str:
        code, unicode, symbol = match.groups()
        if code:
            return bytes.fromhex(code).decode("cp1252", "replace")
        return chr(int(unicode) % 0x10000) if unicode else symbol or ""

    text = _RTF_ESCAPE.sub(plain, raw.decode("cp1252", "replace"))
    return text.encode("utf-8", "replace").decode().strip()


def _inspect_rtf_objects(data: bytes, context: DocumentContext) -> None:
    from oletools import rtfobj

    try:
        parser = rtfobj.RtfObjParser(data)
        parser.parse()
    except Exception as error:  # noqa: BLE001 - hostile files make the parser raise many types
        context.not_covered(f"Objects in the Rich Text file could not be read: {error}")
        return
    if len(parser.objects) > MAX_EMBEDDED_OBJECTS:
        context.not_covered(f"Only the first {MAX_EMBEDDED_OBJECTS} embedded objects were read.")
    for item in parser.objects[:MAX_EMBEDDED_OBJECTS]:
        class_name = (item.class_name or b"").decode("latin-1").strip("\x00 ")
        evidence = context.here(f"Embedded object {class_name or 'of unknown kind'}", item.start)
        context.add(
            "rtf_object",
            "Rich Text file with an embedded object",
            Severity.LOW,
            "Embedded objects are handed to other programs to open, so they can reach weaknesses "
            "in those programs. Pasted spreadsheets are stored the same way.",
            [evidence],
        )
        if class_name.lower().startswith("equation"):
            _report_equation(context, f"Object class {class_name}")
        if item.is_package and item.olepkgdata:
            report_attachment(
                context, str(item.filename or ""), bytes(item.olepkgdata), "Embedded package"
            )
        elif item.is_ole and item.oledata:
            context.emit(f"object at byte {item.start:,}", bytes(item.oledata), "")
    if parser.objects and (match := re.search(rb"\\objupdate\b", data)):
        context.add(
            "rtf_auto_object",
            "Embedded object that loads by itself",
            Severity.HIGH,
            "The objupdate setting makes the object load as soon as the file is opened. Exploits "
            "use it so that no click is needed.",
            [context.here("\\objupdate", match.start())],
        )


# --- Findings shared by several formats --------------------------------------------------


def report_password(context: DocumentContext, detail: str) -> None:
    context.add(
        "encrypted_document",
        "Password-protected document",
        Severity.LOW,
        "The content cannot be examined without the password. Attackers use this to get past "
        "scanners, and give the password in the message.",
        [context.here(detail)],
    )
    context.not_covered("The content of a password-protected document was not examined.")


def report_network_share(context: DocumentContext, detail: str) -> None:
    context.add(
        "network_share",
        "Connects to a network share when opened",
        Severity.MEDIUM,
        "Windows sends the user's encrypted login to the other computer when it connects, and "
        "attackers collect these. Inside a company, links to file servers are normal.",
        [context.here(detail)],
    )


def _report_remote_template(context: DocumentContext, target: str) -> None:
    context.add(
        "remote_template",
        "Loads its template from another computer",
        Severity.HIGH,
        "The document itself holds no macros, so it passes checks. The template fetched on "
        "opening can contain them.",
        [context.here(f"Template: {target}")],
    )


def _report_dde(context: DocumentContext, command: str) -> None:
    context.add(
        "dde_command",
        "Field that starts another program",
        Severity.HIGH,
        "Dynamic Data Exchange is an old Office feature that can run commands without macros. "
        "Documents today almost never need it.",
        [context.here(f"Command: {command}")],
    )


def _report_equation(context: DocumentContext, detail: str) -> None:
    context.add(
        "equation_object",
        "Uses the old Equation Editor",
        Severity.MEDIUM,
        "The old Equation Editor has a serious flaw (CVE-2017-11882) that is still widely "
        "attacked. Real equations from before 2018 use it as well.",
        [context.here(detail)],
    )


def _report_excel4(context: DocumentContext, detail: str, hidden: bool) -> None:
    context.add(
        "excel4_macros",
        "Old-style Excel macros (Excel 4.0)",
        Severity.HIGH if hidden else Severity.MEDIUM,
        "This macro format dates from 1992 and is rarely used today. Attackers like it because "
        "many tools do not look inside. A hidden macro sheet is especially unusual.",
        [context.here(detail)],
    )


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if isinstance(tag, str) else ""
