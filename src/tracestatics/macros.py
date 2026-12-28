"""Judge the code of Office macros: does it run by itself, and what can it do?"""

import re
from dataclasses import dataclass

from tracestatics.context import DocumentContext
from tracestatics.findings import Evidence, Severity

# These only look within one line. Searching across lines from every line would let a macro
# full of blank lines keep the search busy for hours.
_AUTO_RUN = re.compile(
    r"""(?imx) ^[ \t]* (?:(?:private|public|static|friend)[ \t]+)* sub [ \t]+ (
        auto_?(?:open|exec|close|exit|new)
      | document_?(?:open|close|new|beforeclose)
      | workbook_?(?:open|activate|beforeclose|close)
      | \w+_(?:painted|painting)
    ) [ \t\r]* (?:\(|$)"""
)

_STARTS_PROGRAMS = re.compile(
    r"""(?ix) (?<![\w.]) shell [ \t]* (?:\(|["]|\w+\$?[ \t]*(?:[,&\r\n]|\Z))
      | wscript\.shell | shell\.application | shellexecute | win32_process
      | schedule\.service | powershell | cmd(?:\.exe)?\s+/c"""
)
_DOWNLOADS = re.compile(
    r"(?i)urldownloadtofile|xmlhttp|winhttprequest|internetopenurl|internetreadfile|webclient"
)
_MACHINE_CODE = re.compile(
    r"(?i)\b(?:virtualalloc(?:ex)?|virtualprotect(?:ex)?|createthread|createremotethread"
    r"|ntallocatevirtualmemory|rtlcreateuserthread|heapcreate)\b"
)
_HIDDEN_TEXT = re.compile(
    r"""(?ix) (?:chrw?\$?\(\s*[^)]{1,20}\)\s*[&+]\s*){6,}
      | \bstrreverse\s*\(
      | \barray\s*\((?:\s*-?\d{1,3}\s*,){40,}
      | "[0-9a-f]{200,}"
      | "[a-z0-9+/]{200,}={0,2}\""""
)
_CONTINUED_LINE = re.compile(r"[ \t]_[ \t]*\r?\n")
_COMMENT = re.compile(r"(?im)^[ \t]*(?:'|rem\b).*$")
_ATTRIBUTE = re.compile(r"(?im)^[ \t]*(?:Attribute[ \t]+VB_|Option[ \t]+\w).*$")

MAX_SHOWN_PER_KIND = 4


@dataclass(frozen=True)
class MacroModule:
    name: str
    code: str
    part: str

    @property
    def active_code(self) -> str:
        """The code with split lines joined and comments blanked. Positions stay the same."""

        def blank(match: re.Match) -> str:
            return " " * len(match.group())

        return _COMMENT.sub(blank, _CONTINUED_LINE.sub(blank, self.code))


def has_code(source: str) -> bool:
    """Every document has near-empty modules that hold only settings."""
    return bool(_ATTRIBUTE.sub("", _COMMENT.sub("", source)).strip())


def judge_macros(modules: list[MacroModule], context: DocumentContext) -> None:
    """Look at all modules together, because the trigger and the payload can be separate."""
    if not modules:
        return
    context.add(
        "macros",
        "Contains macros",
        Severity.LOW,
        "Macros are programs stored in a document. Many offices use them, and so do attackers.",
        [
            Evidence(
                f"Module {module.name}: {len(module.code.splitlines())} lines", None, module.part
            )
            for module in modules
        ],
    )
    auto_run = _search(modules, _AUTO_RUN, "Runs by itself")
    starts = _search(modules, _STARTS_PROGRAMS, "Starts programs")
    downloads = _search(modules, _DOWNLOADS, "Downloads")
    machine_code = _search(modules, _MACHINE_CODE, "Prepares memory for code")
    hidden_text = _search(modules, _HIDDEN_TEXT, "Disguised text")

    if auto_run and (starts or downloads):
        context.add(
            "macro_attack_pattern",
            "Macro that runs by itself and starts programs or downloads files",
            Severity.HIGH,
            "This is the classic pattern of a malicious document: opening it is enough to run "
            "something else on the computer.",
            [*auto_run[:2], *starts, *downloads],
        )
    else:
        if auto_run:
            context.add(
                "macro_runs_automatically",
                "Macro that runs by itself",
                Severity.MEDIUM,
                "It starts when the document is opened or closed, without the user choosing to run "
                "it. Company templates use this too.",
                auto_run,
            )
        if starts:
            context.add(
                "macro_starts_programs",
                "Macro that can start other programs",
                Severity.MEDIUM,
                "A document rarely needs to start programs. Office add-ins sometimes do.",
                starts,
            )
        if downloads:
            context.add(
                "macro_downloads",
                "Macro that can download data",
                Severity.MEDIUM,
                "It can fetch content from the internet, such as the next stage of an attack or "
                "ordinary business data.",
                downloads,
            )
    if machine_code:
        context.add(
            "macro_machine_code",
            "Macro that can run raw machine code",
            Severity.HIGH,
            "These Windows functions let a macro place code in memory and run it, without any "
            "program file. Ordinary macros have almost no use for them.",
            machine_code,
        )
    if hidden_text:
        context.add(
            "macro_hides_text",
            "Macro that disguises its text",
            Severity.HIGH if auto_run else Severity.MEDIUM,
            "It builds words from pieces, codes or reversed text, which hides commands and "
            "addresses from a reader. This is most worrying in a macro that also runs by itself.",
            hidden_text,
        )


def _search(modules: list[MacroModule], pattern: re.Pattern, meaning: str) -> list[Evidence]:
    found: dict[str, Evidence] = {}
    for module in modules:
        code = module.active_code
        for match in pattern.finditer(code):
            text = " ".join(match.group().split())[:80]
            if text.lower() not in found:
                offset = len(module.code[: match.start()].encode("utf-8", "replace"))
                found[text.lower()] = Evidence(f"{meaning}: {text}", offset, module.part)
            if len(found) >= MAX_SHOWN_PER_KIND:
                return list(found.values())
    return list(found.values())
