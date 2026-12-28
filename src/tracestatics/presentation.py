"""Wording and structure shared by the web pages and the printed report."""

from collections import Counter
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

from tracestatics import custody
from tracestatics.findings import NOTE_STANDARD, Analysis, Finding, Indicator, Severity
from tracestatics.identify import MATCH, MISMATCH, Identification
from tracestatics.indicators import EMAIL, URL, defang

if TYPE_CHECKING:
    from tracestatics.workspace import EvidenceItem

NONE = "none"  # Analyzed, and nothing suspicious was found.
UNKNOWN = "unknown"  # Not analyzed.

LEVEL_NAMES = {
    Severity.HIGH: "High",
    Severity.MEDIUM: "Medium",
    Severity.LOW: "Low",
    Severity.INFO: "Info",
    NONE: "No signs found",
    UNKNOWN: "Not analyzed",
}
LEVEL_MEANINGS = {
    Severity.HIGH: "Rarely has an innocent explanation. Examine it before anyone opens the file.",
    Severity.MEDIUM: "Common in attacks, but also has ordinary uses.",
    Severity.LOW: "Weak on its own. It matters mainly alongside other findings.",
    Severity.INFO: "Context only. It never raises the level of a file.",
}
NO_SIGNS = "No suspicious signs were found. That does not prove the file is safe."


def level_of(analysis: Analysis | None) -> str:
    if analysis is None:
        return UNKNOWN
    return analysis.level or NONE


def main_reason(analysis: Analysis | None) -> str:
    if analysis is None or analysis.level is None:
        return ""
    return analysis.findings[0].title  # Findings are sorted, most serious first.


def summary(analyses: list[Analysis | None]) -> str:
    """For example "3 files. 1 is rated high and 1 low. 1 has not been analyzed."."""
    if not analyses:
        return "No files have been added yet."
    counts = Counter(level_of(item) for item in analyses)
    sentences = [_files(len(analyses)) + "."]
    rated = [
        (counts[level], str(level))
        for level in (Severity.HIGH, Severity.MEDIUM, Severity.LOW)
        if counts[level]
    ]
    if rated:
        first, *others = rated
        text = f"{first[0]} {_are(first[0])} rated {first[1]}"
        rest = [f"{number} {name}" for number, name in others]
        if rest:
            text += (", " if len(rest) > 1 else " and ") + " and ".join(rest)
        sentences.append(text + ".")
    if counts[NONE]:
        sentences.append(f"{counts[NONE]} showed no suspicious signs.")
    if counts[UNKNOWN]:
        has = "has" if counts[UNKNOWN] == 1 else "have"
        sentences.append(f"{counts[UNKNOWN]} {has} not been analyzed.")
    return " ".join(sentences)


def _files(number: int) -> str:
    return f"{number} file" if number == 1 else f"{number} files"


def _are(number: int) -> str:
    return "is" if number == 1 else "are"


# --- Signs, links and places ---------------------------------------------------------

OTHER = "other"
OWN_RULES = "own"

KINDS = {
    "runs": "Runs code",
    "downloads": "Downloads",
    "disguise": "Disguise",
    "hidden": "Hidden data",
    "active": "Active content",
    "links": "Risky links",
    "attack": "Attack tools",
    OWN_RULES: "Your rules",
    OTHER: "Other",
}
KINDS_ALWAYS_SHOWN = 7  # The last two rows appear only when something is in them.

CODES = {
    "runs": """macro_attack_pattern macro_runs_automatically macro_starts_programs dde_command
        excel4_auto_run rtf_auto_object pdf_launch pdf_automatic_javascript attached_script
        script_starts_programs pdf_opens_attachment powershell_hidden_window
        starts_with_windows restarts_from_user_folder""",
    "downloads": """link_to_program macro_downloads powershell_download_and_run
        script_downloads_and_runs windows_tool_misuse remote_template remote_object
        remote_content downloads_and_starts_files""",
    "disguise": """double_extension text_direction_control wrong_extension disguised_program
        disguised_script disguised_macro_document program_with_odd_extension
        pdf_disguised_name link_with_disguised_host link_with_encoded_name
        data_before_pdf_header imitates_windows_program renamed_windows_tool
        broken_signature self_signed_program""",
    "hidden": """appended_archive appended_data appended_media appended_program
        program_inside_file program_encoded_as_text encoded_wide_text packed_program
        upx_packed packed_with_known_tool protected_program rewrites_itself
        hides_its_functions incomplete_program code_in_image unreadable_data
        powershell_encoded_command script_hides_its_code macro_hides_text macro_source_missing
        very_hidden_sheet pdf_undeclared_file encrypted_archive encrypted_document
        python_runs_hidden_code locked_program""",
    "active": """macros excel4_macros activex_control attached_file contains_program
        pdf_javascript pdf_rich_media pdf_xfa_form rtf_object equation_object
        live_data_link svg_script""",
    "links": """link_shortener link_to_ip_address link_to_tor network_share pdf_submits_form
        pdf_automatic_link password_sent_to_bare_address""",
    "attack": """macro_machine_code script_carries_machine_code pdf_reader_exploit
        process_injection deletes_backups disables_protection steals_passwords ransom_note
        eicar_test_file process_hollowing reads_saved_passwords
        looks_for_analysis_tools remote_control_shell web_shell asks_for_password
        records_keyboard sends_data_to_chat_service mines_cryptocurrency""",
}
_KIND_OF_CODE = {code: kind for kind, codes in CODES.items() for code in codes.split()}


def kind_of(finding: Finding) -> str:
    if finding.code.startswith("yara.") and not finding.code.startswith("yara.builtin."):
        return OWN_RULES
    return _KIND_OF_CODE.get(finding.code.rpartition(".")[2], OTHER)


def serious_signs(item: "EvidenceItem") -> list[Finding]:
    findings = item.analysis.findings if item.analysis else []
    return [finding for finding in findings if finding.severity != Severity.INFO]


def extension_statement(result: Identification) -> str:
    name = result.extension or "No extension"
    return {
        MATCH: f"{name} matches the content",
        MISMATCH: f"{name} does not match the content",
    }.get(result.extension_status, f"{name}, not judged")


def notable_links(analysis: Analysis) -> list[Indicator]:
    """Leave out the fixed addresses that every Office file contains."""
    return [item for item in analysis.indicators if item.note != NOTE_STANDARD]


def named_hosts(item: "EvidenceItem") -> dict[str, str]:
    """Each host or address the file names, with a form that nobody can click by accident."""
    found: dict[str, str] = {}
    for link in notable_links(item.analysis) if item.analysis else []:
        if link.kind == EMAIL:
            found.setdefault(link.value.lower(), defang(EMAIL, link.value))
            continue
        host = _host_of(link.value) if link.kind == URL else link.value
        if host:
            found.setdefault(host, host.replace(".", "[.]"))
    return found


def _host_of(address: str) -> str:
    try:
        return urlsplit(address).hostname or ""
    except ValueError:
        return ""


def trail(part: str | None) -> list[str]:
    """The path from the file to an inner part, outermost first. Empty is the file itself."""
    return part.split(" > ") if part else []


@dataclass
class Place:
    """A file or a part inside it, with the findings whose evidence is there."""

    name: str
    findings: list[Finding] = field(default_factory=list)
    inside: dict[str, "Place"] = field(default_factory=dict)


def trace(file_name: str, findings: list[Finding]) -> Place:
    """Arrange the findings by where their evidence lies, however deeply it is nested."""
    root = Place(file_name)
    for finding in findings:
        for evidence in finding.evidence:
            place = root
            for name in trail(evidence.part):
                place = place.inside.setdefault(name, Place(name))
            if finding not in place.findings:
                place.findings.append(finding)
    return root


def short_time(timestamp: str | None) -> str:
    return f"{timestamp[:19].replace('T', ' ')} UTC" if timestamp else "Not known"


def describe_entry(entry: custody.CustodyEntry) -> str:
    """One custody log entry in plain words."""
    details = readable_details(entry)

    def value(name: str) -> str:
        return str(details.get(name, "(not recorded)"))

    match entry.action:
        case custody.CASE_CREATED:
            return "Case created"
        case custody.EVIDENCE_RECEIVED:
            return f"Received {value('original_name')}"
        case custody.TYPE_IDENTIFIED:
            return f"Identified as: {value('type')}"
        case custody.TYPE_IDENTIFICATION_FAILED:
            return f"The type could not be identified. {value('reason')}"
        case custody.ANALYSIS_COMPLETED:
            level = value("level")
            return "Analyzed: no signs found" if level == NONE else f"Analyzed: rated {level}"
        case custody.ANALYSIS_FAILED:
            return f"The analysis failed. {value('reason')}"
        case custody.INTEGRITY_VERIFIED:
            return "Integrity checked: everything matches"
        case custody.INTEGRITY_FAILED:
            return "Integrity checked: changes were found"
        case custody.REPORT_CREATED:
            return f"Report {value('report')} created"
    return entry.action


def readable_details(entry: custody.CustodyEntry) -> dict[str, Any]:
    try:
        details = entry.detail_values
    except ValueError:
        return {}  # The entry was damaged. The chain check reports it.
    return details if isinstance(details, dict) else {}
