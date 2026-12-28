"""Run every common check on a file and collect the findings.

This module parses untrusted data, so it only ever runs inside the isolated worker.
"""

from pathlib import Path

from tracestatics import hidden
from tracestatics.context import Results
from tracestatics.filetypes import (
    ARCHIVE,
    EXECUTABLE,
    OTHER,
    RUNNABLE_EXTENSIONS,
    SCRIPT,
    TEXT_CATEGORIES,
    types_claimed_by,
)
from tracestatics.findings import Analysis, Evidence, FindingCollector, Severity
from tracestatics.identify import (
    Detection,
    Observation,
    compare_extension,
    detect_bytes,
    extension_of,
    name_observations,
)
from tracestatics.indicators import IndicatorCollector
from tracestatics.programs import PACKED
from tracestatics.unpack import (
    APPENDED,
    ATTACHED,
    ENTRY,
    PROGRAM_TYPES,
    Part,
    Unpacker,
    judged_name,
)
from tracestatics.yara_rules import RuleScanner, RuleSet

HIGH_ENTROPY_PROGRAM = 7.2
HIGH_ENTROPY_UNKNOWN = 7.5
MIN_ENTROPY_BYTES = 2048

_MACRO_TYPES = frozenset({"docm", "dotm", "xlsm", "xltm", "xlam", "pptm", "ppsm", "potm"})


def analyze_file(path: Path, original_name: str, rule_set: RuleSet) -> Analysis:
    data = path.read_bytes()
    findings = FindingCollector()
    indicators = IndicatorCollector(findings)
    scanner = RuleScanner(rule_set, findings)
    results = Results(findings, indicators)
    unpacker = Unpacker(results)

    detection = detect_bytes(data, original_name)
    _judge_names(findings, detection, original_name, None)
    measured = hidden.entropy(data)
    _judge_entropy(findings, detection, data, measured)

    examined = 0
    for part in unpacker.walk(data, detection, original_name):
        examined += 1
        _judge_part(findings, part)
        if part.origin == APPENDED:
            continue  # Already searched as the tail of the part it came from.
        indicators.scan(part.data, part.name)
        scanner.scan(part.data, part.name)

    limits = unpacker.limits
    if indicators.dropped:
        limits.append(f"{indicators.dropped} more links or addresses were left out of the list.")
    return Analysis(
        findings=findings.results(),
        indicators=indicators.results(),
        entropy=measured,
        parts_examined=examined,
        rule_count=rule_set.count,
        rules_sha256=rule_set.sha256,
        limits=limits,
        metadata=results.metadata,
    )


# --- Names and types --------------------------------------------------------------------


def _judge_names(
    findings: FindingCollector, detection: Detection, name: str, part: str | None
) -> None:
    _, mismatch = compare_extension(detection, extension_of(name))
    for observation in (*detection.observations, *mismatch, *name_observations(name)):
        evidence = [Evidence(item.detail, item.offset, part) for item in observation.evidence]
        if observation.code == "extension_mismatch":
            findings.add(*_judge_mismatch(detection, name, observation), evidence)
        elif observation.code in ("double_extension", "text_direction_control"):
            findings.add(*judged_name(observation.code), evidence)
        elif observation.code == "data_before_pdf_header":
            findings.add(
                observation.code,
                "Data placed before the start of a PDF",
                Severity.MEDIUM,
                "PDF readers skip it, but scanners may take the file for something else. A few "
                "faulty programs also produce such files.",
                evidence,
            )
        else:
            findings.add(
                observation.code,
                "Damaged or deliberately broken file",
                Severity.LOW,
                f"{observation.message} Usually this is an incomplete download, but some malware "
                "breaks its own structure to confuse analysis tools.",
                evidence,
            )


def _judge_mismatch(
    detection: Detection, name: str, observation: Observation
) -> tuple[str, str, Severity, str]:
    detected = detection.file_type
    claimed = types_claimed_by(extension_of(name))
    if detected.category == EXECUTABLE and claimed:
        return (
            "disguised_program",
            "Program disguised as another kind of file",
            Severity.HIGH,
            f"{observation.message} The name invites people to open it as something harmless.",
        )
    if detected.category == EXECUTABLE:
        return (
            "program_with_odd_extension",
            "Program with an unusual extension",
            Severity.MEDIUM,
            f"{observation.message} Malware is often renamed to pass filters and started by "
            "another program. Some software does this for its own components.",
        )
    if detected.type_id in _MACRO_TYPES:
        return (
            "disguised_macro_document",
            "Macro document named as an ordinary one",
            Severity.MEDIUM,
            f"{observation.message} The normal name hides that the document can hold macros.",
        )
    if detected.category == SCRIPT or (
        detected.type_id == "html" and any(i.category not in TEXT_CATEGORIES for i in claimed)
    ):
        return (
            "disguised_script",
            "Web page or script named as another kind of file",
            Severity.MEDIUM,
            f"{observation.message} It can run script code when opened. Some websites also export "
            "tables this way.",
        )
    return (
        "wrong_extension",
        "Name does not match the content",
        Severity.LOW,
        f"{observation.message} Often this is only a renamed or badly saved file.",
    )


# --- Programs in the wrong place, and unreadable content --------------------------------


def _judge_part(findings: FindingCollector, part: Part) -> None:
    kind = part.detection.file_type
    if part.origin == ENTRY:
        holder = part.holders[0].file_type
        if holder.category == ARCHIVE and holder.type_id not in ("jar", "apk"):
            _judge_names(findings, part.detection, part.label.rsplit("/", 1)[-1], part.name)
        if kind.type_id in PROGRAM_TYPES:
            where = Evidence(f"Entry is: {kind.label}", part=part.name)
            _report_program(findings, part.carrier, where)
    if part.origin == ATTACHED:
        _judge_attachment(findings, part)
    if part.origin != APPENDED:
        for offset in hidden.embedded_programs(part.data):
            where = Evidence("Complete Windows program header (MZ and PE)", offset, part.name)
            _report_program(findings, part.detection, where)
    if kind.type_id == "ooxml_encrypted":
        findings.add(
            "encrypted_document",
            "Password-protected document",
            Severity.LOW,
            "The content cannot be examined without the password. Attackers use this to get past "
            "scanners, and give the password in the message.",
            [Evidence("Contains an EncryptedPackage stream", part=part.name)],
        )


def _judge_attachment(findings: FindingCollector, part: Part) -> None:
    kind = part.detection.file_type
    if part.label:
        _judge_names(findings, part.detection, part.label, part.name)
    if kind.type_id in PROGRAM_TYPES:
        _report_program(
            findings, part.carrier, Evidence(f"Attached file is: {kind.label}", part=part.name)
        )
    elif extension_of(part.label) in RUNNABLE_EXTENSIONS:
        findings.add(
            "attached_script",
            "Attached file that Windows would run",
            Severity.HIGH,
            "Double-clicking it inside the document starts it like a program. Documents have "
            "almost no reason to carry one.",
            [Evidence(f"Attached file: {part.label}", part=part.name)],
        )


def _report_program(findings: FindingCollector, holder: Detection, evidence: Evidence) -> None:
    category = holder.file_type.category
    if category in (ARCHIVE, EXECUTABLE):
        findings.add(
            "contains_program",
            "Contains another program",
            Severity.LOW,
            "Normal for installers and archives, but malware also carries its real program inside "
            "another one.",
            [evidence],
        )
        return
    findings.add(
        "program_inside_file",
        "Program hidden inside a file that should not contain one",
        Severity.MEDIUM if category == OTHER else Severity.HIGH,
        f"The file is: {holder.file_type.label}. Such files do not normally carry programs.",
        [evidence],
    )


def _judge_entropy(
    findings: FindingCollector, detection: Detection, data: bytes, measured: float
) -> None:
    kind = detection.file_type
    if len(data) < MIN_ENTROPY_BYTES:
        return
    if kind.type_id in ("pe_exe", "pe_dll") and measured >= HIGH_ENTROPY_PROGRAM:
        # A signature looks random and can outweigh a small program, so leave it out.
        measured = hidden.entropy(data[: hidden.pe_signature_start(data)])
    evidence = [Evidence(f"Entropy is {measured:.2f} out of 8 bits per byte")]
    if kind.category == EXECUTABLE and measured >= HIGH_ENTROPY_PROGRAM:
        findings.add(*PACKED, evidence)
    elif kind.type_id == "unknown" and measured >= HIGH_ENTROPY_UNKNOWN:
        findings.add(
            "unreadable_data",
            "Unknown data that looks encrypted",
            Severity.LOW,
            "The content has no recognisable format and is as random as encrypted data. It may "
            "also be a compressed format that TraceStatics does not know.",
            evidence,
        )
