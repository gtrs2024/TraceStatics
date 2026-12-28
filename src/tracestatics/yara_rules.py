"""Load YARA rules and turn their matches into findings.

The built-in rules describe techniques, not named malware families. Investigators can
add their own rule files, including published ones, to the rules folder of the data
directory.
"""

import hashlib
from dataclasses import dataclass
from pathlib import Path

import yara_x

from tracestatics.findings import Evidence, FindingCollector, Severity

BUILT_IN_RULES = Path(__file__).with_name("rules")
RULE_SUFFIXES = frozenset({".yar", ".yara"})
MAX_MATCHES_PER_PATTERN = 3
SNIPPET_BYTES = 120


class RuleError(Exception):
    """A rule file could not be used."""


@dataclass(frozen=True)
class RuleSet:
    rules: yara_x.Rules
    count: int
    sha256: str  # Identifies exactly which rules produced a result.


def load_rules(extra_folder: Path | None = None) -> RuleSet:
    compiler = yara_x.Compiler()
    compiler.enable_includes(False)  # A downloaded rule must not pull in other files.
    digest = hashlib.sha256()
    for prefix, folder in (("builtin", BUILT_IN_RULES), ("added", extra_folder)):
        if folder is None or not folder.is_dir():
            continue
        for path in sorted(folder.iterdir()):
            if path.suffix.lower() not in RULE_SUFFIXES or not path.is_file():
                continue
            try:
                source = path.read_text(encoding="utf-8")
                compiler.new_namespace(f"{prefix}.{path.stem}")
                compiler.add_source(source, origin=path.name)
            except (OSError, UnicodeDecodeError, yara_x.CompileError) as error:
                raise RuleError(f"Rule file {path.name} cannot be used: {error}") from error
            digest.update(f"{prefix}/{path.name}\0{len(source)}\0{source}".encode())
    rules = compiler.build()
    return RuleSet(rules, sum(1 for _ in rules), digest.hexdigest())


class RuleScanner:
    def __init__(self, rule_set: RuleSet, findings: FindingCollector) -> None:
        self._scanner = yara_x.Scanner(rule_set.rules)
        self._scanner.max_matches_per_pattern(MAX_MATCHES_PER_PATTERN)
        self._findings = findings

    def scan(self, data: bytes, part: str | None) -> None:
        for rule in self._scanner.scan(data).matching_rules:
            meta = dict(rule.metadata)
            evidence = [
                Evidence(
                    f"{pattern.identifier}: {_snippet(data, match.offset, match.length)}",
                    match.offset,
                    part,
                )
                for pattern in rule.patterns
                for match in pattern.matches
            ]
            self._findings.add(
                f"yara.{rule.namespace}.{rule.identifier}",
                str(meta.get("title", rule.identifier)),
                _severity(meta.get("severity")),
                str(meta.get("why", meta.get("description", "It matched an added YARA rule."))),
                evidence or [Evidence("The rule's condition is true for this part", None, part)],
            )


def _severity(value: object) -> Severity:
    """Published rules often have no severity, or use another scale."""
    try:
        return Severity(str(value).lower())
    except ValueError:
        return Severity.MEDIUM


def _snippet(data: bytes, offset: int, length: int) -> str:
    matched = data[offset : offset + min(length, SNIPPET_BYTES)]
    if len(matched) >= 4 and matched[1::2].count(0) == len(matched) // 2:
        matched = matched[::2]  # UTF-16 text.
    if sum(32 <= byte < 127 for byte in matched) >= 0.9 * len(matched):
        text = "".join(chr(byte) if 32 <= byte < 127 else " " for byte in matched)
    else:
        text = matched[:24].hex(" ").upper()
    return text + ("…" if length > SNIPPET_BYTES else "")
