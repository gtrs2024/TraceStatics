"""Find links, IP addresses and email addresses in raw data.

Text is searched both as plain bytes and as UTF-16, which Windows programs use.
"""

import bisect
import ipaddress
import re
from collections.abc import Iterator
from dataclasses import dataclass
from urllib.parse import urlsplit

from tracestatics.findings import (
    NOTE_PRIVATE,
    NOTE_STANDARD,
    Evidence,
    FindingCollector,
    Indicator,
    Severity,
)

MAX_INDICATORS = 500
MAX_OFFSETS = 3

URL = "url"
IP_ADDRESS = "ip"
EMAIL = "email"

# Repeats are possessive ("+" after the count) or bounded, so hostile input cannot make
# these expressions run for a long time.
_URL = re.compile(
    rb"(?i)(?:https?|ftp)://[\x21\x23-\x26\x28-\x3b\x3d\x3f-\x5b\x5d\x5f\x61-\x7a\x7e]{4,2000}+"
)
_IPV4 = re.compile(rb"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?!\.?\d|\w)")
_EMAIL = re.compile(
    rb"(?<![\w.%+-])[A-Za-z0-9][\w.%+-]{1,63}+@(?:[A-Za-z0-9-]{1,63}\.){1,8}[A-Za-z]{2,24}(?![\w-])"
)
_WIDE_TEXT = re.compile(rb"(?:[\x20-\x7e]\x00){6,}+")
_VERSION_BEFORE = re.compile(rb"(?i)(?:ver(?:sion)?[\W_]{0,12}|\bv)$")
_HOST_NAME = re.compile(r"(?:[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?\.)+(?:[a-z]{2,24}|xn--[a-z0-9-]+)")

# "logo@2x.png" looks like an email address but is an image name.
_FILE_ENDINGS = frozenset({"png", "jpg", "jpeg", "gif", "svg", "webp", "pdf", "heic", "car"})

# Hosts that file formats name as identifiers. Nothing connects to them.
_STANDARD_HOSTS = frozenset(
    """schemas.openxmlformats.org schemas.microsoft.com schemas.xmlsoap.org www.w3.org purl.org
    ns.adobe.com iptc.org cipa.jp www.cipa.jp docs.oasis-open.org openoffice.org relaxng.org
    www.aiim.org sodipodi.sourceforge.net www.inkscape.org""".split()
)

_PROGRAM_ENDINGS = (
    ".exe .scr .pif .msi .dll .cpl .ps1 .bat .cmd .vbs .vbe .jse .wsf .hta .lnk .jar".split()
)

_SHORTENERS = frozenset(
    """bit.ly tinyurl.com t.co goo.gl is.gd ow.ly cutt.ly rb.gy shorturl.at rebrand.ly
    tiny.cc v.gd""".split()
)

_PRIVATE_NETWORKS = [
    ipaddress.ip_network(network) for network in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
]


@dataclass(frozen=True)
class _Host:
    name: str
    address: ipaddress.IPv4Address | ipaddress.IPv6Address | None
    written_as_number: bool = False


class IndicatorCollector:
    """Gathers indicators from every part of a file and records suspicious links."""

    def __init__(self, findings: FindingCollector) -> None:
        self._findings = findings
        self._found: dict[tuple[str, str], Indicator] = {}
        self.dropped = 0

    def scan(self, data: bytes, part: str | None) -> None:
        self._scan_text(data, part, lambda offset: offset)
        wide, position = _wide_text(data)
        if wide:
            self._scan_text(wide, part, position)

    def add_link(self, url: str, place: str) -> None:
        """Add a link read from a document's structure, unless the text search found it."""
        url = url.strip()[:2000]
        if (URL, url) not in self._found and _URL.fullmatch(url.encode("ascii", "replace")):
            self._add_url(url, Evidence(url[:200], None, place))

    def results(self) -> list[Indicator]:
        order = {URL: 0, IP_ADDRESS: 1, EMAIL: 2}
        return sorted(self._found.values(), key=lambda item: (order[item.kind], item.value))

    def _scan_text(self, text: bytes, part: str | None, position) -> None:
        link_spans = []
        for match in _URL.finditer(text):
            link_spans.append(match.span())
            url = _clean_url(match.group())
            evidence = Evidence(url[:200], position(match.start()), part)
            self._add_url(url, evidence)

        for match in _outside(_IPV4.finditer(text), link_spans):
            before = text[max(0, match.start() - 24) : match.start()]
            if _VERSION_BEFORE.search(before.rstrip(b"\n")):
                continue
            value = match.group().decode()
            note = _address_note(value)
            if note is not None:
                self._add(IP_ADDRESS, value, note, Evidence(value, position(match.start()), part))

        for match in _outside(_EMAIL.finditer(text), link_spans):
            value = match.group().decode()
            if value.rsplit(".", 1)[1].lower() not in _FILE_ENDINGS:
                self._add(EMAIL, value, "", Evidence(value, position(match.start()), part))

    def _add(self, kind: str, value: str, note: str, evidence: Evidence) -> None:
        known = self._found.get((kind, value))
        if known:
            kept = known.evidence
            if len(kept) < MAX_OFFSETS:
                kept = [*kept, evidence]
            self._found[kind, value] = Indicator(kind, value, note, kept, known.count + 1)
        elif len(self._found) < MAX_INDICATORS:
            self._found[kind, value] = Indicator(kind, value, note, [evidence], 1)
        else:
            self.dropped += 1

    def _add_url(self, url: str, evidence: Evidence) -> None:
        try:
            parts = urlsplit(url)
            host = _read_host(parts.hostname or "")
        except ValueError:
            return
        if host is None:
            return
        self._add(URL, url, NOTE_STANDARD if host.name in _STANDARD_HOSTS else "", evidence)

        def report(code: str, title: str, severity: Severity, why: str) -> None:
            self._findings.add(code, title, severity, why, [evidence])

        if host.address and (host.address.is_global or host.written_as_number):
            report(
                "link_to_ip_address",
                "Link to a bare IP address",
                Severity.MEDIUM,
                "Ordinary websites use names. Malware often uses a bare address to avoid "
                "registering one, or writes it as a single number to hide it.",
            )
        if parts.path.lower().endswith(tuple(_PROGRAM_ENDINGS)):
            report(
                "link_to_program",
                "Link that downloads a program or script",
                Severity.MEDIUM,
                "Many attacks start with a harmless-looking file that fetches the real program. "
                "Software documentation and updaters contain such links too.",
            )
        username = parts.username or ""
        # "mailto" here means two neighbouring addresses ran together, as in font files.
        if "." in username and "mailto" not in username:
            report(
                "link_with_disguised_host",
                "Link that hides where it goes",
                Severity.MEDIUM,
                "Everything before the @ is ignored by the browser. It is there to look like the "
                f"destination, but this link really goes to {host.name}.",
            )
        if host.name.endswith(".onion"):
            report(
                "link_to_tor",
                "Link to a hidden Tor site",
                Severity.MEDIUM,
                "Ransom payment pages and malware control servers are often hidden on Tor. "
                "Some legitimate privacy services use it as well.",
            )
        if "xn--" in host.name:
            report(
                "link_with_encoded_name",
                "Link whose name uses special characters",
                Severity.LOW,
                "Names starting with xn-- can display letters that imitate a well-known site. "
                "They are also normal for non-English site names.",
            )
        if host.name in _SHORTENERS:
            report(
                "link_shortener",
                "Shortened link",
                Severity.LOW,
                "A shortened link hides its real destination until it is opened.",
            )


def defang(kind: str, value: str) -> str:
    """Rewrite an indicator so it cannot be clicked or opened by accident."""
    if kind == IP_ADDRESS:
        return value.replace(".", "[.]")
    if kind == EMAIL:
        return value.replace("@", "[@]")
    scheme, separator, rest = value.partition("://")
    host, slash, path = rest.partition("/")
    return defang_schemes(f"{scheme}{separator}") + host.replace(".", "[.]") + slash + path


def defang_schemes(text: str) -> str:
    return re.sub(r"(?i)\bhttp(s?)://", r"hxxp\1://", text)


def _outside(matches: Iterator[re.Match], spans: list[tuple[int, int]]) -> Iterator[re.Match]:
    """Skip matches that lie inside a link that was already reported."""
    starts = [start for start, _ in spans]
    for match in matches:
        index = bisect.bisect_right(starts, match.start()) - 1
        if index < 0 or match.start() >= spans[index][1]:
            yield match


def _wide_text(data: bytes):
    """Collect UTF-16 text as plain bytes, with a way back to the original offsets."""
    starts, origins, pieces, length = [], [], [], 0
    for match in _WIDE_TEXT.finditer(data):
        starts.append(length)
        origins.append(match.start())
        piece = match.group()[::2] + b"\n"
        pieces.append(piece)
        length += len(piece)

    def position(offset: int) -> int:
        index = bisect.bisect_right(starts, offset) - 1
        return origins[index] + 2 * (offset - starts[index])

    return b"".join(pieces), position


def _clean_url(raw: bytes) -> str:
    url = raw.decode("ascii").replace("&amp;", "&").rstrip(".,;:!?*")
    for opening, closing in ("()", "[]"):
        extra = url.count(closing) - url.count(opening)
        while extra > 0 and url.endswith(closing):
            url = url[:-1].rstrip(".,;:!?*")
            extra -= 1
    return url


def _read_host(name: str) -> _Host | None:
    """Return None for things that only look like links, such as "http://%s/"."""
    name = name.lower().rstrip(".")
    if re.fullmatch(r"\d{8,10}|0x[0-9a-f]{8}", name):
        number = int(name, 0)
        if number > 0xFFFFFFFF:
            return None
        return _Host(name, ipaddress.IPv4Address(number), written_as_number=True)
    try:
        return _Host(name, ipaddress.ip_address(name))
    except ValueError:
        return _Host(name, None) if _HOST_NAME.fullmatch(name) else None


def _address_note(value: str) -> str | None:
    """Return None for values that are not useful addresses, such as 0.0.0.0 or 255.255.0.0."""
    try:
        address = ipaddress.IPv4Address(value)
    except ValueError:
        return None
    if any(address in network for network in _PRIVATE_NETWORKS):
        return NOTE_PRIVATE
    # Addresses ending in .0.0.0 are nearly always version numbers such as 6.0.0.0.
    if not address.is_global or address.is_multicast or value.endswith(".0.0.0"):
        return None
    return ""
