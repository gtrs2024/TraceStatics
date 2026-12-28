import time

import pytest

from tracestatics.findings import NOTE_PRIVATE, NOTE_STANDARD, FindingCollector
from tracestatics.indicators import MAX_INDICATORS, IndicatorCollector, defang


def scan(data: bytes, part: str | None = None):
    findings = FindingCollector()
    collector = IndicatorCollector(findings)
    collector.scan(data, part)
    return collector, [item.code for item in findings.results()]


def values(data: bytes) -> list[str]:
    return [item.value for item in scan(data)[0].results()]


@pytest.mark.parametrize(
    ("data", "expected"),
    [
        (b"see http://example.com/a?b=1&c=2.", "http://example.com/a?b=1&c=2"),
        (b"(https://example.com/x)", "https://example.com/x"),
        (b"https://en.example.org/wiki/A_(b)", "https://en.example.org/wiki/A_(b)"),
        (b'href="http://example.com/?a=1&amp;b=2"', "http://example.com/?a=1&b=2"),
        (b"\x05http://example.com/a\x00\x01", "http://example.com/a"),
        (b"connect 8.8.8.8 now", "8.8.8.8"),
        (b"mail bob.smith@example.co.uk, now", "bob.smith@example.co.uk"),
    ],
)
def test_finds_indicators(data, expected):
    assert values(data) == [expected]


@pytest.mark.parametrize(
    "data",
    [
        b"http://%s/index",
        b"http://localhost/",
        b"https://$HOST/path",
        b"version 1.2.3.4",
        b'version="8.8.1.0"',
        b"F\x00i\x00l\x00e\x00V\x00e\x00r\x00s\x00i\x00o\x00n\x00\x00\x00\x00\x00"
        b"1\x000\x00.\x001\x00.\x002\x00.\x003\x00",
        b"6.0.0.0",
        b"999.1.1.1",
        b"1.2.3.4.5",
        b"255.255.255.0",
        b"127.0.0.1",
        b"logo@2x.png",
        b"user@host",
    ],
)
def test_ignores_things_that_only_look_like_indicators(data):
    assert values(data) == []


def test_finds_wide_text_at_its_real_position():
    data = b"\x01\x02\x03" + "go to http://example.com/x".encode("utf-16-le") + b"\xff"
    (found,) = scan(data, "inner")[0].results()
    assert found.value == "http://example.com/x"
    assert found.evidence[0].offset == 3 + 2 * 6
    assert found.evidence[0].part == "inner"


def test_repeats_are_merged_and_counted():
    (found,) = scan(b"http://example.com/ " * 7)[0].results()
    assert found.count == 7
    assert len(found.evidence) == 3


def test_notes_explain_harmless_values():
    found = scan(b"http://www.w3.org/2000/svg 192.168.1.5")[0].results()
    assert [item.note for item in found] == [NOTE_STANDARD, NOTE_PRIVATE]


@pytest.mark.parametrize(
    ("url", "code"),
    [
        (b"http://8.8.8.8/x", "link_to_ip_address"),
        (b"http://134744072/x", "link_to_ip_address"),
        (b"http://0x08080808/x", "link_to_ip_address"),
        (b"https://example.com/files/update.EXE?x=1", "link_to_program"),
        (b"https://www.bank.com@example.com/login", "link_with_disguised_host"),
        (b"http://abcdefgh.onion/pay", "link_to_tor"),
        (b"https://xn--pypal-4ve.com/", "link_with_encoded_name"),
        (b"https://bit.ly/abc", "link_shortener"),
    ],
)
def test_suspicious_links_become_findings(url, code):
    assert scan(url)[1] == [code]


@pytest.mark.parametrize(
    "url",
    [
        b"https://example.com/app.js",
        b"http://192.168.0.1/",
        b"https://bit.lyon.fr/",
        b"http://a.com",
        b"http://www.a.commailto:b@a.com",
    ],
)
def test_ordinary_links_are_not_findings(url):
    assert scan(url)[1] == []


def test_the_list_is_capped_and_says_so():
    data = b" ".join(b"http://example.com/%d" % n for n in range(MAX_INDICATORS + 25))
    collector, _ = scan(data)
    assert len(collector.results()) == MAX_INDICATORS
    assert collector.dropped == 25


def test_defanged_links_cannot_be_opened():
    assert defang("url", "https://a.example.com/x.exe") == "hxxps://a[.]example[.]com/x.exe"
    assert defang("ip", "8.8.8.8") == "8[.]8[.]8[.]8"
    assert defang("email", "a@b.com") == "a[@]b.com"


@pytest.mark.parametrize(
    "data",
    [
        b"a" * 3_000_000,
        b"a." * 1_500_000,
        b"1." * 1_500_000,
        b"@" * 3_000_000,
        b"a@" * 1_500_000,
        b"a\x00" * 1_500_000,
        b"http://" * 400_000,
        b"a@a." * 700_000,
    ],
    ids=["letters", "dotted", "digits", "at", "pairs", "wide", "schemes", "emails"],
)
def test_hostile_input_cannot_make_the_search_hang(data):
    started = time.monotonic()
    scan(data)
    assert time.monotonic() - started < 5


def test_links_full_of_brackets_are_read_quickly():
    start = time.perf_counter()
    found = values((b"http://a.example.com/x" + b")" * 1970 + b" ") * 2000)
    assert time.perf_counter() - start < 3
    assert found == ["http://a.example.com/x"]


def test_brackets_that_belong_to_a_link_are_kept():
    assert values(b"(see http://a.example.com/x_(y)).") == ["http://a.example.com/x_(y)"]
