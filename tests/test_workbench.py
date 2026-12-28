import re
from collections import Counter
from dataclasses import replace
from pathlib import Path

import pytest

import tracestatics
from tracestatics import hexview, presentation, samples
from tracestatics.findings import Analysis, Evidence, Finding, Indicator, Severity
from tracestatics.hexview import byte_view
from tracestatics.identify import Identification
from tracestatics.indicators import URL
from tracestatics.web import workbench
from tracestatics.web.workbench import View, connections, select, sign_map
from tracestatics.workspace import EvidenceItem

SOURCE = Path(tracestatics.__file__).parent
CASE = "/cases/TS-2026-0001"


def sign(code="macros", level="medium", *evidence):
    return Finding(code, f"Title of {code}", Severity(level), "Why", list(evidence), 1)


def link(address):
    return Indicator(URL, address, "", [Evidence(address, 0)], 1)


def make(number, name="a.txt", *findings, links=(), category="text", size=10, analyzed=True):
    analysis = Analysis(list(findings), list(links), 1.0, 1, 18, "0" * 64) if analyzed else None
    kind = Identification("x", f"Type of {category}", category, [], "", "matches")
    hashes = {"md5": f"{number:032x}", "sha1": f"{number:040x}", "sha256": f"{number:064x}"}
    return EvidenceItem(
        id=number, case_id=1, label=f"E{number:03}", original_name=name, original_path=None,
        source_modified_at=None, source_created_at=None, received_at="2026-01-01T00:00:00Z",
        size_bytes=size, identification=kind, analysis=analysis, **hashes,
    )  # fmt: skip


def labels(items):
    return " ".join(item.label for item in items)


# --- Kinds of sign ----------------------------------------------------------------------


def test_every_finding_has_a_kind():
    """A new check or rule must be given a row in the sign map, or be listed here."""
    code = "\n".join(path.read_text() for path in SOURCE.glob("*.py"))
    rules = "\n".join(path.read_text() for path in (SOURCE / "rules").glob("*.yar"))
    used = set(re.findall(r'\badd\(\s*"([a-z0-9_]+)"', code))
    used |= set(re.findall(r"^rule (\w+)", rules, re.MULTILINE))
    assert len(used) > 50
    other = {name for name in used if presentation.kind_of(sign(name)) == presentation.OTHER}
    only_information = {
        "ai_generated_image", "data_after_program", "image_edited", "photo_location",
        "program_functions", "program_layout",
    }  # fmt: skip
    assert other == {"damaged_pdf", "decompression_bomb"} | only_information


def test_no_kind_lists_a_finding_that_does_not_exist():
    text = "\n".join(path.read_text() for path in [*SOURCE.glob("*.py"), *SOURCE.rglob("*.yar")])
    listed = [code for codes in presentation.CODES.values() for code in codes.split()]
    assert [code for code, times in Counter(listed).items() if times > 1] == []
    assert [code for code in listed if not re.search(rf'"{code}"|rule {code}\b', text)] == []


def test_kind_of_yara_rules():
    assert presentation.kind_of(sign("yara.builtin.behaviour.deletes_backups")) == "attack"
    assert presentation.kind_of(sign("yara.mine.deletes_backups")) == presentation.OWN_RULES
    assert presentation.kind_of(sign("never_heard_of")) == presentation.OTHER


# --- Address, filter and order ----------------------------------------------------------


def test_the_address_holds_the_state():
    view = View(CASE, q="level:high a&b", open="E002", at=32)
    assert view.to() == f"{CASE}?q=level%3Ahigh+a%26b&at=32&open=E002"
    assert view.to(q="", at=0, open="") == f"{CASE}?open="  # Closed on purpose.
    assert view.to(q="", at=0, open=None) == CASE


def test_a_second_click_on_a_column_reverses_it():
    assert View(CASE).sorted_by("name") == f"{CASE}?sort=name"
    assert View(CASE, sort="name").sorted_by("name") == f"{CASE}?sort=-name"
    assert View(CASE, sort="-name").sorted_by("name") == f"{CASE}?sort=name"
    # The list starts ordered by level, so the first click there must already reverse it.
    assert View(CASE).sorted_by("level") == f"{CASE}?sort=-level"


FILES = [
    make(1, "Invoice.docm", sign("macro_downloads", "high"), category="document", size=30),
    make(2, "notes.txt", links=[link("http://evil.example/a")], size=10),
    make(3, "photo.jpg", sign("appended_data", "low"), category="image", size=20),
    make(4, "later.pdf", category="document", size=40, analyzed=False),
]


@pytest.mark.parametrize(
    ("query", "expected"),
    [
        ("", "E001 E003 E002 E004"),
        ("level:high", "E001"),
        ("LEVEL:None", "E002"),
        ("level:unknown", "E004"),
        ("type:document", "E001 E004"),
        ("type:document level:high", "E001"),
        ("sign:hidden", "E003"),
        ("sign:nothing", ""),
        ("link:evil", "E002"),
        ("hash:" + "0" * 63 + "3", "E003"),
        ("0" * 63 + "4", "E004"),
        ("invoice", "E001"),
        ("e003", "E003"),
        ("title of macro_downloads", "E001"),
        ("level:", ""),
        ("unknown:word", ""),
    ],
)
def test_filter(query, expected):
    assert labels(select(FILES, query, "")) == expected


@pytest.mark.parametrize(
    ("order", "expected"),
    [
        ("level", "E001 E003 E002 E004"),
        ("-level", "E004 E002 E003 E001"),
        ("name", "E001 E004 E002 E003"),
        ("size", "E002 E003 E001 E004"),
        ("-size", "E004 E001 E003 E002"),
        ("item", "E001 E002 E003 E004"),
        ("nonsense", "E001 E003 E002 E004"),
    ],
)
def test_order(order, expected):
    assert labels(select(FILES, "", order)) == expected


# --- Sign map ---------------------------------------------------------------------------


def test_sign_map():
    chart = sign_map(FILES)
    cells = {kind: [cell.level for cell in row] for kind, _, row in chart.rows}
    assert cells["downloads"] == ["high", "none", "none", "none"]
    assert cells["hidden"] == ["none", "none", "low", "none"]
    assert "own" not in cells  # Only shown when one of your rules matched.
    assert chart.headline == "Most common: downloads, in 1 of 4 files"


def test_sign_map_leaves_information_out_and_adds_rows_when_needed():
    items = [make(1, "a", sign("macros", "info"), sign("yara.mine.x", "low"))]
    chart = sign_map(items)
    levels = {kind: row[0].level for kind, _, row in chart.rows}
    assert levels["active"] == "none"
    assert levels["own"] == "low"
    assert chart.headline == "Most common: your rules, in 1 of 1 file"
    assert sign_map([make(1)]).headline == ""


def test_large_case_shows_the_most_serious_files_and_says_so():
    items = [make(number) for number in range(1, 101)]
    items[89] = make(90, "bad", sign("macros", "high"))
    chart = sign_map(items)
    assert len(chart.items) == workbench.MAX_COLUMNS
    assert chart.left_out == 40
    assert "E090" in labels(chart.items)
    assert labels(chart.items) == " ".join(sorted(labels(chart.items).split()))
    assert chart.headline.endswith("in 1 of 100 files")  # Counted over every file.


# --- Connections ------------------------------------------------------------------------


def nodes_of(graph, kind):
    return [node for node in graph.nodes if node.kind == kind]


def test_connections_show_parts_addresses_and_files_that_share_them():
    inner = sign("macro_downloads", "high", Evidence("x", 0, "word/vbaProject.bin > macro M"))
    bad = "http://198.51.100.7/a.exe"
    item = make(1, "a.docm", inner, links=[link(bad), link("http://only.example/")])
    sharing = make(2, "b.txt", sign("macros", "low"), links=[link("http://198.51.100.7/other")])
    graph = connections(item, [item, sharing, make(3)], CASE)

    assert [heading for _, heading in graph.headings] == [
        "Inside it", "This file", "Mentions", "Also in",
    ]  # fmt: skip
    (part,) = nodes_of(graph, "part")
    assert part.href == "#macro_downloads"
    first, second = nodes_of(graph, "address")
    assert first.full_name == "198[.]51[.]100[.]7"  # The shared one comes first.
    assert second.full_name == "only[.]example"
    assert first.href == f"{CASE}?q=link%3A198.51.100.7"
    (other,) = nodes_of(graph, "other")
    assert (other.full_name, other.level) == ("E002 b.txt", "low")
    assert len(graph.edges) == 4
    assert graph.left_out == 0


def test_nothing_to_connect():
    assert connections(make(1), [make(1)], CASE) is None
    waiting = make(1, analyzed=False)
    assert connections(waiting, [waiting], CASE) is None


def test_crowded_connections_are_cut_and_counted():
    item = make(1, links=[link(f"http://host{number}.example/") for number in range(9)])
    graph = connections(item, [item], CASE)
    assert len(nodes_of(graph, "address")) == 4
    assert graph.left_out == 5
    assert all(0 <= node.x <= graph.width and 0 <= node.y <= graph.height for node in graph.nodes)


def test_malformed_link_does_not_break_the_drawing():
    item = make(1, links=[link("http://[broken/"), link("http://good.example/")])
    graph = connections(item, [item], CASE)
    assert [node.full_name for node in nodes_of(graph, "address")] == ["good[.]example"]


# --- Bytes ------------------------------------------------------------------------------


def marked(view):
    return [(run.style, run.hex) for _, runs in view.rows for run in runs if "mark" in run.style]


def with_signature(item, *evidence):
    return replace(item, identification=replace(item.identification, basis=list(evidence)))


def test_byte_rows():
    data = bytes(range(20))
    view = byte_view(make(1, size=20), data, 0)
    assert [address for address, _ in view.rows] == ["000000", "000010"]
    shown = " ".join(run.hex for _, runs in view.rows for run in runs)
    assert bytes.fromhex(shown) == data
    assert view.rows[0][1][0].style == "zero"


def test_signature_and_evidence_are_marked_with_their_full_length():
    data = b"MZ\x90\x00 vssadmin delete shadows"
    found = sign("deletes_backups", "high", Evidence("$a: vssadmin delete shadows", 5))
    item = with_signature(make(1, "a", found), Evidence("DOS header signature: 4D 5A (MZ)", 0))
    view = byte_view(item, data, 0)
    assert marked(view)[0] == ("mark mark-signature", "4d 5a")
    text = "".join(
        run.text
        for _, runs in view.rows
        for run in runs
        if "high" in run.style and "mark" in run.style
    )
    assert text == "vssadmin delete shadows"
    assert [(mark.offset, mark.level) for mark in view.marks] == [(0, "signature"), (5, "high")]


def test_evidence_inside_another_part_is_not_marked():
    found = sign("macros", "high", Evidence("x: ab", 0, "macro M"))
    assert byte_view(make(1, "a", found), b"abcd", 0).marks == []


def test_the_most_serious_mark_wins():
    found = [sign("a", "high", Evidence("x: ab", 0)), sign("b", "low", Evidence("y: abcd", 0))]
    view = byte_view(make(1, "a", *found), b"abcd", 0)
    assert marked(view) == [("mark mark-high", "61 62"), ("mark mark-low", "63 64")]
    assert [mark.level for mark in view.marks] == ["high"]


@pytest.mark.parametrize(
    ("at", "size", "start"),
    [
        (0, 0, 0),
        (0, 5, 0),
        (17, 100, 16),
        (99, 100, 96),
        (100, 100, 96),
        (10**12, 100, 96),
        (-5, 9, 0),
    ],
)
def test_window_stays_inside_the_file(at, size, start):
    assert hexview.window_start(at, size) == start


def test_paging():
    size = hexview.BYTES_SHOWN * 2 + 1
    item = make(1, size=size)
    first = byte_view(item, bytes(hexview.BYTES_SHOWN), 0)
    assert (first.previous, first.following) == (None, hexview.BYTES_SHOWN)
    last = byte_view(item, bytes(1), size - 1)
    assert (last.previous, last.following) == (hexview.BYTES_SHOWN, None)
    assert hexview.window_before(100) == 64
    assert hexview.window_before(3) == 0


def test_empty_file():
    view = byte_view(make(1, size=0), b"", 0)
    assert (view.rows, view.previous, view.following) == ([], None, None)


def test_marks_of_a_real_file(workspace, make_file):
    case = workspace.create_case("Case", "Ann").number
    data = samples.pe() + b" vssadmin delete shadows /all"
    workspace.add_evidence(case, make_file("a.exe", data))
    item = workspace.analyze_evidence(case, "E001")
    view = byte_view(item, workspace.read_bytes(case, "E001", 0, 192), 0)
    levels = {mark.offset: mark.level for mark in view.marks}
    assert levels[0] == "signature"
    assert levels[data.index(b"vssadmin")] == "high"
