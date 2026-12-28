import csv
import ipaddress
import re
from collections import Counter

import pytest

from tracestatics import evaluate, samples
from tracestatics.evaluate import CLEAN, NOT_ANALYZED, Outcome, Rate
from tracestatics.imitations import EXAM, LOOKALIKE, PRACTICE, imitations

EVERY_SET = (PRACTICE, EXAM, LOOKALIKE)


def outcome(level: str, name: str = "a", kind: str = "text") -> Outcome:
    return Outcome(CLEAN, name, "0" * 64, kind, level, ())


# --- Counting ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("count", "total", "low", "high"),
    [(10, 10, 0.722, 1.0), (0, 10, 0.0, 0.278), (50, 100, 0.404, 0.596), (0, 0, 0.0, 1.0)],
)
def test_interval_matches_published_values(count, total, low, high):
    assert Rate(count, total).interval == pytest.approx((low, high), abs=0.001)


def test_only_medium_and_high_count_as_flagged():
    levels = ["high", "medium", "low", "none", NOT_ANALYZED]
    assert evaluate.flagged(map(outcome, levels)) == Rate(2, 5)


def test_ratings_are_counted_for_each_kind():
    outcomes = [outcome("low"), outcome("low"), outcome("high", kind="image")]
    assert list(evaluate.by_kind(outcomes)) == [
        ("image", Counter(high=1)),
        ("text", Counter(low=2)),
    ]


def test_files_come_from_a_folder_or_a_list(tmp_path):
    folder = tmp_path / "files" / "deep"
    folder.mkdir(parents=True)
    file = folder / "a.txt"
    file.write_text("hello")
    listing = tmp_path / "list.txt"
    listing.write_text(f"{file}\n\n")
    assert evaluate.files_in(tmp_path / "files") == evaluate.files_in(listing) == [file]
    with pytest.raises(evaluate.TraceStaticsError, match="no folder or list"):
        evaluate.files_in(tmp_path / "missing")


def test_copies_links_and_empty_files_are_left_out(tmp_path, settings):
    first, copy, empty, link = (tmp_path / name for name in ("a.txt", "b.txt", "c.txt", "d.txt"))
    first.write_bytes(b"hello")
    copy.write_bytes(b"hello")
    empty.touch()
    link.symlink_to(first)
    steps = []
    result = evaluate.evaluate(
        CLEAN, [first, copy, empty, link], settings, progress=lambda: steps.append(1)
    )
    assert [(item.name, item.kind, item.level) for item in result] == [("a.txt", "text", "none")]
    assert len(steps) == 1
    assert first.read_bytes() == b"hello"
    assert not settings.data_dir.exists()  # Measuring leaves no trace in the case data.


def test_a_file_that_cannot_be_analyzed_counts_as_not_noticed(tmp_path, settings, monkeypatch):
    def fail(*_):
        raise evaluate.AnalysisError("It was stopped.")

    monkeypatch.setattr(evaluate, "run_isolated", fail)
    file = tmp_path / "a.exe"
    file.write_bytes(samples.pe())
    [result] = evaluate.evaluate(CLEAN, [file], settings)
    assert (result.level, result.problem, result.is_flagged) == (
        NOT_ANALYZED,
        "It was stopped.",
        False,
    )


def test_table_of_files_cannot_run_a_formula(tmp_path):
    path = tmp_path / "out.csv"
    evaluate.write_csv([outcome("none", '=HYPERLINK("http://a")'), outcome("high")], path)
    with path.open(newline="") as file:
        rows = list(csv.DictReader(file))
    assert [row["name"] for row in rows] == ['\'=HYPERLINK("http://a")', "a"]
    assert rows[1]["level"] == "high"


# --- The imitations are harmless ----------------------------------------------------------

RESERVED = [
    ipaddress.ip_network(net) for net in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
]
STOPS = {
    ".bat": r"@exit /b\r\n",
    ".cmd": r"@exit /b\r\n",
    ".ps1": r"return\n",
    ".vbs": r"WScript\.Quit\n",
    ".js": r"WScript\.Quit\(\);\n",
    ".py": r"raise SystemExit\n",
    ".php": r"<\?php exit; ",
    ".sh": r"#!/bin/(ba)?sh\nexit 0\n",
    ".command": r"#!/bin/(ba)?sh\nexit 0\n",
}


@pytest.mark.parametrize("which", [PRACTICE, EXAM])
def test_scripts_stop_before_they_do_anything(which):
    checked = 0
    for entry in imitations(which):
        ending = "." + entry.name.rpartition(".")[2]
        if ending in STOPS:
            assert re.match(STOPS[ending], entry.content.decode()), entry.name
            checked += 1
    assert checked >= 15


@pytest.mark.parametrize("which", EVERY_SET)
def test_addresses_belong_to_nobody(which):
    for entry in imitations(which):
        text = entry.content.replace(b"\x00", b"").decode("latin-1")
        for address in re.findall(r"(?<=//|\\\\)\d{1,3}(?:\.\d{1,3}){3}", text):
            assert any(ipaddress.ip_address(address) in net for net in RESERVED), entry.name


@pytest.mark.parametrize("which", EVERY_SET)
def test_sets_are_different_files_and_the_same_every_time(which):
    entries = imitations(which)
    assert entries == imitations(which)
    assert len({entry.name for entry in entries}) == len(entries)
    assert len({entry.content for entry in entries}) == len(entries)


def test_exam_never_repeats_a_practice_file():
    practice, exam = imitations(PRACTICE), imitations(EXAM)
    assert not {entry.content for entry in practice} & {entry.content for entry in exam}
    for entry in practice + exam:
        assert re.fullmatch(r"T\d{4}(\.\d{3})?", entry.technique), entry.title


# --- The expected numbers -------------------------------------------------------------------


@pytest.mark.parametrize(
    ("which", "expected"), [(PRACTICE, (49, 51)), (EXAM, (33, 51)), (LOOKALIKE, (2, 25))]
)
def test_results_stay_the_same(settings, which, expected):
    """A rule change that moves these must be a deliberate one."""
    pairs = evaluate.evaluate_imitations(which, settings)
    assert not [result.problem for _, result in pairs if result.problem]
    assert evaluate.flagged(result for _, result in pairs) == Rate(*expected)
