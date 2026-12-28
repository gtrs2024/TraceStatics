from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest

from tracestatics import samples, timeline
from tracestatics.findings import MetadataEntry
from tracestatics.timeline import DISK, INSIDE, RECORDED, chart, item_timeline, listed, read_date

RECEIVED = "2026-06-01T12:00:00Z"
CORE = "docProps/core.xml"


def item(*metadata, received=RECEIVED, modified=None, created=None, label="E001"):
    """`metadata` holds (name, value) or (name, value, part)."""
    entries = [MetadataEntry(*entry) for entry in metadata]
    return SimpleNamespace(
        label=label, original_name="a.bin", received_at=received, source_modified_at=modified,
        source_created_at=created, analysis=SimpleNamespace(metadata=entries),
    )  # fmt: skip


def codes(*metadata, **options) -> list[str]:
    return [found.code for found in item_timeline(item(*metadata, **options)).contradictions]


# --- Reading dates ----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("2026-01-02T03:04:05Z", ("2026-01-02 03:04", True)),
        ("2026-01-02T03:04:05.1234567Z", ("2026-01-02 03:04", True)),
        ("2026-01-02T03:04:05+05:30", ("2026-01-01 21:34", True)),
        ("2026-01-02T03:04:05", ("2026-01-02 03:04", False)),
        ("2026-01-02", None),  # A day alone is too vague.
        ("0001-01-01T00:00:00+14:00", None),
        ("9999-12-31T23:59:59-12:00", None),
        ("last Tuesday evening", None),
        ("", None),
        (None, None),
    ],
)
def test_reading_dates(text, expected):
    found = read_date(text)
    assert (found and (f"{found[0]:%Y-%m-%d %H:%M}", found[1])) == expected


def test_dates_are_put_in_order_with_their_source():
    history = item_timeline(
        item(
            ("Modified", "2026-05-02T10:00:00Z", CORE),
            ("Created", "2026-05-01T10:00:00", CORE),
            ("Author", "Ann"),
            modified="2026-05-02T10:00:02Z",
            created="2026-05-20T10:00:00Z",
        )
    )
    assert [(moment.event, moment.source) for moment in history.moments] == [
        ("Content created", INSIDE),
        ("Content last saved", INSIDE),
        ("File last changed on its disk", DISK),
        ("File created on its disk", DISK),  # A copy is newer than its content. That is normal.
        ("Received as evidence", RECORDED),
    ]
    assert history.moments[0].time_text == "2026-05-01 10:00:00, zone not known"
    assert history.contradictions == []


def test_a_date_stated_twice_is_listed_once():
    entry = ("Taken", "2026-05-01T10:00:00Z")
    assert len(item_timeline(item(entry, entry)).moments) == 2


def test_an_item_that_was_not_analyzed_still_has_dates():
    plain = item(modified="2026-05-02T10:00:02Z")
    plain.analysis = None
    assert len(item_timeline(plain).moments) == 2


# --- Contradictions ---------------------------------------------------------------------


def test_dated_after_it_was_received():
    late = ("Modified", "2026-06-01T14:00:00Z", CORE)
    assert codes(late) == ["dated_after_received"]
    assert codes(("Modified", "2026-06-01T12:30:00Z", CORE)) == []  # Clocks are never exact.
    # Without a zone this could be India, where it was already evening at that moment.
    assert codes(("Modified", "2026-06-01T17:30:00", CORE)) == []
    assert codes(("Modified", "2026-06-03T17:30:00", CORE)) == ["dated_after_received"]


def test_file_older_than_its_content():
    saved = ("Modified", "2026-05-02T10:00:00Z", CORE)
    assert codes(saved, modified="2024-01-01T00:00:00Z") == ["file_older_than_content"]
    assert codes(saved, modified="2026-05-02T09:59:58Z") == []
    assert codes(saved, modified="2026-05-20T00:00:00Z") == []


def test_dates_of_an_inner_file_say_nothing_about_the_disk_date():
    """The archive may be old and the clock right, so only the container rule applies."""
    inner = ("Modified", "2026-05-02T10:00:00Z", f"a.docx > {CORE}")
    assert codes(inner, modified="2024-01-01T00:00:00Z") == []


def test_saved_before_it_was_created():
    created, modified = ("Created", "2026-05-02T10:00:00Z"), ("Modified", "2026-04-02T10:00:00Z")
    assert codes(created, modified) == ["saved_before_created"]
    assert codes(("Created", "2026-04-02T10:00:03Z"), modified) == []
    assert codes(("Taken", "2026-05-02T10:00:00"), modified) == ["saved_before_created"]


def test_program_built_after_it_was_signed():
    signed = ("Signed", "2024-03-01T10:00:00Z")
    assert codes(("Built", "2025-01-01T00:00:00Z"), signed) == ["built_after_signed"]
    assert codes(("Built", "2024-02-28T00:00:00Z"), signed) == []


def test_camera_and_satellites():
    satellite = ("Satellite time", "2026-05-02T04:00:00Z")
    assert codes(("Taken", "2026-05-02T09:30:00"), satellite) == []
    assert codes(("Taken", "2026-05-09T09:30:00"), satellite) == ["camera_and_satellite_differ"]
    assert codes(("Taken", "2020-05-02T09:30:00"), satellite) == ["camera_and_satellite_differ"]


@pytest.mark.parametrize(
    ("saved", "version", "impossible"),
    [
        ("2012-01-01T00:00:00Z", "16.0000", True),
        ("2016-01-01T00:00:00Z", "16.0000", False),
        ("2008-01-01T00:00:00Z", "14.0000", True),
        ("2010-01-01T00:00:00Z", "12.0000", False),
        ("2010-01-01T00:00:00Z", "nonsense", False),
    ],
)
def test_office_version_newer_than_the_date(saved, version, impossible):
    found = codes(
        ("Modified", saved, CORE),
        ("Program", "Microsoft Office Word", "docProps/app.xml"),
        ("Program version", version, "docProps/app.xml"),
    )
    assert found == (["older_than_its_program"] if impossible else [])


def test_other_programs_may_use_the_same_version_numbers():
    assert codes(
        ("Modified", "2012-01-01T00:00:00Z", CORE),
        ("Program", "Some Writer", "docProps/app.xml"),
        ("Program version", "16.0", "docProps/app.xml"),
    ) == []  # fmt: skip


def test_old_template_dates_are_normal():
    """Excel gives every new workbook the creation date of its template, in 2006."""
    assert codes(
        ("Created", "2006-09-16T00:00:00Z", CORE),
        ("Modified", "2026-05-01T00:00:00Z", CORE),
        ("Program", "Microsoft Excel", "docProps/app.xml"),
        ("Program version", "16.0300", "docProps/app.xml"),
    ) == []  # fmt: skip


def test_pdf_version_newer_than_the_date():
    assert codes(("Created", "1999-01-01T00:00:00Z"), ("PDF version", "1.7")) == [
        "older_than_its_program"
    ]
    assert codes(("Created", "2010-01-01T00:00:00Z"), ("PDF version", "1.7")) == []


def test_program_from_before_windows():
    assert codes(("Built", "1980-01-01T00:00:00Z")) == ["older_than_its_program"]


def test_something_newer_inside():
    found = item_timeline(
        item(
            ("Created", "2020-01-01T10:00:00Z"),
            ("PDF version", "1.7"),
            ("Modified", "2026-05-02T10:00:00Z", f"a.docm > {CORE}"),
        )
    ).contradictions
    assert [entry.code for entry in found] == ["newer_than_its_container"]
    assert [(fact.detail, fact.part) for fact in found[0].facts] == [
        ("Content created: 2020-01-01 10:00:00 UTC", None),
        ("Content last saved: 2026-05-02 10:00:00 UTC", f"a.docm > {CORE}"),
    ]


def test_analysis_and_timeline_work_together(workspace, make_file):
    """The dates that the real analysis reports have the form that the checks expect."""
    core = "<p><created>2026-05-02T09:00:00Z</created><modified>2019-03-04T09:00:00Z</modified></p>"
    exif = samples.camera_details(
        {0x0132: "2026:01:01 10:00:00"}, {0x9003: "2020:01:01 10:00:00"},
        {7: (4.0, 0.0, 0.0), 29: "2025:12:31"},
    )  # fmt: skip
    case = workspace.create_case("Dates", "Ann")
    results = []
    for name, content in (
        ("a.docx", samples.document("docx", {CORE: core})),
        ("b.jpg", samples.photo(exif)),
        ("c.exe", samples.program(built=1)),
        ("d.exe", samples.program(built=1, repeatable=True)),
    ):
        added = workspace.add_evidence(case.number, make_file(name, content))
        found = workspace.analyze_evidence(case.number, added.label)
        results.append({entry.code for entry in item_timeline(found).contradictions})
    assert results == [
        {"saved_before_created"},
        {"camera_and_satellite_differ"},
        {"older_than_its_program"},
        set(),
    ]


# --- Showing it -------------------------------------------------------------------------


def test_summary():
    fine, wrong = item(), item(("Modified", "2027-01-01T00:00:00Z"))
    assert "does not prove" in timeline.contradiction_summary([item_timeline(fine)])
    one = timeline.contradiction_summary([item_timeline(fine), item_timeline(wrong)])
    assert one == "In 1 file, dates contradict each other."


def test_long_lists_keep_what_matters():
    many = [("Saved", f"2020-01-01T10:00:{second:02}Z") for second in range(50)]
    history = item_timeline(item(*many, ("Modified", "2027-01-01T00:00:00Z")))
    shown, left_out = listed([history], 5)
    assert left_out == len(history.moments) - 5
    assert {"Content last saved", "Received as evidence"} <= {moment.event for moment in shown}
    assert shown == sorted(shown, key=lambda moment: moment.when)


def test_chart_places_dates_between_its_edges():
    wrong = item(
        ("Created", "2020-01-01T10:00:00Z"), ("Modified", "2015-01-01T10:00:00Z"), label="E002"
    )
    picture = chart([item_timeline(item()), item_timeline(wrong)])
    assert [row.timeline.label for row in picture.rows] == ["E001", "E002"]
    (span,) = picture.rows[1].spans
    assert 0 < span[0] < span[1] < 1
    assert [mark.disputed for mark in picture.rows[1].marks] == [False, True, True]
    assert all(0 <= place <= 1 for place, _ in picture.ticks)
    assert [label for _, label in picture.ticks] == ["2015-01-01", "2020-01-01", "2026-06-01"]


def test_long_empty_stretches_are_drawn_shorter():
    """One wrong date, twelve years away, must not squeeze a busy week into one spot."""
    week = [("Saved", f"2026-05-{day:02}T10:00:00Z") for day in range(20, 28)]
    history = item_timeline(item(("Modified", "2014-02-11T09:30:00Z"), *week))
    picture = chart([history])
    (gap,) = picture.breaks
    assert gap.label == "12 years"
    places = [mark.position for mark in picture.rows[0].marks if mark.moment.name == "Saved"]
    assert places == sorted(places)
    assert max(places) - min(places) > 0.3
    assert all(not gap.start < place < gap.end for place in places)


def test_even_dates_are_not_broken_up():
    months = [("Saved", f"2026-0{month}-01T10:00:00Z") for month in range(1, 7)]
    assert chart([item_timeline(item(*months))]).breaks == []


def test_chart_leaves_out_far_dates_and_calm_files():
    far = item(("Created", "1601-01-01T00:00:00Z"))
    assert chart([item_timeline(far)]).outside == 1
    calm = [item_timeline(item(label=f"E{number:03}")) for number in range(1, 9)]
    wrong = item_timeline(item(("Modified", "2027-01-01T00:00:00Z"), label="E009"))
    picture = chart([*calm, wrong], max_rows=3)
    assert [row.timeline.label for row in picture.rows] == ["E001", "E002", "E009"]
    assert picture.rows_left_out == 6
    assert chart([]) is None


@pytest.mark.parametrize("days", [0, 0.01, 0.2, 1, 3, 9, 30, 75, 200, 500, 2000, 9000, 47000])
def test_every_range_has_a_readable_scale(days):
    start = datetime(1970, 1, 1, tzinfo=UTC)
    end = start + timedelta(days=days)
    margin = max((end - start) * 0.03, timedelta(minutes=30))
    ticks = timeline._ticks(start - margin, end + margin, timeline.MAX_TICKS)
    assert 1 <= len(ticks) <= timeline.MAX_TICKS
    assert len({label for _, label in ticks}) == len(ticks)
