from tracestatics import demo, timeline
from tracestatics.workspace import Workspace

EXPECTED = {
    "Demo 1: Invoice emails": ["high", "high", None, "low", None],
    "Demo 2: Photos for an insurance claim": [None, None, None, None],
    "Demo 3: USB stick from the car park": [
        "high",
        "medium",
        "high",
        "high",
        "medium",
        None,
        None,
    ],
}


def test_demo_cases_match_the_guide_and_stay_apart(settings):
    apart = demo.demo_settings(settings)
    assert demo.prepare(apart)
    assert not demo.prepare(apart)  # A second start keeps what is there.
    assert not settings.data_dir.exists()
    assert [path.name for path in apart.data_dir.parent.iterdir()] == [apart.data_dir.name]

    with Workspace(apart) as workspace:
        found, disputed = {}, []
        for case in workspace.list_cases():
            items = workspace.list_evidence(case.number)
            found[case.title] = [item.analysis.level for item in items]
            disputed += [
                item.original_name for item in items if timeline.item_timeline(item).contradictions
            ]
            assert workspace.verify_case(case.number).intact
            assert len(workspace.list_reports(case.number)) == 1
    assert found == EXPECTED
    assert disputed == ["offer.pdf", "damage 2.jpg", "purchase agreement.docx"]


def test_interrupted_preparation_leaves_nothing(settings, monkeypatch):
    def stop(*_):
        raise KeyboardInterrupt

    monkeypatch.setattr(demo, "_fill", stop)
    apart = demo.demo_settings(settings)
    try:
        demo.prepare(apart)
    except KeyboardInterrupt:
        pass
    assert not list(apart.data_dir.parent.iterdir())
