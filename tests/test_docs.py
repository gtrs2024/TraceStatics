"""The documentation must match the program it describes."""

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).parent.parent
DOCUMENTS = [ROOT / "README.md", *sorted((ROOT / "docs").glob("*.md"))]


@pytest.mark.parametrize("document", DOCUMENTS, ids=lambda document: document.name)
def test_links_in_the_documentation_exist(document):
    text = document.read_text(encoding="utf-8")
    targets = re.findall(r"\]\(([^)]+)\)", text) + re.findall(r'(?:src|srcset)="([^"]+)"', text)
    for target in targets:
        if target.startswith("https://"):
            continue
        name, _, anchor = target.partition("#")
        linked = document.parent / name if name else document
        assert linked.is_file(), target
        headings = (
            re.findall(r"^#+ (.+)$", linked.read_text(encoding="utf-8"), re.M) if anchor else []
        )
        slugs = [re.sub(r"[^\w\- ]", "", heading).lower().replace(" ", "-") for heading in headings]
        assert not anchor or anchor in slugs, target


def test_every_rule_is_documented():
    rules = "".join(path.read_text() for path in (ROOT / "src/tracestatics/rules").glob("*.yar"))
    documented = (ROOT / "docs/what-it-detects.md").read_text(encoding="utf-8")
    names = re.findall(r"^rule (\w+)", rules, re.M)
    assert names == [name for name in names if f"| `{name}` |" in documented]
