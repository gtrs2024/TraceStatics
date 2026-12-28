"""The website in site/ must match the project it describes."""

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).parent.parent
SITE = ROOT / "site"
PAGES = sorted(SITE.glob("*.html"))


@pytest.mark.parametrize("page", PAGES, ids=lambda page: page.name)
def test_links_and_pictures_exist(page):
    text = page.read_text()
    targets = re.findall(r'(?:href|src)="([^"]+)"', text)
    assert targets
    for target in targets:
        if target.startswith("https://"):
            repository_file = re.search(r"/TraceStatics/(?:blob|tree)/main/(.+)", target)
            assert not repository_file or (ROOT / repository_file[1]).exists(), target
            continue
        name, _, anchor = target.partition("#")
        linked = SITE / name if name else page
        assert linked.is_file(), target
        assert not anchor or f'id="{anchor}"' in linked.read_text(), target


@pytest.mark.parametrize("page", PAGES, ids=lambda page: page.name)
def test_nothing_is_loaded_from_elsewhere(page):
    text = page.read_text()
    assert "default-src 'none'" in text
    assert not re.search(r'(?:src|<link[^>]+href)="(?:https?:)?//', text)
    assert not re.search(r"<script>|<style|style=| on[a-z]+=", text)  # The policy blocks these.


def test_sample_report_is_the_current_one():
    copies = [folder / "sample-report.pdf" for folder in (SITE, ROOT / "docs")]
    assert copies[0].read_bytes() == copies[1].read_bytes()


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
