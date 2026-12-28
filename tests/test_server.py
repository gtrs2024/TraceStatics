"""Start the real server, as a person does, and open the link it shows."""

import os
import re
import subprocess
import sys
from http.cookiejar import CookieJar
from urllib.error import HTTPError
from urllib.request import HTTPCookieProcessor, build_opener

import pytest

START = "from tracestatics.cli import app; app()"


@pytest.fixture
def link(tmp_path):
    process = subprocess.Popen(
        [sys.executable, "-c", START, "web", "--no-browser", "--port", "0"],
        env={**os.environ, "TRACESTATICS_HOME": str(tmp_path / "data"), "PYTHONUNBUFFERED": "1"},
        stdout=subprocess.PIPE,
        text=True,
        encoding="utf-8",
    )
    try:
        lines = iter(process.stdout.readline, "")
        yield next(line.strip() for line in lines if "?key=" in line)
    finally:
        process.kill()
        process.communicate()


def test_link_opens_the_app_and_nothing_else_does(link):
    browser = build_opener(HTTPCookieProcessor(CookieJar()))
    home = re.sub(r"\?key=.*", "", link)
    with pytest.raises(HTTPError, match="403"):
        browser.open(home, timeout=20)
    assert b"New case" in browser.open(link, timeout=20).read()
    assert b"New case" in browser.open(home, timeout=20).read()
