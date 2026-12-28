import dataclasses
import os
import socket
import sys
import time
from pathlib import Path

import pytest

from tracestatics import isolation, samples
from tracestatics.errors import AnalysisError

BAD_WORKER = [sys.executable, "-I", "-B", str(Path(__file__).with_name("bad_worker.py"))]


@pytest.fixture
def run_bad(monkeypatch, make_file, settings):
    monkeypatch.setattr(isolation, "WORKER_COMMAND", BAD_WORKER)
    path = make_file("sample", b"x")

    def run(task: str, name: str = "sample", file: Path = path, **limits):
        return isolation.run_isolated(task, file, name, dataclasses.replace(settings, **limits))

    return run


def test_real_worker_identifies_a_file(make_file, settings):
    path = make_file("a.png", samples.PNG)
    assert isolation.run_isolated("identify", path, "a.png", settings)["type_id"] == "png"


def test_library_output_does_not_corrupt_the_answer(run_bad):
    assert run_bad("print_and_answer") == {"text": "fine"}


def test_real_worker_reads_documents_within_its_limits(make_file, settings):
    macro = samples.macro_document({"M": 'Sub AutoOpen()\nShell "calc.exe"\nEnd Sub'})
    result = isolation.run_isolated("analyze", make_file("a", macro), "a.docm", settings)
    assert [item["code"] for item in result["findings"]] == ["macro_attack_pattern", "macros"]
    assert result["limits"] == []
    result = isolation.run_isolated("analyze", make_file("b", samples.PDF), "b.pdf", settings)
    assert result["findings"] == result["limits"] == []
    assert {"name": "Pages", "value": "1", "part": None} in result["metadata"]


def test_hanging_worker_is_stopped(run_bad):
    started = time.monotonic()
    with pytest.raises(AnalysisError, match="1 second limit"):
        run_bad("hang", worker_timeout_seconds=1.0)
    assert time.monotonic() - started < 5


def test_memory_use_is_limited(run_bad):
    with pytest.raises(AnalysisError, match="memory limit|MemoryError"):
        run_bad("use_memory", worker_memory_bytes=128 * 1024 * 1024)


@pytest.mark.parametrize(
    ("task", "message"),
    [
        ("crash", "crashed"),
        ("flood", "too much output"),
        ("print_garbage", "unreadable answer"),
        ("unknown_task", "KeyError"),
    ],
)
def test_misbehaving_worker_becomes_a_clear_error(run_bad, task, message):
    with pytest.raises(AnalysisError, match=message):
        run_bad(task, worker_output_bytes=1024 * 1024)


@pytest.mark.skipif(sys.platform == "win32", reason="resource limits need Unix")
def test_worker_cannot_write_data(run_bad, make_file):
    with pytest.raises(AnalysisError, match="File too large|not permitted"):
        run_bad("write_file")
    written = make_file("sample", b"x").with_name("written")
    assert not written.exists() or written.stat().st_size == 0


@pytest.mark.skipif(sys.platform != "win32" and os.geteuid() == 0, reason="root is not limited")
def test_worker_cannot_start_programs(run_bad):
    with pytest.raises(AnalysisError, match="BlockingIOError|OSError"):
        run_bad("start_program")


# --- The macOS sandbox ------------------------------------------------------------------

only_macos = pytest.mark.skipif(sys.platform != "darwin", reason="uses the sandbox of macOS")


@only_macos
@pytest.mark.parametrize("task", ["read_neighbour", "delete_neighbour"])
def test_worker_cannot_touch_other_files(run_bad, make_file, task):
    private = make_file("private", b"secret")
    with pytest.raises(AnalysisError, match="PermissionError"):
        run_bad(task)
    assert private.read_bytes() == b"secret"


@only_macos
def test_worker_cannot_use_the_network(run_bad):
    with socket.create_server(("127.0.0.1", 0)) as server:
        with pytest.raises(AnalysisError, match="PermissionError"):
            run_bad("use_network", name=str(server.getsockname()[1]))


@pytest.mark.skipif(sys.platform == "win32", reason="Windows forbids these names")
@pytest.mark.parametrize("name", ['a" b', 'a") (allow default) ("', "a\\", "a\nb", "\u00e9 \u202e"])
def test_worker_can_read_a_file_with_any_name(run_bad, make_file, name):
    private = make_file("private", b"secret")
    assert run_bad("read_itself", file=make_file(name, b"content")) == {"text": "content"}
    if sys.platform == "darwin":  # The name must not be able to switch the sandbox off.
        with pytest.raises(AnalysisError, match="PermissionError"):
            run_bad("read_neighbour", file=private.with_name(name))
