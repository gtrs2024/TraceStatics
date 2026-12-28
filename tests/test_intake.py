import hashlib
import os
import stat
import sys

import pytest

from tracestatics import intake
from tracestatics.errors import IntakeError
from tracestatics.hashing import hash_file

LIMIT = 1024 * 1024


@pytest.fixture
def store(tmp_path):
    folder = tmp_path / "store"
    folder.mkdir()
    return folder


def test_hashes_match_known_values(make_file):
    hashes = hash_file(make_file("abc", b"abc"))
    assert hashes.md5 == "900150983cd24fb0d6963f7d28e17f72"
    assert hashes.sha1 == "a9993e364706816aba3e25717850c26c9cd0d89d"
    assert hashes.sha256 == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    assert hashes.size_bytes == 3


def test_copy_is_identical_read_only_and_leaves_the_original_alone(make_file, store):
    content = os.urandom(300_000)
    source = make_file("a.bin", content)
    before = source.stat()
    acquired = intake.acquire(source, store, LIMIT)
    after = source.stat()

    assert acquired.working_copy.read_bytes() == content
    assert acquired.hashes.sha256 == hashlib.sha256(content).hexdigest()
    mode = stat.S_IMODE(acquired.working_copy.stat().st_mode)
    assert mode == (0o444 if sys.platform == "win32" else 0o400)
    assert source.read_bytes() == content
    assert (after.st_mtime_ns, after.st_mode) == (before.st_mtime_ns, before.st_mode)


def test_empty_file_is_accepted(make_file, store):
    assert intake.acquire(make_file("empty", b""), store, LIMIT).hashes.size_bytes == 0


def test_oversized_file_is_refused(make_file, store):
    with pytest.raises(IntakeError, match="larger than the 1 MB limit"):
        intake.acquire(make_file("big", bytes(LIMIT + 1)), store, LIMIT)
    assert list(store.iterdir()) == []


def test_missing_file_and_folder_are_refused(tmp_path, store):
    with pytest.raises(IntakeError, match="Cannot open"):
        intake.acquire(tmp_path / "nothing", store, LIMIT)
    with pytest.raises(IntakeError, match="is a folder"):
        intake.acquire(tmp_path, store, LIMIT)


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs named pipes")
def test_named_pipe_is_refused_without_hanging(tmp_path, store):
    pipe = tmp_path / "pipe"
    os.mkfifo(pipe)
    with pytest.raises(IntakeError, match="not a regular file"):
        intake.acquire(pipe, store, LIMIT)


def test_file_that_changes_during_the_copy_is_refused(make_file, store, monkeypatch):
    source = make_file("live.log", b"first")

    class ChangesTheSource(intake.MultiHasher):
        def update(self, chunk):
            super().update(chunk)
            source.write_bytes(b"first, then longer")

    monkeypatch.setattr(intake, "MultiHasher", ChangesTheSource)
    with pytest.raises(IntakeError, match="changed while"):
        intake.acquire(source, store, LIMIT)
    assert list(store.iterdir()) == []


def test_bad_copy_is_refused(make_file, store, monkeypatch):
    other = hash_file(make_file("other", b"other"))
    monkeypatch.setattr(intake, "hash_file", lambda _path: other)
    with pytest.raises(IntakeError, match="does not match"):
        intake.acquire(make_file("a", b"a"), store, LIMIT)
    assert list(store.iterdir()) == []
