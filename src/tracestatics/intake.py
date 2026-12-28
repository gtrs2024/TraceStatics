"""Evidence intake: make a verified, read-only working copy of a file.

The original is opened for reading only. The copy is hashed twice, once while it
is being written and once by reading it back, so a bad copy is never accepted.
"""

import os
import stat
import tempfile
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

from tracestatics.clock import utc_from_timestamp
from tracestatics.errors import IntakeError
from tracestatics.hashing import CHUNK_BYTES, FileHashes, MultiHasher, hash_file


@dataclass(frozen=True)
class AcquiredFile:
    working_copy: Path
    original_name: str
    original_path: str | None
    source_modified_at: str | None
    source_created_at: str | None
    hashes: FileHashes


def acquire(source: Path, destination_dir: Path, max_bytes: int) -> AcquiredFile:
    """Copy source into destination_dir. The caller owns the returned working copy."""
    source = source.absolute()
    # O_NONBLOCK stops a named pipe from hanging intake before it can be rejected.
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    try:
        source_fd = os.open(source, flags)
    except OSError as error:
        if source.is_dir():  # Windows does not open folders at all.
            raise IntakeError(_not_a_file(source.name, "a folder")) from error
        raise IntakeError(f"Cannot open {source.name!r}: {error.strerror}.") from error

    before = os.fstat(source_fd)
    if not stat.S_ISREG(before.st_mode):
        os.close(source_fd)
        kind = "a folder" if stat.S_ISDIR(before.st_mode) else "not a regular file"
        raise IntakeError(_not_a_file(source.name, kind))

    with os.fdopen(source_fd, "rb") as reader:
        if before.st_size > max_bytes:
            raise IntakeError(_too_large(source.name, max_bytes))
        copy_path, hashes = _verified_copy(reader, source.name, destination_dir, max_bytes)
        after = os.fstat(reader.fileno())
        if (after.st_size, after.st_mtime_ns, hashes.size_bytes) != (
            before.st_size,
            before.st_mtime_ns,
            before.st_size,
        ):
            discard(copy_path)
            raise IntakeError(f"{source.name!r} changed while it was being copied. Try again.")

    created = getattr(before, "st_birthtime", None)
    return AcquiredFile(
        working_copy=copy_path,
        original_name=_storable(source.name),
        original_path=_storable(str(source)),
        source_modified_at=utc_from_timestamp(before.st_mtime),
        source_created_at=utc_from_timestamp(created) if created else None,
        hashes=hashes,
    )


def acquire_upload(
    stream: BinaryIO,
    name: str,
    modified_at: float | None,
    destination_dir: Path,
    max_bytes: int,
) -> AcquiredFile:
    """Store a file sent by a browser, which gives its name but not where it was."""
    name = name.replace("\\", "/").rsplit("/", 1)[-1][:255] or "unnamed"
    copy_path, hashes = _verified_copy(stream, name, destination_dir, max_bytes)
    try:
        modified = None if modified_at is None else utc_from_timestamp(modified_at)
    except (OverflowError, OSError, ValueError):
        modified = None  # Not a real date.
    return AcquiredFile(copy_path, _storable(name), None, modified, None, hashes)


def _verified_copy(
    reader: BinaryIO, name: str, destination_dir: Path, max_bytes: int
) -> tuple[Path, FileHashes]:
    """Write a read-only copy, then read it back to prove that it is exact."""
    copy_fd, copy_name = tempfile.mkstemp(prefix="intake-", dir=destination_dir)
    copy_path = Path(copy_name)
    try:
        hasher = MultiHasher()
        copied = 0
        with os.fdopen(copy_fd, "wb") as writer:
            while chunk := reader.read(CHUNK_BYTES):
                copied += len(chunk)
                if copied > max_bytes:
                    raise IntakeError(_too_large(name, max_bytes))
                hasher.update(chunk)
                writer.write(chunk)
            writer.flush()
            os.fsync(writer.fileno())
        copy_path.chmod(0o400)
        hashes = hasher.result()
        if hash_file(copy_path) != hashes:
            raise IntakeError(f"The working copy of {name!r} does not match it.")
    except BaseException:
        discard(copy_path)
        raise
    return copy_path, hashes


def discard(copy: Path) -> None:
    """Delete a file that TraceStatics made itself. Windows refuses while it is read-only."""
    with suppress(FileNotFoundError):
        copy.chmod(0o600)
        copy.unlink()


def _not_a_file(name: str, kind: str) -> str:
    return f"{name!r} is {kind}. Only files can be added as evidence."


def _too_large(name: str, max_bytes: int) -> str:
    return f"{name!r} is larger than the {max_bytes // (1024 * 1024)} MB limit."


def _storable(text: str) -> str:
    """File names can hold bytes that are not valid text. Keep them visible, not lost."""
    return text.encode("utf-8", "backslashreplace").decode("utf-8")
