"""File hashing.

SHA-256 is the hash used for every integrity decision. MD5 and SHA-1 are broken
for that purpose, and are recorded only because threat databases still index by them.
"""

import hashlib
from dataclasses import dataclass
from pathlib import Path

CHUNK_BYTES = 1024 * 1024


@dataclass(frozen=True)
class FileHashes:
    md5: str
    sha1: str
    sha256: str
    size_bytes: int


class MultiHasher:
    """Computes all three hashes in a single pass over the data."""

    def __init__(self) -> None:
        self._md5 = hashlib.md5(usedforsecurity=False)
        self._sha1 = hashlib.sha1(usedforsecurity=False)
        self._sha256 = hashlib.sha256()
        self._size = 0

    def update(self, chunk: bytes) -> None:
        self._md5.update(chunk)
        self._sha1.update(chunk)
        self._sha256.update(chunk)
        self._size += len(chunk)

    def result(self) -> FileHashes:
        return FileHashes(
            md5=self._md5.hexdigest(),
            sha1=self._sha1.hexdigest(),
            sha256=self._sha256.hexdigest(),
            size_bytes=self._size,
        )


def hash_file(path: Path) -> FileHashes:
    hasher = MultiHasher()
    with path.open("rb") as handle:
        while chunk := handle.read(CHUNK_BYTES):
            hasher.update(chunk)
    return hasher.result()
