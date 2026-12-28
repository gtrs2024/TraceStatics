from pathlib import Path

import pytest

from tracestatics.config import Settings
from tracestatics.workspace import Workspace


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    return Settings(data_dir=tmp_path / "data")


@pytest.fixture
def workspace(settings: Settings):
    with Workspace(settings) as opened:
        yield opened


@pytest.fixture
def make_file(tmp_path: Path):
    folder = tmp_path / "originals"
    folder.mkdir()

    def make(name: str, content: bytes) -> Path:
        path = folder / name
        path.write_bytes(content)
        return path

    return make
