"""Settings: where data is stored and the limits applied to untrusted files."""

import os
from dataclasses import dataclass
from pathlib import Path

MIB = 1024 * 1024


@dataclass(frozen=True)
class Settings:
    data_dir: Path
    max_file_bytes: int = 100 * MIB
    worker_timeout_seconds: float = 60.0
    worker_memory_bytes: int = 1024 * MIB
    worker_output_bytes: int = 4 * MIB

    @property
    def database_path(self) -> Path:
        return self.data_dir / "tracestatics.sqlite3"

    @property
    def evidence_dir(self) -> Path:
        return self.data_dir / "evidence"

    @property
    def reports_dir(self) -> Path:
        return self.data_dir / "reports"

    @property
    def rules_dir(self) -> Path:
        """Where investigators can put extra YARA rule files."""
        return self.data_dir / "rules"


def load_settings() -> Settings:
    """Use TRACESTATICS_HOME if it is set, otherwise ~/.tracestatics."""
    configured = os.environ.get("TRACESTATICS_HOME")
    data_dir = Path(configured).expanduser() if configured else Path.home() / ".tracestatics"
    return Settings(data_dir=data_dir.absolute())
