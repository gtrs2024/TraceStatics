"""Runs analyses one after another in the background, so that pages never wait for them."""

import threading
from collections.abc import Iterable
from concurrent.futures import ThreadPoolExecutor

from tracestatics.config import Settings
from tracestatics.errors import TraceStaticsError
from tracestatics.workspace import Workspace

Job = tuple[str, str]  # Case number and evidence label.


class AnalysisQueue:
    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        self._lock = threading.Lock()
        self._pending: set[Job] = set()
        # One at a time: a single analysis may use up to 1 GB of memory.
        self._executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="analysis")

    def add(self, case_number: str, labels: Iterable[str]) -> None:
        for label in labels:
            job = (case_number, label)
            with self._lock:
                if job in self._pending:
                    continue
                self._pending.add(job)
            self._executor.submit(self._run, job)

    def pending(self, case_number: str) -> set[str]:
        with self._lock:
            return {label for number, label in self._pending if number == case_number}

    def close(self) -> None:
        """Finish the running analysis and drop the rest. They stay "Not analyzed"."""
        self._executor.shutdown(wait=True, cancel_futures=True)

    def _run(self, job: Job) -> None:
        try:
            with Workspace(self._settings) as workspace:
                workspace.analyze_evidence(*job)
        except TraceStaticsError:
            pass  # The reason is in the custody log, and the pages show it from there.
        finally:
            with self._lock:
                self._pending.discard(job)
