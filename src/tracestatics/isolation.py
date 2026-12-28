"""Run one analysis task on an untrusted file in a separate, limited process.

If a hostile file crashes, hangs or exhausts a parser, only the worker dies. The
case database and the rest of the program are unaffected.

The worker limits its own time, memory and output, and cannot write files or start programs.
On macOS it also locks itself into a sandbox, as described in sandbox.py. On Windows, a job
object sets the limits, as described in windows_job.py.
"""

import json
import os
import signal
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any

from tracestatics.config import Settings
from tracestatics.errors import AnalysisError
from tracestatics.worker import EXIT_MEMORY_LIMIT

# -I ignores environment variables and the current folder, so neither can plant modules.
WORKER_COMMAND = [sys.executable, "-I", "-B", "-X", "utf8", "-m", "tracestatics.worker"]


# Nothing is passed on, except the one setting without which Windows cannot start Python.
WORKER_ENVIRONMENT = {name: os.environ[name] for name in ("SYSTEMROOT",) if name in os.environ}


def run_isolated(task: str, path: Path, original_name: str, settings: Settings) -> Any:
    request = {
        "task": task,
        "path": str(path),
        "original_name": original_name,
        "rules_dir": str(settings.rules_dir),
        "cpu_seconds": settings.worker_timeout_seconds,
        "memory_bytes": settings.worker_memory_bytes,
    }
    process = subprocess.Popen(  # noqa: S603 - fixed command, no untrusted arguments
        WORKER_COMMAND,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        cwd=path.parent,
        env=WORKER_ENVIRONMENT,
    )
    timed_out = threading.Event()

    def stop() -> None:
        timed_out.set()
        process.kill()

    timer = threading.Timer(settings.worker_timeout_seconds, stop)
    timer.start()
    try:
        with process:
            try:
                process.stdin.write(json.dumps(request).encode())
                process.stdin.close()
            except BrokenPipeError:
                pass  # The worker already died. Its exit code explains why.
            output = process.stdout.read(settings.worker_output_bytes + 1)
            if len(output) > settings.worker_output_bytes:
                process.kill()
                raise AnalysisError("The analysis produced too much output and was stopped.")
            exit_code = process.wait()
    finally:
        timer.cancel()

    cpu_limit = -getattr(signal, "SIGXCPU", 0)
    if timed_out.is_set() or (cpu_limit and exit_code == cpu_limit):
        raise AnalysisError(
            f"The analysis passed its {settings.worker_timeout_seconds:g} second limit "
            "and was stopped."
        )
    if exit_code == EXIT_MEMORY_LIMIT:
        megabytes = settings.worker_memory_bytes // (1024 * 1024)
        raise AnalysisError(f"The analysis passed its {megabytes} MB memory limit and was stopped.")
    if exit_code != 0:
        raise AnalysisError(f"The analysis process crashed (exit code {exit_code}).")

    try:
        response = json.loads(output)
        succeeded = response["ok"]
        payload = response["result"] if succeeded else response["error"]
    except (ValueError, KeyError, TypeError) as error:
        raise AnalysisError("The analysis process returned an unreadable answer.") from error
    if not succeeded:
        raise AnalysisError(f"The analysis failed: {payload}")
    return payload
