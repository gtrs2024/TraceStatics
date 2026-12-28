"""The isolated analysis process.

Started by isolation.py, once per task. It limits itself before touching the
untrusted file, reads one request from standard input, writes one JSON answer to
standard output, and exits.
"""

import json
import math
import os
import sys
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from tracestatics import windows_job
from tracestatics.sandbox import lock_in

EXIT_MEMORY_LIMIT = 77

Request = dict[str, Any]
Task = Callable[[Path, str], dict[str, Any]]


def apply_limits(cpu_seconds: float, memory_bytes: int) -> None:
    if sys.platform == "win32":
        windows_job.limit_this_process(cpu_seconds, memory_bytes)
        return
    import resource

    def limit(kind: int, value: int) -> None:
        _, hard = resource.getrlimit(kind)
        if hard != resource.RLIM_INFINITY:
            value = min(value, hard)
        resource.setrlimit(kind, (value, value))

    limit(resource.RLIMIT_CORE, 0)
    limit(resource.RLIMIT_FSIZE, 0)  # No file can be given any content.
    limit(resource.RLIMIT_NOFILE, 64)
    limit(resource.RLIMIT_CPU, math.ceil(cpu_seconds) + 1)

    # The process watches its own memory. macOS does not enforce a limit on it, and on Linux
    # the only strict one counts reserved space, which the YARA engine uses freely.
    unit = 1 if sys.platform == "darwin" else 1024

    def watch_memory() -> None:
        while True:
            if resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * unit > memory_bytes:
                os._exit(EXIT_MEMORY_LIMIT)
            time.sleep(0.02)

    threading.Thread(target=watch_memory, daemon=True).start()
    limit(resource.RLIMIT_NPROC, 0)  # The worker can never start another program.


def _prepare_identify(_request: Request) -> Task:
    from tracestatics.identify import identify_file

    return lambda path, name: identify_file(path, name).to_dict()


def _prepare_analyze(request: Request) -> Task:
    from tracestatics.analyze import analyze_file
    from tracestatics.yara_rules import load_rules

    rule_set = load_rules(Path(request["rules_dir"]))
    return lambda path, name: analyze_file(path, name, rule_set).to_dict()


def _prepare_examine(request: Request) -> Task:
    """Both steps in one process, for measuring thousands of files."""
    identify, analyze = _prepare_identify(request), _prepare_analyze(request)
    return lambda path, name: {"type": identify(path, name), "analysis": analyze(path, name)}


# Preparation loads trusted code and rules. It runs before the limits are applied, and
# before the untrusted file is opened.
TASKS: dict[str, Callable[[Request], Task]] = {
    "identify": _prepare_identify,
    "analyze": _prepare_analyze,
    "examine": _prepare_examine,
}


def main(tasks: dict[str, Callable[[Request], Task]] = TASKS) -> None:
    # Libraries may print. Only the answer itself may reach standard output.
    answer_stream, sys.stdout = sys.stdout.buffer, sys.stderr
    try:
        request = json.loads(sys.stdin.buffer.read())
        task = tasks[request["task"]](request)
        path = Path(request["path"])
        apply_limits(request["cpu_seconds"], request["memory_bytes"])
        lock_in(path)
        result = task(path, request["original_name"])
        response = {"ok": True, "result": result}
    except Exception as error:  # noqa: BLE001 - any failure must reach the parent as data
        response = {"ok": False, "error": f"{type(error).__name__}: {error}"[:1000]}
    answer_stream.write(json.dumps(response).encode())
    answer_stream.flush()


if __name__ == "__main__":
    main()
