"""A worker whose tasks misbehave the way a hostile file might make a parser misbehave."""

import os
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

from tracestatics.worker import main


def hang(_path: Path, _name: str) -> dict:
    time.sleep(60)
    return {}


def use_memory(_path: Path, _name: str) -> dict:
    blocks = []
    while True:
        blocks.append(b"x" * (4 * 1024 * 1024))


def crash(_path: Path, _name: str) -> dict:
    if sys.platform == "win32":
        os._exit(0xC0000005 - 2**32)  # How Windows reports a program that crashed.
    os.kill(os.getpid(), signal.SIGKILL)
    return {}


def flood(_path: Path, _name: str) -> dict:
    return {"text": "x" * (3 * 1024 * 1024)}


def print_garbage(_path: Path, _name: str) -> dict:
    sys.stdout.write("not json")
    sys.stdout.flush()
    os._exit(0)


def print_and_answer(_path: Path, _name: str) -> dict:
    print("a chatty library")
    return {"text": "fine"}


def write_file(path: Path, _name: str) -> dict:
    path.with_name("written").write_text("data")
    return {}


def read_neighbour(path: Path, _name: str) -> dict:
    return {"text": path.with_name("private").read_text()}


def delete_neighbour(path: Path, _name: str) -> dict:
    path.with_name("private").unlink()
    return {}


def read_itself(path: Path, _name: str) -> dict:
    return {"text": path.read_text(encoding="utf-8")}


def use_network(_path: Path, name: str) -> dict:
    socket.create_connection(("127.0.0.1", int(name)), timeout=5).close()
    return {}


def start_program(_path: Path, _name: str) -> dict:
    command = ["cmd", "/c", "echo"] if sys.platform == "win32" else ["/bin/echo"]
    subprocess.run([*command, "started"], check=True)
    return {}


main(
    {
        task.__name__: lambda _request, task=task: task
        for task in (
            hang,
            use_memory,
            crash,
            flood,
            print_garbage,
            print_and_answer,
            write_file,
            read_neighbour,
            delete_neighbour,
            read_itself,
            use_network,
            start_program,
        )
    }
)
