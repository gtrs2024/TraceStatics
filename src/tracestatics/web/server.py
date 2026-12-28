"""Start the web interface on this computer."""

import secrets
import socket
import threading
import webbrowser
from collections.abc import Callable

import uvicorn

from tracestatics.config import Settings
from tracestatics.errors import TraceStaticsError
from tracestatics.web.app import create_app

HOST = "127.0.0.1"  # Never a setting: other computers must not reach the evidence.


def serve(settings: Settings, port: int, open_browser: bool, say: Callable[[str], None]) -> None:
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        listener.bind((HOST, port))
        listener.listen()  # From here on, the link below works.
    except (OSError, OverflowError) as error:
        listener.close()
        raise TraceStaticsError(
            f"Port {port} cannot be used. TraceStatics may already be running. "
            "Choose another one with --port."
        ) from error
    access_key = secrets.token_urlsafe(24)
    address = f"http://{HOST}:{listener.getsockname()[1]}/?key={access_key}"
    say("TraceStatics is running. Open it with this link, which only works until you stop it:")
    say(address)
    say("Press Control+C to stop it.")
    if open_browser:
        timer = threading.Timer(1.0, webbrowser.open, [address])
        timer.daemon = True
        timer.start()
    server = uvicorn.Server(
        uvicorn.Config(create_app(settings, access_key), log_level="warning", server_header=False)
    )
    server.run(sockets=[listener])
