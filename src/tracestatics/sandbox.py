"""Lock the analysis process in with the sandbox that macOS provides.

The limits in worker.py stop a hostile file from using up the computer. The sandbox stops it
from reaching anything else: even if a file could make a parser run its code, that code could
not read other files, change or delete anything, use the network, or talk to other programs.
"""

import ctypes
import sys
import sysconfig
from pathlib import Path

# The last line is filled with what Python and its libraries need to read.
_PROFILE = """
(version 1)
(deny default)
(allow sysctl-read)
(allow file-read-metadata)
(allow signal (target self))
(allow file-read* file-map-executable {places})
"""
_SYSTEM_PLACES = (
    "/System",
    "/usr/lib",
    "/usr/share",
    "/Library/Frameworks/Python.framework",
    "/opt/homebrew",
    "/usr/local",
    "/private/var/db/timezone",
    "/dev/null",
    "/dev/random",
    "/dev/urandom",
)


def lock_in(evidence: Path) -> bool:
    """Leave only `evidence` readable, for the rest of this process. Cannot be undone.

    Returns whether it worked. It does nothing on other systems, or if the whole program
    already runs in a sandbox, because macOS does not allow a second one inside it.
    """
    if sys.platform != "darwin":
        return False
    places = [f"(subpath {_quoted(place)})" for place in _places()]
    places.append(f"(literal {_quoted(evidence.resolve())})")
    profile = _PROFILE.format(places=" ".join(places)).encode()
    try:
        start = ctypes.CDLL("/usr/lib/libSystem.B.dylib").sandbox_init
    except (OSError, AttributeError):
        return False
    start.argtypes = [ctypes.c_char_p, ctypes.c_uint64, ctypes.POINTER(ctypes.c_char_p)]
    return start(profile, 0, ctypes.byref(ctypes.c_char_p())) == 0


def _places() -> list[Path]:
    """Python itself, the installed libraries and this package."""
    python = {sys.prefix, sys.base_prefix, *sysconfig.get_paths().values()}
    package = Path(__file__).parent
    found = {Path(place).resolve() for place in (*_SYSTEM_PLACES, *python, package)}
    return sorted(found - {Path("/"), Path.home()})


def _quoted(place: Path) -> str:
    """As text in a sandbox profile. A file name must not be able to end the text early."""
    escaped = str(place).replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'
