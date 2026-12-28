"""Make untrusted text safe to show.

File names are chosen by whoever made the file. Printed raw, they could move the
cursor, recolour the terminal or reverse the text direction to hide an extension.
"""

import unicodedata

# Control, formatting, surrogate, private-use and unassigned characters, plus line separators.
_HIDDEN = frozenset({"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"})


def visible(text: str) -> str:
    """Replace every character that would not be seen with a visible code."""
    return "".join(
        f"<U+{ord(char):04X}>" if unicodedata.category(char) in _HIDDEN else char for char in text
    )


def file_size(size_bytes: int) -> str:
    """For example "3.4 KB (3,493 bytes)". The exact count matters in a forensic record."""
    exact = f"{size_bytes:,} bytes"
    if size_bytes < 1024:
        return exact
    size = size_bytes / 1024
    for unit in ("KB", "MB"):
        if size < 1024:
            return f"{size:.1f} {unit} ({exact})"
        size /= 1024
    return f"{size:.1f} GB ({exact})"
