import base64
import os
import time

import pytest

from tracestatics import hidden, samples

COMPLETE = {
    "png": samples.FULL_PNG,
    "jpeg": samples.FULL_JPEG,
    "gif": samples.FULL_GIF,
    "pdf": samples.PDF,
    "zip": samples.zipped({"a.txt": "hello"}),
}


@pytest.mark.parametrize("type_id", COMPLETE)
def test_finds_where_appended_data_starts(type_id):
    data = COMPLETE[type_id]
    extra = b"SECRET DATA THAT IS HIDDEN"
    assert hidden.appended_start(type_id, data + extra) == len(data.rstrip(b"\n")) + (
        1 if data.endswith(b"\n") else 0
    )


@pytest.mark.parametrize("type_id", COMPLETE)
@pytest.mark.parametrize("ending", [b"", b"\x00" * 500, b"\r\n", b"short"])
def test_complete_files_and_padding_are_fine(type_id, ending):
    assert hidden.appended_start(type_id, COMPLETE[type_id] + ending) is None


@pytest.mark.parametrize("type_id", COMPLETE)
def test_files_cut_short_are_handled(type_id):
    data = COMPLETE[type_id]
    for length in range(len(data)):
        hidden.appended_start(type_id, data[:length])


def test_archive_comment_is_part_of_the_archive():
    data = bytearray(samples.zipped({"a.txt": "hello"}))
    data[-2:] = (30).to_bytes(2, "little")
    assert hidden.appended_start("zip", bytes(data) + b"c" * 30) is None
    assert hidden.appended_start("zip", bytes(data) + b"c" * 30 + b"X" * 20) == len(data) + 30


def test_finds_programs_inside_other_data():
    data = b"some text MZ more text" + samples.pe() + bytes(50) + samples.pe(dll=True)
    assert list(hidden.embedded_programs(data)) == [22, 22 + 152 + 50]
    assert list(hidden.embedded_programs(samples.pe())) == []
    assert list(hidden.embedded_programs(b"MZ" * 1000)) == []


def test_decodes_base64_including_wrapped_lines():
    secret = samples.pe() + os.urandom(100)
    plain = base64.b64encode(secret)
    wrapped = base64.encodebytes(secret)
    assert list(hidden.base64_blocks(b"x = '" + plain + b"'")) == [(5, secret)]
    assert list(hidden.base64_blocks(b"\n\n" + wrapped)) == [(2, secret)]


@pytest.mark.parametrize("size", [30, 31, 32, 33])
def test_base64_without_padding_still_decodes(size):
    secret = os.urandom(size)
    text = base64.b64encode(secret).rstrip(b"=")
    assert [data for _, data in hidden.base64_blocks(text)] == [secret]


def test_short_words_are_not_base64():
    assert list(hidden.base64_blocks(b"An ordinary sentence with SomeLongIdentifierName.")) == []


def test_entropy_matches_known_values():
    assert hidden.entropy(b"") == 0
    assert hidden.entropy(b"aaaa") == 0
    assert hidden.entropy(b"ab" * 50) == 1
    assert hidden.entropy(bytes(range(256))) == 8


def test_recognises_powershell_style_text():
    assert hidden.is_wide_text("Write-Output 'hello'".encode("utf-16-le"))
    assert not hidden.is_wide_text(b"Write-Output 'hello'")
    assert not hidden.is_wide_text(bytes(100))


@pytest.mark.parametrize(
    "data", [b"A" * 5_000_000, b"MZ" * 2_500_000, (b"A" * 39 + b" ") * 100_000]
)
def test_hostile_input_cannot_make_the_search_hang(data):
    started = time.monotonic()
    list(hidden.base64_blocks(data))
    list(hidden.embedded_programs(data))
    assert time.monotonic() - started < 5


def test_indented_base64_is_read_as_one_block():
    content = bytes(range(256)) * 2
    lines = base64.b64encode(content).decode()
    text = "\n".join("\t" + lines[start : start + 52] for start in range(0, len(lines), 52))
    assert [data for _, data in hidden.base64_blocks(text.encode())] == [content]


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("Write-Output demo", True),
        ("grå 2,2 profil", False),  # Short, with a stray character: probably chance.
        ("Write-Output 'café and a long enough command to be sure'", True),
    ],
)
def test_wide_text(text, expected):
    assert hidden.is_wide_text(text.encode("utf-16-le")) is expected
