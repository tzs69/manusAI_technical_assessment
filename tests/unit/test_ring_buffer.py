"""Unit coverage for raw character cursors and stateless terminal cleanup."""

from __future__ import annotations

import random

import pytest

from mcp_terminal.sessions.ring_buffer import CursorRingBuffer, strip_ansi


@pytest.mark.parametrize("cursor", [None, 0, 1, 100])
def test_empty_buffer(cursor: int | None) -> None:
    buffer = CursorRingBuffer(5)

    assert (buffer.start_cursor, buffer.end_cursor, buffer.size) == (0, 0, 0)
    assert buffer.read(cursor) == ("", 0, 0, False)
    assert buffer.read(-1) == ("", 0, 0, True)
    assert buffer.append("") == 0
    assert buffer.read() == ("", 0, 0, False)


def test_wraparound_retains_tail_and_monotonic_cursors() -> None:
    buffer = CursorRingBuffer(5)

    assert buffer.append("abc") == 3
    assert buffer.read() == ("abc", 0, 3, False)
    assert buffer.append("de") == 5
    assert (buffer.start_cursor, buffer.end_cursor, buffer.size) == (0, 5, 5)
    assert buffer.append("fg") == 7
    assert (buffer.start_cursor, buffer.end_cursor, buffer.size) == (2, 7, 5)
    assert buffer.read(0) == ("cdefg", 2, 7, True)
    assert buffer.append("hij") == 10
    assert buffer.read() == ("fghij", 5, 10, False)
    assert (buffer.start_cursor, buffer.end_cursor, buffer.size) == (5, 10, 5)
    assert buffer.append("") == 10
    assert buffer.read() == ("fghij", 5, 10, False)


@pytest.mark.parametrize(
    ("cursor", "expected"),
    [
        (None, ("cdefg", 2, 7, False)),
        (-10, ("cdefg", 2, 7, True)),
        (0, ("cdefg", 2, 7, True)),
        (1, ("cdefg", 2, 7, True)),
        (2, ("cdefg", 2, 7, False)),
        (4, ("efg", 4, 7, False)),
        (6, ("g", 6, 7, False)),
        (7, ("", 7, 7, False)),
        (8, ("", 7, 7, False)),
        (10**12, ("", 7, 7, False)),
    ],
)
def test_cursor_below_at_inside_and_above_retained_range(
    cursor: int | None, expected: tuple[str, int, int, bool]
) -> None:
    buffer = CursorRingBuffer(5)
    buffer.append("abcdefg")

    assert buffer.read(cursor) == expected


@pytest.mark.parametrize("payload", ["12345", "0123456789abcdef"])
def test_append_at_least_capacity_replaces_old_output(payload: str) -> None:
    buffer = CursorRingBuffer(5)
    buffer.append("old")
    end = 3 + len(payload)

    assert buffer.append(payload) == end
    assert (buffer.start_cursor, buffer.end_cursor, buffer.size) == (end - 5, end, 5)
    assert buffer.read(0) == (payload[-5:], end - 5, end, True)
    assert buffer.append("!") == end + 1
    assert buffer.read() == (payload[-4:] + "!", end - 4, end + 1, False)


def test_chunked_reads_advance_without_consuming_other_readers() -> None:
    buffer = CursorRingBuffer(8)
    buffer.append("0123456789")

    assert buffer.read(0, 3) == ("234", 2, 5, True)
    assert buffer.read(5, 3) == ("567", 5, 8, False)
    assert buffer.read(8, 3) == ("89", 8, 10, False)
    assert buffer.read(10, 3) == ("", 10, 10, False)
    assert buffer.read(2, 3) == ("234", 2, 5, False)
    assert buffer.read(None, 2) == ("23", 2, 4, False)
    assert buffer.append("ab") == 12
    assert buffer.read(10, 3) == ("ab", 10, 12, False)
    assert buffer.read(2, 2) == ("45", 4, 6, True)


@pytest.mark.parametrize(
    ("cursor", "expected"),
    [
        (None, ("", 2, 2, False)),
        (0, ("", 2, 2, True)),
        (2, ("", 2, 2, False)),
        (4, ("", 4, 4, False)),
        (7, ("", 7, 7, False)),
        (8, ("", 7, 7, False)),
    ],
)
def test_zero_length_read_preserves_cursor_and_truncation(
    cursor: int | None, expected: tuple[str, int, int, bool]
) -> None:
    buffer = CursorRingBuffer(5)
    buffer.append("abcdefg")

    assert buffer.read(cursor, 0) == expected
    assert buffer.read() == ("cdefg", 2, 7, False)


def test_cursors_count_raw_unicode_characters_not_bytes_or_visible_columns() -> None:
    raw = "\x1b[31m界\U0001f600e\u0301\x1b[0m\r\n"
    buffer = CursorRingBuffer(100)

    assert buffer.append(raw) == len(raw)
    assert buffer.size == len(raw)
    assert buffer.read() == (raw, 0, len(raw), False)
    assert buffer.read(5, 2) == ("界\U0001f600", 5, 7, False)
    assert strip_ansi(raw) == "界\U0001f600e\u0301\n"
    assert buffer.read(len(raw)) == ("", len(raw), len(raw), False)


def test_default_read_limit_is_raw_character_limit() -> None:
    raw = "x" * 32769
    buffer = CursorRingBuffer(len(raw))
    buffer.append(raw)

    assert buffer.read() == (raw[:32768], 0, 32768, False)
    assert buffer.read(32768) == ("x", 32768, 32769, False)


def _reference_read(
    history: str, capacity: int, cursor: int | None, limit: int
) -> tuple[str, int, int, bool]:
    """Use full history and ordinary slicing, independent of ring storage."""
    end = len(history)
    oldest = max(0, end - capacity)
    if cursor is not None and cursor >= end:
        return "", end, end, False
    truncated = cursor is not None and cursor < oldest
    start = oldest if cursor is None else max(oldest, cursor)
    text = history[start : start + limit]
    return text, start, start + len(text), truncated


@pytest.mark.parametrize("capacity", [1, 7, 2049, 4097])
def test_deterministic_reference_model_across_repeated_evictions(capacity: int) -> None:
    buffer = CursorRingBuffer(capacity)
    rng = random.Random(20261213)
    history = ""
    # Include block boundaries without reading or modifying private attributes.
    lengths = [0, 1, 3, 2047, 2, 2048, 2049, capacity, capacity + 5]
    lengths += [rng.randrange(0, capacity + 10) for _ in range(12)]
    alphabet = "ab界\U0001f600\u0301\r\n\x1b[31m"
    for step, length in enumerate(lengths):
        chunk = "".join(rng.choice(alphabet) for _ in range(length))
        history += chunk
        assert buffer.append(chunk) == len(history), (capacity, step)
        oldest = max(0, len(history) - capacity)
        assert (buffer.start_cursor, buffer.end_cursor, buffer.size) == (
            oldest, len(history), min(capacity, len(history))
        ), (capacity, step)
        cursors = [None, -1, 0, oldest - 1, oldest, oldest + 1,
                   len(history) - 1, len(history), len(history) + 1]
        for cursor in cursors:
            for limit in [0, 1, 17, capacity + 3]:
                assert buffer.read(cursor, limit) == _reference_read(
                    history, capacity, cursor, limit
                ), (capacity, step, cursor, limit)


@pytest.mark.parametrize("capacity", [0, -1, -100])
def test_capacity_must_be_positive(capacity: int) -> None:
    with pytest.raises(ValueError):
        CursorRingBuffer(capacity)


@pytest.mark.parametrize("capacity", [True, False, None, 1.5, "5"])
def test_capacity_rejects_non_integer_values(capacity: object) -> None:
    with pytest.raises(TypeError):
        CursorRingBuffer(capacity)  # type: ignore[arg-type]


@pytest.mark.parametrize("data", [None, b"abc", 123, True, ["abc"]])
def test_append_rejects_non_strings_without_changing_state(data: object) -> None:
    buffer = CursorRingBuffer(5)
    buffer.append("abc")

    with pytest.raises(TypeError):
        buffer.append(data)  # type: ignore[arg-type]
    assert buffer.read() == ("abc", 0, 3, False)


@pytest.mark.parametrize("cursor", [True, False, 1.5, "0", b"0"])
def test_read_rejects_non_integer_cursors(cursor: object) -> None:
    with pytest.raises(TypeError):
        CursorRingBuffer(5).read(cursor)  # type: ignore[arg-type]


@pytest.mark.parametrize("limit", [True, False, None, 1.5, "3"])
def test_read_rejects_non_integer_limits(limit: object) -> None:
    with pytest.raises(TypeError):
        CursorRingBuffer(5).read(max_chars=limit)  # type: ignore[arg-type]


def test_read_rejects_negative_limit_even_for_future_cursor() -> None:
    with pytest.raises(ValueError):
        CursorRingBuffer(5).read(100, -1)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        pytest.param("", "", id="empty"),
        pytest.param("plain界\ttext\n", "plain界\ttext\n", id="plain-unicode"),
        pytest.param("\x1b[31mred\x1b[0m", "red", id="csi-colors"),
        pytest.param("a\x1b[2J\x1b[1;5Hb", "ab", id="csi-screen-and-cursor"),
        pytest.param("a\x1b[?25l\x1b[1 qz", "az", id="csi-private-and-intermediate"),
        pytest.param("\x9b31mred\x9b0m", "red", id="c1-csi"),
        pytest.param("a\x1b]0;window title\x07b", "ab", id="osc-bel"),
        pytest.param("a\x1b]2;window title\x1b\\b", "ab", id="osc-esc-st"),
        pytest.param("a\x9d0;window title\x9cb", "ab", id="c1-osc-st"),
        pytest.param("\x1b]8;;https://example.invalid\x1b\\link\x1b]8;;\x1b\\",
                     "link", id="osc-hyperlink"),
        pytest.param("a\x1b7b\x1b8c\x1b(Bd", "abcd", id="esc-controls-and-charset"),
        pytest.param("a\x1bPignored\x1b\\b", "ab", id="dcs-string"),
        pytest.param("a\r\nb\rc\nd\r\n", "a\nb\rc\nd\n", id="crlf-only-normalized"),
        pytest.param("\x1b[32mone\r\n\x1b[0mtwo\r\n", "one\ntwo\n", id="ansi-and-crlf"),
        pytest.param("prefix\x1b[31", "prefix", id="incomplete-csi"),
        pytest.param("prefix\x1b]0;unfinished", "prefix", id="incomplete-osc"),
        pytest.param("prefix\x1b", "prefix", id="trailing-escape"),
    ],
)
def test_strip_ansi_csi_osc_esc_and_crlf(raw: str, expected: str) -> None:
    assert strip_ansi(raw) == expected
    assert strip_ansi(expected) == expected


@pytest.mark.parametrize("text", [None, b"text", 123, True])
def test_strip_ansi_rejects_non_strings(text: object) -> None:
    with pytest.raises(TypeError):
        strip_ansi(text)  # type: ignore[arg-type]
