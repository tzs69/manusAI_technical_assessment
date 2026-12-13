"""Bounded raw terminal output with character cursors and ANSI cleanup."""

from __future__ import annotations

from collections import deque
from threading import Lock

__all__ = ["CursorRingBuffer", "strip_ansi"]


class CursorRingBuffer:
    """A fixed-capacity, thread-safe ring of Unicode characters.

    Cursors count raw Python string characters, not bytes or displayed columns.
    Fixed-size logical blocks keep Unicode text compact: no per-character
    objects and no capacity-sized allocation before a session produces output.
    Each operation (including each property access) takes the same lock; separate
    property accesses are not an atomic snapshot. The first physical block
    may hold a small, inaccessible prefix before the oldest logical cursor.
    """

    _BLOCK = 2048

    def __init__(self, capacity: int) -> None:
        if isinstance(capacity, bool) or not isinstance(capacity, int):
            raise TypeError("capacity must be an integer")
        if capacity <= 0:
            raise ValueError("capacity must be positive")
        self._capacity = capacity
        self._blocks: deque[str] = deque()
        self._base = 0
        self._end_cursor = 0
        self._size = 0
        self._lock = Lock()

    @property
    def start_cursor(self) -> int:
        with self._lock:
            return self._end_cursor - self._size

    @property
    def end_cursor(self) -> int:
        with self._lock:
            return self._end_cursor

    @property
    def size(self) -> int:
        with self._lock:
            return self._size

    def append(self, data: str) -> int:
        """Append raw output, returning the monotonically increasing end cursor."""
        if not isinstance(data, str):
            raise TypeError("data must be a string")
        with self._lock:
            length = len(data)
            if not length:
                return self._end_cursor
            new_end = self._end_cursor + length
            if length >= self._capacity:
                self._blocks.clear()
                data = data[-self._capacity:]
                self._base = new_end - len(data)
            offset = 0
            if self._blocks and len(self._blocks[-1]) < self._BLOCK:
                offset = min(self._BLOCK - len(self._blocks[-1]), len(data))
                self._blocks[-1] += data[:offset]
            self._blocks.extend(data[i:i + self._BLOCK] for i in range(offset, len(data), self._BLOCK))
            oldest = new_end - self._capacity
            while self._blocks and self._base + len(self._blocks[0]) <= oldest:
                self._base += len(self._blocks.popleft())
            self._size = min(self._capacity, self._size + length)
            self._end_cursor = new_end
            return new_end

    def read(
        self, cursor: int | None = None, max_chars: int = 32768
    ) -> tuple[str, int, int, bool]:
        """Return (raw text, actual start, next cursor, truncation detected).

        A zero-length read is allowed; negative limits are rejected. Future
        cursors are clamped to the current end, as required by the contract.
        """
        if cursor is not None and (
            isinstance(cursor, bool) or not isinstance(cursor, int)
        ):
            raise TypeError("cursor must be an integer or None")
        if isinstance(max_chars, bool) or not isinstance(max_chars, int):
            raise TypeError("max_chars must be an integer")
        if max_chars < 0:
            raise ValueError("max_chars must be nonnegative")
        with self._lock:
            end = self._end_cursor
            oldest = end - self._size
            if cursor is not None and cursor >= end:
                return "", end, end, False
            truncated = cursor is not None and cursor < oldest
            start = oldest if cursor is None or truncated else cursor
            count = min(max_chars, end - start)
            block, offset = divmod(start - self._base, self._BLOCK)
            pieces = []
            remaining = count
            while remaining:
                piece = self._blocks[block][offset:offset + remaining]
                pieces.append(piece)
                remaining -= len(piece)
                block, offset = block + 1, 0
            return "".join(pieces), start, start + count, truncated


def strip_ansi(text: str) -> str:
    """Remove CSI, OSC and ESC control sequences, then normalize CRLF.

    Supports both ESC-prefixed and 8-bit C1 forms, including string controls
    (DCS, SOS, PM, APC) terminated by ST. OSC also accepts BEL. Incomplete
    sequences are discarded through the end of this input. This is a stateless
    text transform, not a terminal emulator or a streaming escape decoder.
    """
    if not isinstance(text, str):
        raise TypeError("text must be a string")
    result: list[str] = []
    index = 0
    length = len(text)
    while index < length:
        char = text[index]
        if char == "\x1b":
            index += 1
            if index == length:
                break
            introducer = text[index]
            index += 1
        elif char in "\x90\x98\x9b\x9d\x9e\x9f":
            introducer = {
                "\x90": "P", "\x98": "X", "\x9b": "[",
                "\x9d": "]", "\x9e": "^", "\x9f": "_",
            }[char]
            index += 1
        elif char == "\x9c":
            index += 1
            continue
        else:
            result.append(char)
            index += 1
            continue

        if introducer == "[":
            # CSI: parameter bytes, intermediate bytes, then one final byte.
            while index < length and "\x30" <= text[index] <= "\x3f":
                index += 1
            while index < length and "\x20" <= text[index] <= "\x2f":
                index += 1
            if index < length and "\x40" <= text[index] <= "\x7e":
                index += 1
        elif introducer in "]PX^_":
            while index < length:
                if text[index] == "\x9c" or (
                    introducer == "]" and text[index] == "\x07"
                ):
                    index += 1
                    break
                if text[index : index + 2] == "\x1b\\":
                    index += 2
                    break
                index += 1
        elif "\x20" <= introducer <= "\x2f":
            # ESC with intermediates, e.g. character-set selection ESC ( B.
            while index < length and "\x20" <= text[index] <= "\x2f":
                index += 1
            if index < length and "\x30" <= text[index] <= "\x7e":
                index += 1
        elif not "\x30" <= introducer <= "\x7e":
            # A malformed ESC must not swallow an ordinary newline/control.
            result.append(introducer)
    return "".join(result).replace("\r\n", "\n")
