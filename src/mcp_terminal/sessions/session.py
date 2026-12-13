"""One PTY, one blocking reader, and any number of independent cursor readers."""

from __future__ import annotations

import asyncio
import logging
import threading
import time
from datetime import UTC, datetime

from pydantic_core import SchemaError, SchemaValidator, core_schema

from mcp_terminal.backend.base import ProcessHandle
from mcp_terminal.exceptions import SessionStateError
from mcp_terminal.models import CONTROL_KEY_SEQUENCES, ControlKey, OutputChunk, SessionStatus, SessionSummary
from .ring_buffer import CursorRingBuffer, strip_ansi

_LOG = logging.getLogger(__name__)


def bounded(value: int, name: str, low: int, high: int) -> int:
    if type(value) is not int or not low <= value <= high:
        raise ValueError(f"{name} must be an integer in [{low}, {high}]")
    return value


def dimensions(cols: int, rows: int) -> None:
    bounded(cols, "cols", 20, 300)
    bounded(rows, "rows", 5, 120)


def _matcher(pattern: str | None) -> SchemaValidator | None:
    if pattern is None:
        return None
    if not isinstance(pattern, str) or len(pattern) > 512:
        raise ValueError("wait_for_regex must be a string of at most 512 characters")
    # Pydantic's Rust engine performs a bounded, non-backtracking search. Do not
    # fall back to Python re for unsupported syntax: the pattern is client input.
    try:
        return SchemaValidator(core_schema.str_schema(pattern=pattern, regex_engine="rust-regex"))
    except SchemaError:
        raise ValueError("Invalid or unsupported wait_for_regex (lookaround and backreferences are unsupported)") from None


def _iso() -> str:
    return datetime.now(UTC).isoformat()


class TerminalSession:
    """Public methods run on the creating event loop; only the PTY reader is threaded."""

    def __init__(self, *, session_id: str, process: ProcessHandle, command: str, cwd: str,
                 cols: int, rows: int, idle_timeout_sec: int, max_buffer_chars: int,
                 name: str | None = None) -> None:
        self.session_id = session_id
        self._process: ProcessHandle | None = process
        self._pid = process.pid
        self._command, self._cwd, self._name = command, cwd, name
        self._cols, self._rows = cols, rows
        self._idle_timeout = idle_timeout_sec
        self._buffer = CursorRingBuffer(max_buffer_chars)
        self._capacity = max_buffer_chars
        self._created = self._activity = time.monotonic()
        self._created_at = self._activity_at = _iso()
        self._status = SessionStatus.RUNNING
        self._exit_code: int | None = None
        self._ended_at: str | None = None
        self._loop = asyncio.get_running_loop()
        self._guard = threading.Lock()
        self._notification_pending = False
        self._changed = asyncio.Event()
        self._reader_finished = asyncio.Event()
        self._write_lock = asyncio.Lock()
        self._stop_task: asyncio.Task[SessionSummary] | None = None
        self._reader = threading.Thread(target=self._read_pty, args=(process,),
                                        name=f"pty-reader-{process.pid}", daemon=True)
        self._reader.start()

    @property
    def end_cursor(self) -> int:
        return self._buffer.end_cursor

    @property
    def running(self) -> bool:
        return self._status is SessionStatus.RUNNING

    def expiration(self, now: float, max_lifetime_sec: int) -> str | None:
        if not self.running or self._stop_task is not None:
            return None
        with self._guard:
            if now - self._created >= max_lifetime_sec:
                return "max_lifetime"
            if now - self._activity >= self._idle_timeout:
                return "idle"
        return None

    def _touch(self) -> None:
        with self._guard:
            self._activity, self._activity_at = time.monotonic(), _iso()

    def _pulse(self) -> None:
        # Replace (rather than clear) the event so no consumer can steal a wakeup.
        with self._guard:
            self._notification_pending = False
        event, self._changed = self._changed, asyncio.Event()
        event.set()

    def _read_pty(self, process: ProcessHandle) -> None:
        failed = False
        code = None
        try:
            while True:
                try:
                    data = process.read(4096)
                except EOFError:
                    break
                if not data:
                    break
                with self._guard:
                    self._buffer.append(data)
                    self._activity, self._activity_at = time.monotonic(), _iso()
                    notify = not self._notification_pending
                    self._notification_pending = True
                if notify:
                    self._loop.call_soon_threadsafe(self._pulse)
            # Closing stdout is not the same as exiting. Keep the process owned
            # until it exits or the manager terminates it, even after PTY EOF.
            while process.is_alive():
                time.sleep(0.025)
            code = process.exit_code()
        except Exception:
            failed = True
        finally:
            if not self._loop.is_closed():
                self._loop.call_soon_threadsafe(self._on_reader_end, code, failed)

    def _on_reader_end(self, code: int | None, failed: bool) -> None:
        self._reader_finished.set()
        if self._stop_task is None and failed:
            # A broken reader must not turn a still-live process into an exited
            # record (which would evade resource limits and shutdown cleanup).
            _LOG.warning("PTY reader failed for session %s; terminating its tree", self.session_id)
            self._start_stop(0, SessionStatus.TERMINATED)
        elif self._stop_task is None:
            self._finish(SessionStatus.EXITED, code)
        else:
            self._exit_code = code
        self._pulse()

    def _finish(self, status: SessionStatus, code: int | None) -> None:
        self._status, self._exit_code, self._ended_at = status, code, _iso()
        self._process = None
        self._pulse()

    def summary(self) -> SessionSummary:
        with self._guard:
            return SessionSummary(session_id=self.session_id, name=self._name, status=self._status,
                                  command=self._command, cwd=self._cwd, pid=self._pid,
                                  cols=self._cols, rows=self._rows, exit_code=self._exit_code,
                                  created_at=self._created_at, last_activity_at=self._activity_at,
                                  ended_at=self._ended_at, buffer_start_cursor=self._buffer.start_cursor,
                                  buffer_end_cursor=self.end_cursor, idle_timeout_sec=self._idle_timeout)

    async def read_output(self, cursor: int | None, max_chars: int, wait_ms: int,
                          wait_for_regex: str | None, strip_ansi_codes: bool) -> OutputChunk:
        bounded(wait_ms, "wait_ms", 0, 30_000)
        if type(max_chars) is not int or max_chars < 1:
            raise ValueError("max_chars must be a positive integer")
        if cursor is not None and type(cursor) is not int:
            raise ValueError("cursor must be an integer or None")
        limit = min(max_chars, self._capacity)
        match = _matcher(wait_for_regex)
        if self.running:
            self._touch()
        deadline = self._loop.time() + wait_ms / 1000
        pos = self._buffer.start_cursor if cursor is None else min(cursor, self.end_cursor)
        while True:
            changed = self._changed
            raw, start, end, lost = self._buffer.read(pos, limit)
            text = strip_ansi(raw) if strip_ansi_codes else raw
            matched = match.isinstance_python(text) if match is not None else None
            remaining = deadline - self._loop.time()
            if (not self.running or remaining <= 0 or len(raw) == limit
                    or (matched if match is not None else bool(text))):
                return OutputChunk(session_id=self.session_id, output=text, start_cursor=start, next_cursor=end,
                                   truncated=lost, matched_regex=matched, status=self._status, exit_code=self._exit_code)
            try:
                async with asyncio.timeout(remaining):
                    await changed.wait()
            except TimeoutError:
                pass  # Last snapshot may include output that raced the timeout.

    def _live_process(self, action: str) -> ProcessHandle:
        if self._process is None or self._stop_task is not None:
            state = "terminating" if self.running else self._status.value
            raise SessionStateError(self.session_id, state, action)
        return self._process

    async def _write(self, data: str) -> int:
        async with self._write_lock:
            process = self._live_process("write to")
            cursor = self.end_cursor
            await asyncio.to_thread(process.write, data)
            self._touch()
            return cursor

    async def write_input(self, data: str, append_newline: bool, wait_ms: int,
                          strip_ansi_codes: bool) -> OutputChunk | None:
        bounded(wait_ms, "wait_ms", 0, 30_000)
        cursor = await self._write(data + ("\r" if append_newline else ""))
        if wait_ms:
            return await self.read_output(cursor, 32768, wait_ms, None, strip_ansi_codes)
        return None

    async def send_control(self, key: ControlKey) -> None:
        await self._write(CONTROL_KEY_SEQUENCES[ControlKey(key)])

    def resize(self, cols: int, rows: int) -> None:
        dimensions(cols, rows)
        self._live_process("resize").resize(cols, rows)
        self._cols, self._rows = cols, rows
        self._touch()

    def _start_stop(self, grace_ms: int, reason: SessionStatus) -> asyncio.Task[SessionSummary]:
        if self._stop_task is None:
            self._stop_task = self._loop.create_task(self._stop(grace_ms, reason))
            self._stop_task.add_done_callback(self._stop_done)
        return self._stop_task

    def _stop_done(self, task: asyncio.Task[SessionSummary]) -> None:
        if not task.cancelled() and task.exception() is not None:
            _LOG.error("Tree termination failed for session %s; retaining it for retry", self.session_id)
        self._stop_task = None

    async def _stop(self, grace_ms: int, reason: SessionStatus) -> SessionSummary:
        process = self._process
        assert process is not None
        code = await asyncio.to_thread(process.terminate, grace_ms)
        # Do not publish a final cursor until the reader has drained its last chunk.
        async with asyncio.timeout(5):
            await self._reader_finished.wait()
        self._finish(reason, code if code is not None else self._exit_code)
        return self.summary()

    async def terminate(self, grace_ms: int = 1000,
                        reason: SessionStatus = SessionStatus.TERMINATED) -> SessionSummary:
        bounded(grace_ms, "grace_ms", 0, 30_000)
        if reason not in (SessionStatus.TERMINATED, SessionStatus.TIMED_OUT):
            raise ValueError("Invalid termination reason")
        if not self.running:
            return self.summary()
        # Cancellation of one MCP request must not cancel tree cleanup or let
        # a concurrent shutdown/reaper kill the same numeric PID a second time.
        return await asyncio.shield(self._start_stop(grace_ms, reason))
