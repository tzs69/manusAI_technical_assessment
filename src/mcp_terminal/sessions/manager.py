"""Single-event-loop session registry. No concrete security dependencies."""

from __future__ import annotations

import asyncio
import logging
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol
from uuid import uuid4

from mcp_terminal.backend.base import ProcessBackend
from mcp_terminal.config import Settings
from mcp_terminal.exceptions import SecurityError, SessionLimitError, SessionNotFoundError
from mcp_terminal.models import (
    ControlKey, CreateSessionResult, ListSessionsResult, OutputChunk, PolicyDecision,
    SendControlResult, SessionStatus, SessionSummary, WriteInputResult,
)
from .session import TerminalSession, bounded, dimensions

_LOG = logging.getLogger(__name__)


class AuditLog(Protocol):
    def log(self, event: str, outcome: str, **fields: Any) -> dict[str, Any]: ...


class PrivilegeCheck(Protocol):
    def assert_unprivileged(self, *, audit: AuditLog) -> None: ...


class PathCheck(Protocol):
    def validate_cwd(self, cwd: str | None) -> Path: ...


class EnvironmentBuilder(Protocol):
    def build_env(self, overrides: dict[str, str] | None = None) -> dict[str, str]: ...


class PolicyCheck(Protocol):
    def check_command(self, executable: str, args: list[str]) -> PolicyDecision: ...
    def check_input(self, text: str) -> PolicyDecision: ...


@dataclass
class _Entry:
    session: TerminalSession
    # Check ordinary fragmented line input together (not a shell parser). Raw
    # pending input is short-lived, bounded, and never included in audit fields.
    partial: str = field(default="", repr=False)
    input_lock: asyncio.Lock = field(default_factory=asyncio.Lock)


class SessionManager:
    """Use one manager per server lifespan. No process is spawned at import time.

    create/read/write/control/resize/terminate/shutdown are async; get/list are
    synchronous snapshots. The reaper starts automatically on first admission.
    """

    def __init__(self, settings: Settings, backend: ProcessBackend, privilege_guard: PrivilegeCheck,
                 path_guard: PathCheck, env_sanitizer: EnvironmentBuilder, policy_engine: PolicyCheck,
                 audit_logger: AuditLog) -> None:
        self.settings, self._backend = settings, backend
        self._privilege, self._paths, self._env = privilege_guard, path_guard, env_sanitizer
        self._policy, self._audit = policy_engine, audit_logger
        self._entries: dict[str, _Entry] = {}
        self._admission = asyncio.Lock()
        self._closing = False
        self._reaper: asyncio.Task[None] | None = None

    def start_reaper(self) -> None:
        if self._closing:
            raise RuntimeError("Session manager is shutting down")
        if self._reaper is None:
            self._reaper = asyncio.create_task(self._reap_loop(), name="terminal-session-reaper")

    async def start(self) -> None:
        """Optionally start the reaper eagerly from the transport lifespan."""
        self.start_reaper()

    def _entry(self, session_id: str) -> _Entry:
        try:
            return self._entries[session_id]
        except KeyError:
            raise SessionNotFoundError(session_id) from None

    @staticmethod
    def _allow(decision: PolicyDecision) -> None:
        # The injected engine owns policy.denied and its redaction rules.
        if not decision.allowed:
            raise SecurityError(decision.reason or "Denied by command policy", code="POLICY_DENIED")

    def _input_policy(self, partial: str, data: str) -> str:
        if not isinstance(data, str) or len(data) > self.settings.max_input_chars:
            raise ValueError("Input exceeds max_input_chars or is not text")
        self._allow(self._policy.check_input(data))
        if partial:
            combined = partial + data
            self._allow(self._policy.check_input(combined))
        else:
            combined = data
        suffix = combined[max(combined.rfind("\n"), combined.rfind("\r")) + 1:]
        if len(suffix) > self.settings.max_input_chars:
            raise ValueError("Pending input line exceeds max_input_chars")
        return suffix

    def _make_room(self) -> None:
        active = sum(e.session.running for e in self._entries.values())
        cap = min(self.settings.max_sessions, self.settings.max_retained_sessions)
        if active >= cap:
            raise SessionLimitError(active, cap)

    def _retain(self, sid: str, entry: _Entry) -> None:
        if len(self._entries) >= self.settings.max_retained_sessions:
            oldest = next(sid for sid, e in self._entries.items() if not e.session.running)
            del self._entries[oldest]
        self._entries[sid] = entry

    async def create_session(self, command: str | None = None, args: list[str] | None = None,
                             cwd: str | None = None, env: dict[str, str] | None = None,
                             cols: int = 120, rows: int = 36, idle_timeout_sec: int | None = None,
                             name: str | None = None, initial_command: str | None = None,
                             wait_ms: int = 500, strip_ansi: bool = True) -> CreateSessionResult:
        dimensions(cols, rows)
        bounded(wait_ms, "wait_ms", 0, 30_000)
        max_idle = min(86400, self.settings.max_lifetime_sec)
        idle = min(self.settings.idle_timeout_sec, max_idle) if idle_timeout_sec is None else idle_timeout_sec
        bounded(idle, "idle_timeout_sec", 1, max_idle)
        exe = self.settings.default_shell if command is None else command
        if not isinstance(exe, str) or not exe or "\0" in exe or len(exe) > 32767:
            raise ValueError("command must be a nonempty, NUL-free executable name or path")
        if args is not None and (not isinstance(args, list) or len(args) > 4096):
            raise ValueError("args must be a list of at most 4096 arguments")
        argv = list(args or ())
        if any(not isinstance(arg, str) or "\0" in arg for arg in argv) or sum(map(len, argv)) > 131072:
            raise ValueError("Invalid or oversized argument list")
        if name is not None and (not isinstance(name, str) or len(name) > 256):
            raise ValueError("name must be text of at most 256 characters")
        async with self._admission:
            self.start_reaper()
            self._privilege.assert_unprivileged(audit=self._audit)
            launch_dir = str(self._paths.validate_cwd(cwd))
            self._allow(self._policy.check_command(exe, argv))
            if initial_command is not None:
                self._input_policy("", initial_command)
            child_env = self._env.build_env(env)
            self._make_room()
            sid = uuid4().hex
            # A cancelled create must still take ownership of a late spawn. Hold
            # admission until registration/rollback; shutdown uses the same lock.
            spawning = asyncio.create_task(asyncio.to_thread(
                self._backend.spawn, [exe, *argv], launch_dir, child_env, cols, rows))
            cancelled = False
            while not spawning.done():
                try:
                    await asyncio.shield(spawning)
                except asyncio.CancelledError:
                    cancelled = True
            handle = spawning.result()
            try:
                session = TerminalSession(session_id=sid, process=handle, command=exe, cwd=launch_dir,
                                          cols=cols, rows=rows, name=name, idle_timeout_sec=idle,
                                          max_buffer_chars=self.settings.max_buffer_chars)
            except BaseException:
                await asyncio.to_thread(handle.terminate, 0)
                raise
            self._retain(sid, _Entry(session))
        try:
            if cancelled:
                raise asyncio.CancelledError
            self._audit.log("session.created", "success", session_id=sid, pid=handle.pid)
            if initial_command is not None:
                await self.write_input(sid, initial_command, append_newline=True, wait_ms=0)
            output = await session.read_output(0, 32768, wait_ms, None, strip_ansi)
            return CreateSessionResult(session=session.summary(), initial_output=output)
        except BaseException:
            # Do not leave a client-invisible session if initialization failed.
            await self.terminate_session(sid, grace_ms=0, remove=True)
            raise

    def get_session(self, session_id: str) -> SessionSummary:
        return self._entry(session_id).session.summary()

    def list_sessions(self, include_exited: bool = True) -> ListSessionsResult:
        active = sum(e.session.running for e in self._entries.values())
        items = [e.session.summary() for e in self._entries.values() if include_exited or e.session.running]
        cap = min(self.settings.max_sessions, self.settings.max_retained_sessions)
        return ListSessionsResult(active_count=active, max_sessions=cap, sessions=items)

    async def read_output(self, session_id: str, cursor: int | None = None, max_chars: int = 32768,
                          wait_ms: int = 0, wait_for_regex: str | None = None, strip_ansi: bool = True) -> OutputChunk:
        session = self._entry(session_id).session
        chunk = await session.read_output(cursor, max_chars, wait_ms, wait_for_regex, strip_ansi)
        self._audit.log("session.read", "success", session_id=session_id, next_cursor=chunk.next_cursor)
        return chunk

    async def write_input(self, session_id: str, input: str, append_newline: bool = True,
                          wait_ms: int = 300, strip_ansi: bool = True) -> WriteInputResult:
        bounded(wait_ms, "wait_ms", 0, 30_000)
        entry = self._entry(session_id)
        async with entry.input_lock:
            suffix = self._input_policy(entry.partial, input)
            count = len(input) + int(append_newline)
            cursor = entry.session.end_cursor
            self._audit.log("session.input", "attempt", session_id=session_id, written_chars=count)
            entry.partial = "" if append_newline else suffix
            await entry.session.write_input(input, append_newline, 0, strip_ansi)
        output = await entry.session.read_output(cursor, 32768, wait_ms, None, strip_ansi) if wait_ms else None
        return WriteInputResult(session_id=session_id, written_chars=count, output=output)

    async def send_control(self, session_id: str, key: ControlKey, wait_ms: int = 200,
                           strip_ansi: bool = True) -> SendControlResult:
        bounded(wait_ms, "wait_ms", 0, 30_000)
        key = ControlKey(key)
        entry = self._entry(session_id)
        async with entry.input_lock:
            cursor = entry.session.end_cursor
            if key is ControlKey.ENTER and entry.partial:
                self._allow(self._policy.check_input(entry.partial))
            self._audit.log("session.control", "attempt", session_id=session_id, control=key.value)
            await entry.session.send_control(key)
            if key in (ControlKey.ENTER, ControlKey.CTRL_C):
                entry.partial = ""
            elif key is ControlKey.BACKSPACE:
                entry.partial = entry.partial[:-1]
            elif key is ControlKey.TAB:
                entry.partial = (entry.partial + "\t")[:self.settings.max_input_chars]
        output = await entry.session.read_output(cursor, 32768, wait_ms, None, strip_ansi) if wait_ms else None
        return SendControlResult(session_id=session_id, key=key, output=output)

    async def resize_session(self, session_id: str, cols: int, rows: int) -> SessionSummary:
        session = self._entry(session_id).session
        session.resize(cols, rows)
        self._audit.log("session.resized", "success", session_id=session_id, cols=cols, rows=rows)
        return session.summary()

    async def terminate_session(self, session_id: str, grace_ms: int = 1000, remove: bool = False) -> SessionSummary:
        entry = self._entry(session_id)
        result = await entry.session.terminate(grace_ms)
        entry.partial = ""
        if remove:
            self._entries.pop(session_id, None)
        self._audit.log("session.terminated", "success", session_id=session_id, status=result.status.value)
        return result

    async def _reap_loop(self) -> None:
        while True:
            await asyncio.sleep(5)
            for sid, entry in list(self._entries.items()):
                cause = entry.session.expiration(time.monotonic(), self.settings.max_lifetime_sec)
                if cause is not None:
                    try:
                        result = await entry.session.terminate(reason=SessionStatus.TIMED_OUT)
                        entry.partial = ""
                        self._audit.log("session.reaped", "success", session_id=sid, reason=cause, status=result.status.value)
                    except Exception:
                        _LOG.error("Could not reap session %s; will retry", sid)

    async def shutdown(self) -> None:
        self._closing = True
        async with self._admission:
            if self._reaper is not None:
                self._reaper.cancel()
                await asyncio.gather(self._reaper, return_exceptions=True)
                self._reaper = None
            # A single failed cleanup must not prevent other trees being killed.
            outcomes = await asyncio.gather(*(self.terminate_session(sid) for sid, e in self._entries.items()
                                              if e.session.running), return_exceptions=True)
            failures = [err for err in outcomes if isinstance(err, Exception)]
            if failures:
                raise ExceptionGroup("Terminal session shutdown failed", failures)
