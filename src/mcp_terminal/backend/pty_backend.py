"""Real Windows ConPTY and POSIX PTY backend with a synchronous public API."""

from __future__ import annotations

import codecs
import errno
import os
from pathlib import Path
import select
import struct
import subprocess
import threading
import time

from .base import ProcessHandle
from . import process_tree


def _dimensions(cols: int, rows: int) -> None:
    if (isinstance(cols, bool) or isinstance(rows, bool)
            or not isinstance(cols, int) or not isinstance(rows, int)
            or not 20 <= cols <= 300 or not 5 <= rows <= 120):
        raise ValueError("PTY dimensions must be cols 20..300 and rows 5..120")


def _resolve_executable(command: str, cwd: str, env: dict[str, str]) -> str:
    """Search only the supplied environment; never implicit CWD/host PATH.

    Explicit relative paths are resolved against the validated launch directory.
    Windows batch files are rejected: callers must explicitly choose a shell,
    whose arguments remain subject to the session's command policy.
    """
    windows = os.name == "nt"
    if windows and command.startswith(("\\\\", "\\\\?\\", "\\\\.\\")):
        raise ValueError("UNC/device executable paths are not supported")
    explicit = os.path.isabs(command) or bool(os.path.dirname(command))
    if windows and os.path.splitdrive(command)[0] and not os.path.isabs(command):
        raise ValueError("drive-relative executable paths are ambiguous")
    if explicit:
        candidates = [Path(command) if os.path.isabs(command) else Path(cwd) / command]
    else:
        path = next((v for k, v in env.items() if k.upper() == "PATH"), "") if windows else env.get("PATH", "")
        candidates = []
        for directory in path.split(os.pathsep):
            # Empty and relative PATH entries would implicitly trust launch CWD.
            if directory and os.path.isabs(directory):
                candidates.append(Path(directory) / command)
    for candidate in candidates:
        variants = [candidate]
        if windows and not candidate.suffix:
            variants = [candidate.with_suffix(".exe"), candidate.with_suffix(".com")]
        for variant in variants:
            if windows and variant.suffix.lower() not in {".exe", ".com"}:
                continue
            if variant.is_file() and (windows or os.access(variant, os.X_OK)):
                resolved = str(variant.resolve(strict=True))
                if windows and resolved.startswith("\\\\"):
                    raise ValueError("UNC executable paths are not supported")
                return resolved
    raise FileNotFoundError(f"executable not found in supplied PATH: {command}")


class PtyBackend:
    """Spawn argv directly, with exactly the provided environment (even empty)."""

    def spawn(self, argv: list[str], cwd: str, env: dict[str, str], cols: int, rows: int) -> ProcessHandle:
        if not isinstance(argv, list) or not argv or not argv[0]:
            raise ValueError("argv must be a nonempty list with an executable")
        if any(not isinstance(arg, str) or "\0" in arg for arg in argv):
            raise ValueError("argv elements must be NUL-free strings")
        if not isinstance(cwd, str) or "\0" in cwd or not Path(cwd).is_dir():
            raise ValueError("cwd must be an existing directory")
        if not isinstance(env, dict):
            raise TypeError("env must be a dictionary")
        seen = set()
        for key, value in env.items():
            if (not isinstance(key, str) or not key or "=" in key or "\0" in key
                    or not isinstance(value, str) or "\0" in value):
                raise ValueError("invalid environment key/value")
            normalized = key.upper() if os.name == "nt" else key
            if normalized in seen:
                raise ValueError("duplicate case-insensitive environment key")
            seen.add(normalized)
        _dimensions(cols, rows)
        cwd = str(Path(cwd).resolve(strict=True))
        executable = _resolve_executable(argv[0], cwd, env)
        arguments = [executable, *argv[1:]]
        if os.name == "nt":
            return _WindowsHandle(arguments, cwd, dict(env), cols, rows)
        return _PosixHandle(arguments, cwd, dict(env), cols, rows)


class _WindowsHandle:
    def __init__(self, argv, cwd, env, cols, rows):
        from winpty import Backend, PTY
        self._state_lock = threading.RLock()
        self._read_lock = threading.Lock()
        self._write_lock = threading.Lock()
        self._terminate_lock = threading.Lock()
        self._pending = ""
        self._eof = False
        self._code = None
        self._terminated = False
        self._job = process_tree._WindowsJob()
        self._pty = PTY(cols, rows, backend=Backend.ConPTY)
        # PtyProcess.spawn does `env = env or os.environ`, so it is intentionally
        # not used. CreateProcess environment blocks always have two final NULs.
        block = "\0".join(f"{k}={v}" for k, v in sorted(env.items(), key=lambda pair: pair[0].upper())) + "\0\0"
        try:
            spawned = self._pty.spawn(
                argv[0], cmdline=" " + subprocess.list2cmdline(argv[1:]), cwd=cwd, env=block
            )
            if not spawned:
                raise RuntimeError("ConPTY spawn failed")
            self._pid = int(self._pty.pid)
            # Retain the native process object even after draining/closing PTY.
            # Windows cannot reuse its PID while this handle remains open.
            self._process_handle = process_tree._retain_process_handle(self._pty.fd)
            self._job.assign(self._pid)
        except BaseException:
            if getattr(self, "_pid", None):
                try:
                    process_tree.kill_process_tree(self._pid, 0)
                finally:
                    self._job.close()
            else:
                self._job.close()
            self._pty = None
            raise

    @property
    def pid(self) -> int:
        return self._pid

    def _poll(self) -> int | None:
        with self._state_lock:
            if self._code is None:
                code = process_tree._windows_exit_code(self._process_handle)
                if code is not None:
                    # Job assignment occurs immediately after native spawn, but
                    # any children born before assignment are not retroactively
                    # enrolled. Snapshot/taskkill covers those on natural exit.
                    if not self._terminated:
                        process_tree.kill_process_tree(self.pid, 0)
                    self._job.terminate()
                    self._job.close()
                    self._code = int(code)
            return self._code

    def is_alive(self) -> bool:
        with self._state_lock:
            return self._poll() is None

    def exit_code(self) -> int | None:
        return self._poll()

    def read(self, max_chars: int = 4096) -> str:
        if isinstance(max_chars, bool) or not isinstance(max_chars, int) or max_chars <= 0:
            raise ValueError("max_chars must be positive")
        with self._read_lock:
            if self._pending:
                result, self._pending = self._pending[:max_chars], self._pending[max_chars:]
                return result
            if self._eof:
                return ""
            while True:
                pipe_closed = False
                try:
                    text = self._pty.read(blocking=False)
                except Exception:
                    # Native pipe closure is EOF only after confirmed exit;
                    # don't mask a live PTY error as successful completion.
                    if self.is_alive():
                        raise
                    self._poll()
                    text = ""
                    pipe_closed = True
                if text:
                    self._pending = text[max_chars:]
                    return text[:max_chars]
                alive = self.is_alive()
                if not alive:
                    # ConPTY emits output asynchronously after the process exits.
                    # Do NOT gate reads on isalive()/iseof() before draining it.
                    if pipe_closed or self._pty.iseof():
                        self._poll()
                        self._eof = True
                        with self._state_lock:
                            self._job.close()
                            self._pty = None
                        return ""
                time.sleep(0.01)

    def write(self, data: str) -> None:
        if not isinstance(data, str):
            raise TypeError("data must be text")
        with self._write_lock, self._state_lock:
            if not self.is_alive():
                raise EOFError("process has exited")
            if data:
                self._pty.write(data)

    def resize(self, cols: int, rows: int) -> None:
        _dimensions(cols, rows)
        with self._state_lock:
            if not self.is_alive():
                raise EOFError("process has exited")
            self._pty.set_size(cols, rows)

    def terminate(self, grace_ms: int = 1000) -> int | None:
        # Always call tree cleanup, even if root has already exited: children
        # must not be skipped merely because is_alive is false.
        process_tree._validate(self.pid, grace_ms)
        with self._terminate_lock:
            if self._terminated:
                return self._poll()
            try:
                process_tree.kill_process_tree(self.pid, grace_ms)
            finally:
                with self._state_lock:
                    self._job.terminate()
                    self._job.close()
            self._terminated = True
            return self._poll()


    def __del__(self):
        job = getattr(self, "_job", None)
        if job is not None:
            job.close()
        handle = getattr(self, "_process_handle", None)
        if handle:
            process_tree._kernel.CloseHandle(handle)
            self._process_handle = None


class _PosixHandle:
    def __init__(self, argv, cwd, env, cols, rows):
        import fcntl
        import pty
        import termios
        self._state_lock = threading.RLock()
        self._read_lock = threading.Lock()
        self._write_lock = threading.Lock()
        self._terminate_lock = threading.Lock()
        self._decoder = codecs.getincrementaldecoder("utf-8")("replace")
        self._pending = ""
        self._eof = False
        self._terminated = False
        master, slave = pty.openpty()
        self._master = master
        try:
            fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
            # setsid is performed by subprocess before this minimal ioctl hook.
            # A controlling terminal is necessary for shell job control/Ctrl-C.
            def controlling_terminal():
                fcntl.ioctl(0, termios.TIOCSCTTY, 0)
            self._process = subprocess.Popen(
                argv, executable=argv[0], stdin=slave, stdout=slave, stderr=slave,
                cwd=cwd, env=env, close_fds=True, start_new_session=True,
                preexec_fn=controlling_terminal,
            )
            self._pid = self._process.pid
            os.set_blocking(master, False)
        except BaseException:
            os.close(master)
            self._master = None
            raise
        finally:
            os.close(slave)

    @property
    def pid(self) -> int:
        return self._pid

    def is_alive(self) -> bool:
        return self.exit_code() is None

    def exit_code(self) -> int | None:
        code = self._process.poll()
        if code is not None and not self._terminated:
            with self._terminate_lock:
                if not self._terminated:
                    # A shell may exit leaving children holding the slave open.
                    process_tree.kill_process_tree(self.pid, 0)
                    self._terminated = True
        return code

    def _finish(self) -> str:
        self._eof = True
        with self._state_lock:
            if self._master is not None:
                os.close(self._master)
                self._master = None
        return self._decoder.decode(b"", final=True)

    def read(self, max_chars: int = 4096) -> str:
        if isinstance(max_chars, bool) or not isinstance(max_chars, int) or max_chars <= 0:
            raise ValueError("max_chars must be positive")
        with self._read_lock:
            while not self._pending and not self._eof:
                self.exit_code()
                ready, _, _ = select.select([self._master], [], [], 0.05)
                if not ready:
                    continue
                try:
                    raw = os.read(self._master, min(max_chars * 4, 65536))
                except OSError as exc:
                    if exc.errno in (errno.EAGAIN, errno.EINTR):
                        continue
                    if exc.errno != errno.EIO:
                        raise
                    raw = b""
                self._pending += self._decoder.decode(raw) if raw else self._finish()
            result, self._pending = self._pending[:max_chars], self._pending[max_chars:]
            return result

    def write(self, data: str) -> None:
        if not isinstance(data, str):
            raise TypeError("data must be text")
        with self._write_lock:
            if not self.is_alive():
                raise EOFError("process has exited")
            remaining = memoryview(data.encode("utf-8"))
            while remaining:
                try:
                    written = os.write(self._master, remaining)
                except BlockingIOError:
                    select.select([], [self._master], [], 0.05)
                    if not self.is_alive():
                        raise EOFError("process has exited")
                    continue
                remaining = remaining[written:]

    def resize(self, cols: int, rows: int) -> None:
        import fcntl
        import termios
        _dimensions(cols, rows)
        with self._state_lock:
            if not self.is_alive():
                raise EOFError("process has exited")
            fcntl.ioctl(self._master, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))

    def terminate(self, grace_ms: int = 1000) -> int | None:
        process_tree._validate(self.pid, grace_ms)
        with self._terminate_lock:
            if not self._terminated:
                process_tree.kill_process_tree(self.pid, grace_ms)
                self._terminated = True
            return self._process.wait(timeout=5)

    def __del__(self):
        master = getattr(self, "_master", None)
        if master is not None:
            os.close(master)
