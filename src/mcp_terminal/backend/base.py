"""Synchronous PTY contracts; readers run in a dedicated session thread."""

from typing import Protocol, runtime_checkable


@runtime_checkable
class ProcessHandle(Protocol):
    """A running process whose output remains readable after process exit.

    ``read`` blocks until output or EOF; it never returns an empty string merely
    because a live process is temporarily quiet. Methods may be called from
    separate reader and session threads. ``terminate`` is idempotent.
    """

    @property
    def pid(self) -> int: ...

    def read(self, max_chars: int = 4096) -> str: ...

    def write(self, data: str) -> None: ...

    def resize(self, cols: int, rows: int) -> None: ...

    def is_alive(self) -> bool: ...

    def exit_code(self) -> int | None: ...

    def terminate(self, grace_ms: int = 1000) -> int | None: ...


@runtime_checkable
class ProcessBackend(Protocol):
    def spawn(
        self, argv: list[str], cwd: str, env: dict[str, str], cols: int, rows: int
    ) -> ProcessHandle: ...
