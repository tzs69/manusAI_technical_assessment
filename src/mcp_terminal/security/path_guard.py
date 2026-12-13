"""Validate session launch directories, not subsequent shell filesystem access.

This is an API launch boundary, not a chroot or an OS sandbox. Filesystem
permissions still govern an interactive shell after it has been launched.
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import NoReturn

from ..config import Settings
from ..exceptions import SecurityError
from .audit import AuditLogger


_DRIVE = re.compile(r"^[A-Za-z]:")
_RESERVED = re.compile(r"^(?:CON|NUL|AUX|PRN|CONIN\$|CONOUT\$|CLOCK\$|COM[1-9¹²³]|LPT[1-9¹²³])$", re.IGNORECASE)


class PathGuard:
    """Fail closed on invalid roots, ambiguous paths, and launch-time escapes."""

    def __init__(self, settings: Settings, audit: AuditLogger | None = None) -> None:
        self.audit = AuditLogger(settings) if audit is None else audit
        if not settings.allowed_roots:
            self._deny(None, "At least one allowed root is required.")
        # Freeze canonical boundaries; never recanonicalize them into a new jail.
        roots: list[Path] = []
        for root in settings.allowed_roots:
            raw = os.fspath(root)
            normalized = self._validate_syntax(raw)
            resolved = self._resolve_directory(normalized, raw)
            if resolved not in roots:
                roots.append(resolved)
        self.allowed_roots = tuple(roots)

    def _deny(self, path: object, reason: str) -> NoReturn:
        self.audit.log("path.denied", "denied", path=path, reason=reason)
        raise SecurityError(reason, code="PATH_DENIED")

    def _validate_syntax(self, raw: str) -> str:
        """Check Windows spellings even on POSIX, before OS normalization."""
        if not isinstance(raw, str) or not raw:
            self._deny(raw, "Directory path must be a non-empty string.")
        if "\x00" in raw:
            self._deny(raw, "Null bytes are not permitted in directory paths.")
        # Treat both separators alike for security checks: /\\ and \\/ are
        # UNC/device spellings too, not just the conventional double backslash.
        normalized = raw.replace("\\", "/")
        if normalized.startswith("//"):
            self._deny(raw, "UNC and Windows device paths are not permitted.")
        if raw.startswith("\\"):
            self._deny(raw, "Drive-less Windows rooted paths are not permitted.")

        drive = bool(_DRIVE.match(normalized))
        if drive:
            if len(normalized) < 3 or normalized[2] != "/":
                self._deny(raw, "Drive-relative paths are not permitted.")
            if os.name != "nt":
                self._deny(raw, "Windows drive paths are not valid on this platform.")
            components = normalized[3:].split("/")
        else:
            if os.name == "nt" and normalized.startswith("/"):
                self._deny(raw, "Drive-less Windows rooted paths are not permitted.")
            components = normalized.split("/")

        for component in components:
            if not component or component == ".":
                continue
            if component == "..":
                self._deny(raw, "Parent traversal is not permitted.")
            if component.endswith((".", " ")):
                self._deny(raw, "Trailing-dot and trailing-space aliases are not permitted.")
            if ":" in component:
                self._deny(raw, "Alternate data streams and extra colons are not permitted.")
            if any(ord(char) < 32 or char in '<>"|?*' for char in component):
                self._deny(raw, "Invalid Windows path characters are not permitted.")
            # Device names remain reserved with extensions or spaces before an
            # extension (for example NUL.txt and CON .txt).
            basename = component.split(".", 1)[0].rstrip(" ")
            if _RESERVED.fullmatch(basename):
                self._deny(raw, "Reserved Windows device names are not permitted.")
        return normalized

    def _resolve_directory(self, candidate: str | Path, requested: object) -> Path:
        try:
            resolved = Path(os.path.realpath(candidate, strict=True))
            # A junction/symlink can resolve to a disallowed Windows namespace
            # or alias even if the original spelling was innocuous.
            self._validate_syntax(str(resolved))
            if not resolved.is_dir():
                self._deny(requested, "Directory path must resolve to an existing directory.")
            return resolved
        except (OSError, ValueError, RuntimeError) as exc:
            # Do not expose OS error text, which may contain unrelated paths.
            self._deny(requested, f"Directory cannot be resolved safely ({type(exc).__name__}).")

    def validate_cwd(self, cwd: str | None) -> Path:
        """Return an existing canonical directory inside an allowed root.

        Safe relative paths are anchored to the first canonical root, never to
        the server's mutable process CWD. Even the default is resolved anew to
        detect deletion or replacement since construction. Checks cannot remove
        filesystem TOCTOU races; OS isolation is required for a stronger jail.
        """
        if cwd is None:
            candidate = self.allowed_roots[0]
        else:
            normalized = self._validate_syntax(cwd)
            candidate = Path(normalized)
            if not candidate.is_absolute():
                candidate = self.allowed_roots[0] / candidate
        resolved = self._resolve_directory(candidate, cwd)
        for root in self.allowed_roots:
            if resolved.is_relative_to(root):
                # Windows also supports case-sensitive directories. pathlib's
                # case-insensitive comparison alone cannot distinguish their siblings.
                depth = len(resolved.parts) - len(root.parts)
                ancestor = resolved.parents[depth - 1] if depth else resolved
                try:
                    if ancestor.samefile(root):
                        return resolved
                except OSError:
                    self._deny(cwd, "Cannot verify the identity of the workspace root.")
        self._deny(cwd, "Directory is outside the allowed workspace roots.")
