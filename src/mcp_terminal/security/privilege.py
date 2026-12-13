"""Fail-closed OS privilege checks for startup and every session launch.

This guard only inspects the current process; it never requests elevation.
The process token inherited by children, not account membership in a different
token, determines elevation. A deny-only group cannot grant admin rights.
"""

from __future__ import annotations

import ctypes
import os
from ctypes import wintypes
from typing import Any, Protocol

from ..exceptions import PrivilegeError


class _AuditLogger(Protocol):
    def log(self, event: str, outcome: str, **fields: Any) -> Any: ...


class _SidAndAttributes(ctypes.Structure):
    _fields_ = [("Sid", ctypes.c_void_p), ("Attributes", wintypes.DWORD)]


class _TokenGroups(ctypes.Structure):
    _fields_ = [("GroupCount", wintypes.DWORD), ("Groups", _SidAndAttributes * 1)]


_TOKEN_QUERY = 0x0008
_TOKEN_USER = 1
_TOKEN_GROUPS = 2
_TOKEN_ELEVATION = 20
_ERROR_INSUFFICIENT_BUFFER = 122
_WIN_LOCAL_SYSTEM_SID = 22
_WIN_BUILTIN_ADMINISTRATORS_SID = 26
_SE_GROUP_USE_FOR_DENY_ONLY = 0x10
_MAX_TOKEN_BYTES = 1024 * 1024


def _windows_privilege() -> tuple[bool, str]:
    """Inspect the *process* token, not an impersonating thread's identity."""
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)

    get_process = kernel32.GetCurrentProcess
    get_process.argtypes = []
    get_process.restype = wintypes.HANDLE
    close_handle = kernel32.CloseHandle
    close_handle.argtypes = [wintypes.HANDLE]
    close_handle.restype = wintypes.BOOL
    open_token = advapi32.OpenProcessToken
    open_token.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
    open_token.restype = wintypes.BOOL
    get_info = advapi32.GetTokenInformation
    get_info.argtypes = [
        wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p,
        wintypes.DWORD, ctypes.POINTER(wintypes.DWORD),
    ]
    get_info.restype = wintypes.BOOL
    valid_sid = advapi32.IsValidSid
    valid_sid.argtypes = [ctypes.c_void_p]
    valid_sid.restype = wintypes.BOOL
    well_known_sid = advapi32.IsWellKnownSid
    well_known_sid.argtypes = [ctypes.c_void_p, ctypes.c_int]
    well_known_sid.restype = wintypes.BOOL

    token = wintypes.HANDLE()
    try:
        process = get_process()
        if not process:
            raise OSError("GetCurrentProcess returned no handle")
        if not open_token(process, _TOKEN_QUERY, ctypes.byref(token)) or not token.value:
            raise OSError("OpenProcessToken failed")

        elevation = wintypes.DWORD()
        returned = wintypes.DWORD()
        if not get_info(
            token, _TOKEN_ELEVATION, ctypes.byref(elevation),
            ctypes.sizeof(elevation), ctypes.byref(returned),
        ):
            raise OSError("TokenElevation query failed")
        if returned.value != ctypes.sizeof(elevation) or elevation.value not in (0, 1):
            raise ValueError("Ambiguous TokenElevation result")
        if elevation.value == 1:
            return True, "Windows process token is elevated"

        def query(info_class: int) -> tuple[Any, int]:
            size = wintypes.DWORD()
            ctypes.set_last_error(0)
            success = get_info(token, info_class, None, 0, ctypes.byref(size))
            if success or ctypes.get_last_error() != _ERROR_INSUFFICIENT_BUFFER:
                raise OSError("Token information size query failed")
            if not 0 < size.value <= _MAX_TOKEN_BYTES:
                raise ValueError("Invalid token information size")
            capacity = size.value
            buffer = ctypes.create_string_buffer(capacity)
            if not get_info(token, info_class, buffer, capacity, ctypes.byref(size)):
                raise OSError("Token information query failed")
            if not 0 < size.value <= capacity:
                raise ValueError("Invalid token information result length")
            return buffer, size.value

        def sid_matches(buffer: Any, length: int, sid: int | None, kind: int) -> bool:
            # Check all SID bytes are inside the returned buffer before passing
            # a native pointer to a SID API. SID headers are eight bytes long.
            base = ctypes.addressof(buffer)
            if sid is None or not base <= sid <= base + length - 8:
                raise ValueError("Token SID pointer is outside its buffer")
            offset = sid - base
            header = ctypes.string_at(sid, 8)
            if header[0] != 1 or header[1] > 15:
                raise ValueError("Invalid token SID header")
            if offset + 8 + 4 * header[1] > length:
                raise ValueError("Truncated token SID")
            if not valid_sid(sid):
                raise ValueError("Invalid token SID")
            return bool(well_known_sid(sid, kind))

        user_buffer, user_length = query(_TOKEN_USER)
        if user_length < ctypes.sizeof(_SidAndAttributes):
            raise ValueError("Truncated TokenUser")
        user = _SidAndAttributes.from_buffer(user_buffer)
        if sid_matches(user_buffer, user_length, user.Sid, _WIN_LOCAL_SYSTEM_SID):
            return True, "Windows process user is SYSTEM (S-1-5-18)"

        groups_buffer, groups_length = query(_TOKEN_GROUPS)
        offset = _TokenGroups.Groups.offset
        if groups_length < offset:
            raise ValueError("Truncated TokenGroups")
        count = wintypes.DWORD.from_buffer(groups_buffer).value
        entry_size = ctypes.sizeof(_SidAndAttributes)
        if count > (groups_length - offset) // entry_size:
            raise ValueError("Invalid TokenGroups count")
        for index in range(count):
            group = _SidAndAttributes.from_buffer(groups_buffer, offset + index * entry_size)
            # UAC filtering retains the Administrators SID for deny ACEs only.
            # Fail closed on all admin memberships except that explicit case.
            if sid_matches(groups_buffer, groups_length, group.Sid, _WIN_BUILTIN_ADMINISTRATORS_SID):
                if not group.Attributes & _SE_GROUP_USE_FOR_DENY_ONLY:
                    return True, "Windows process token has administrative group rights"
        return False, "Windows process token is non-elevated, non-administrative and non-SYSTEM"
    finally:
        # GetCurrentProcess supplies a pseudo-handle; only the owned token is
        # closed. A cleanup failure also denies execution via the caller.
        if token.value and not close_handle(token):
            raise OSError("CloseHandle failed for process token")


class PrivilegeGuard:
    """Require a provably unprivileged process without settings or caching."""

    def is_privileged(self) -> tuple[bool, str]:
        """Return (deny, reason); unknown or failed checks always return True."""
        try:
            if os.name == "nt":
                return _windows_privilege()
            if os.name == "posix":
                uid = os.getuid()
                euid = os.geteuid()
                if type(uid) is not int or type(euid) is not int or uid < 0 or euid < 0:
                    raise ValueError("Invalid POSIX uid/euid result")
                if uid == 0 or euid == 0:
                    return True, "POSIX real or effective user is root"
                return False, "POSIX real and effective users are non-root"
            return True, "Unsupported operating system; cannot establish unprivileged execution"
        except Exception as exc:
            # Do not expose arbitrary exception messages to structured logs.
            return True, f"Cannot establish unprivileged execution ({type(exc).__name__})"

    def assert_unprivileged(self, audit: _AuditLogger | None = None) -> None:
        """Raise PrivilegeError on privilege or uncertainty, even if audit fails."""
        try:
            privileged, reason = self.is_privileged()
            if type(privileged) is not bool or not isinstance(reason, str) or not reason:
                raise ValueError("Ambiguous privilege check result")
        except Exception as exc:
            privileged = True
            reason = f"Cannot establish unprivileged execution ({type(exc).__name__})"
        if not privileged:
            return
        error = PrivilegeError(
            f"Unprivileged execution required: {reason}", details={"reason": reason},
        )
        if audit is not None:
            try:
                audit.log("security.privilege_denied", "denied", reason=reason)
            except Exception as exc:
                # Logging must never mask the denial or allow startup/spawn.
                raise error from exc
        raise error
