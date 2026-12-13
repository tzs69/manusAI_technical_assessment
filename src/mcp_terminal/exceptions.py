"""Shared exception hierarchy for mcp-terminal."""

from __future__ import annotations

from typing import Any


class McpTerminalError(Exception):
    """Base error with machine-readable error code and structured details."""

    def __init__(
        self,
        message: str,
        *,
        code: str = "INTERNAL_ERROR",
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.code = code
        self.details: dict[str, Any] = details or {}

    def to_dict(self) -> dict[str, Any]:
        return {
            "error": self.code,
            "message": self.message,
            "details": self.details,
        }


class SecurityError(McpTerminalError):
    """Raised when a path, env, policy, or transport security rule rejects an action."""

    def __init__(
        self,
        message: str,
        *,
        code: str = "SECURITY_DENIED",
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message, code=code, details=details)


class PrivilegeError(SecurityError):
    """Raised when the server detects root/Administrator elevation and refuses to run."""

    def __init__(self, message: str, *, details: dict[str, Any] | None = None) -> None:
        super().__init__(message, code="PRIVILEGE_DENIED", details=details)


class AuthRequiredError(SecurityError):
    """Raised when an unauthenticated or expired client attempts a gated terminal action."""

    def __init__(
        self,
        message: str,
        *,
        login_url: str | None = None,
        locked: bool = False,
        retry_after_sec: int = 0,
        challenge_id: str | None = None,
        nonce: str | None = None,
    ) -> None:
        details: dict[str, Any] = {
            "login_url": login_url,
            "locked": locked,
            "retry_after_sec": retry_after_sec,
        }
        if challenge_id is not None:
            details["challenge_id"] = challenge_id
        if nonce is not None:
            details["nonce"] = nonce
        super().__init__(message, code="AUTH_REQUIRED", details=details)
        self.login_url = login_url
        self.locked = locked
        self.retry_after_sec = retry_after_sec
        self.challenge_id = challenge_id
        self.nonce = nonce


class AuthLockoutError(SecurityError):
    """Raised when authentication is temporarily locked after a failed verification."""

    def __init__(self, retry_after_sec: int, message: str | None = None) -> None:
        msg = message or f"Authentication temporarily locked. Retry after {retry_after_sec}s."
        super().__init__(
            msg,
            code="AUTH_LOCKED",
            details={"locked": True, "retry_after_sec": retry_after_sec},
        )
        self.retry_after_sec = retry_after_sec


class SessionNotFoundError(McpTerminalError):
    """Raised when a session_id does not exist."""

    def __init__(self, session_id: str) -> None:
        super().__init__(
            f"Terminal session not found: {session_id}",
            code="SESSION_NOT_FOUND",
            details={"session_id": session_id},
        )


class SessionStateError(McpTerminalError):
    """Raised when an operation is invalid for the session's current lifecycle state."""

    def __init__(self, session_id: str, status: str, action: str) -> None:
        super().__init__(
            f"Cannot {action} session '{session_id}' while status is '{status}'.",
            code="INVALID_SESSION_STATE",
            details={"session_id": session_id, "status": status, "action": action},
        )


class SessionLimitError(McpTerminalError):
    """Raised when the maximum concurrent active session cap is reached."""

    def __init__(self, active_count: int, max_sessions: int) -> None:
        super().__init__(
            f"Active session limit reached ({active_count}/{max_sessions}). Terminate an existing session first.",
            code="SESSION_LIMIT_REACHED",
            details={"active_count": active_count, "max_sessions": max_sessions},
        )
