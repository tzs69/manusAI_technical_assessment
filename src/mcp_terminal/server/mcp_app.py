"""MCP tool/resource adapter; transports, privilege checks and lifespan live elsewhere.

The transport-owned request_bearer must default to an empty string in HTTP
mode (including new SDK tasks). Only the trusted stdio runner may set None.
Never use ``token or None``: an empty HTTP credential must not select a local
authentication grant. HTTP should use the SDK's stateless_http mode.
"""

from __future__ import annotations

import json
from typing import Any

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ResourceError, ToolError
from mcp_types import CallToolResult, TextContent
from pydantic import ValidationError

from ..exceptions import AuthLockoutError, AuthRequiredError, McpTerminalError
from ..models import (
    AuthChallengeResult,
    AuthStatusResult,
    AuthVerifyResult,
    ControlKey,
    CreateSessionResult,
    ListSessionsResult,
    OutputChunk,
    SendControlResult,
    SessionSummary,
    WriteInputResult,
)
from ..security.auth import AuthManager
from ..sessions.manager import SessionManager
from . import request_bearer


# Messages and codes are deliberately allowlisted. Domain exceptions can carry
# commands, environment values, paths, session IDs, or arbitrary OS error text.
_ERRORS = {
    "AUTH_REQUIRED": "Authenticate using auth_request_challenge or the local login page, then retry.",
    "AUTH_LOCKED": "Authentication is locked. Wait retry_after_sec before requesting a new challenge.",
    "AUTH_BUSY": "Authentication capacity is temporarily exhausted. Retry later.",
    "AUTH_INVALID_CLIENT": "The transport identity is invalid. Ask the operator to check its configuration.",
    "POLICY_DENIED": "Command policy denied this operation. Use a permitted command or ask the operator to review policy.",
    "PATH_DENIED": "The working directory was rejected. Choose an existing directory inside an allowed workspace root.",
    "ENV_DENIED": "Environment overrides were rejected. Remove injection-sensitive variables and check configured size limits.",
    "PRIVILEGE_DENIED": "Privileged execution was refused. Restart the server under an unprivileged account.",
    "SECURITY_DENIED": "Security policy rejected this operation. Ask the operator to review the local audit log.",
    "SESSION_NOT_FOUND": "The session does not exist. Call list_sessions and use a current session ID.",
    "INVALID_SESSION_STATE": "This operation is not valid for the session state. Inspect get_session or create a new session.",
    "SESSION_LIMIT_REACHED": "The active session limit was reached. Terminate an existing session before creating another.",
    "INVALID_ARGUMENTS": "Arguments are invalid. Check the tool schema, required fields, types, and documented bounds.",
    "UNKNOWN_TOOL": "The tool is not registered. List available tools and use an advertised name.",
    "INTERNAL_ERROR": "The operation could not complete. Inspect session state before retrying; ask the operator to check local diagnostics.",
}


def _error_payload(exc: Exception) -> dict[str, Any]:
    """Build actionable errors without copying exception messages or inputs."""
    code = "INTERNAL_ERROR"
    details: dict[str, Any] = {}
    if isinstance(exc, McpTerminalError):
        code = exc.code if exc.code in _ERRORS else "SECURITY_DENIED"
        if isinstance(exc, (AuthRequiredError, AuthLockoutError)):
            details["locked"] = bool(getattr(exc, "locked", True))
            details["retry_after_sec"] = max(0, int(exc.retry_after_sec))
        if isinstance(exc, AuthRequiredError):
            details["login_url"] = exc.login_url
    elif isinstance(exc, (ValidationError, ValueError, TypeError)):
        code = "INVALID_ARGUMENTS"
    elif isinstance(exc, ToolError):
        # SDK argument validation happens before a tool body can catch it.
        # Never stringify ToolError: its cause can include rejected secrets.
        cause = exc.__cause__
        if isinstance(cause, ValidationError):
            code = "INVALID_ARGUMENTS"
    return {"error": code, "message": _ERRORS[code], "details": details}


def _tool_error(payload: dict[str, Any]) -> CallToolResult:
    return CallToolResult(
        content=[TextContent(type="text", text=json.dumps(payload))],
        structured_content=payload,
        is_error=True,
    )


class _TerminalMCPServer(MCPServer):
    """Sanitize validation/dispatch failures before the SDK can expose them."""

    async def call_tool(self, name: str, arguments: dict[str, Any], context: Any = None) -> Any:
        tool = self._tool_manager.get_tool(name)
        if tool is None:
            return _tool_error({"error": "UNKNOWN_TOOL", "message": _ERRORS["UNKNOWN_TOOL"], "details": {}})
        # The SDK's generated argument models ignore extras by default. Reject
        # them, notably plaintext-key or bearer arguments on auth_verify.
        if not isinstance(arguments, dict) or set(arguments) - set(tool.parameters.get("properties", {})):
            return _tool_error(_error_payload(ValueError()))
        try:
            result = await super().call_tool(name, arguments, context)
            # A failed proof is an expected AuthVerifyResult, but should still
            # be visible to clients that check only the protocol's isError bit.
            if (name == "auth_verify" and isinstance(result, CallToolResult) and result.structured_content
                    and result.structured_content.get("authenticated") is False):
                return result.model_copy(update={"is_error": True})
            return result
        except Exception as exc:
            # Tool.run wraps body exceptions. Unwrap only to classify known
            # exceptions, never to emit their text. Cancellation is BaseException
            # and intentionally propagates to preserve SDK/lifespan semantics.
            cause = exc
            while isinstance(cause, ToolError) and isinstance(cause.__cause__, Exception):
                cause = cause.__cause__
            return _tool_error(_error_payload(cause))

    async def read_resource(self, uri: Any, context: Any = None) -> Any:
        try:
            return await super().read_resource(uri, context)
        except Exception as exc:
            # Resource errors use MCP protocol errors, not tool is_error results.
            # Discard SDK wrappers as their text may contain the requested URI.
            cause = exc
            while isinstance(cause, ResourceError) and isinstance(cause.__cause__, Exception):
                cause = cause.__cause__
            raise ResourceError(json.dumps(_error_payload(cause))) from None


def create_mcp_server(auth: AuthManager, sessions: SessionManager, *, stdio: bool = False) -> MCPServer:
    """Register the frozen tool API; the caller owns runtime and transport setup."""
    server = _TerminalMCPServer(
        "mcp-terminal",
        instructions=(
            "Authenticate through the local browser login or HMAC challenge before using terminal tools. "
            "Never pass the master key to an MCP tool. Sessions persist between calls; read output with "
            "next_cursor and bounded long polls. Terminate sessions when finished. Workspace confinement "
            "applies at launch; OS permissions govern subsequent interactive shell actions."
        ),
    )

    def caller_token() -> str | None:
        # Even an SDK task running in a *new*, empty context cannot acquire
        # the implicit local grant unless this server was created for stdio.
        token = request_bearer.get()
        return token if stdio else (token or "")

    def require_auth() -> None:
        auth.require_authenticated(bearer_token=caller_token())

    @server.tool()
    async def auth_status() -> AuthStatusResult:
        """Inspect this caller's authentication, expiry, lockout, and browser login URL."""
        return auth.status(token=caller_token())

    @server.tool()
    async def auth_request_challenge() -> AuthChallengeResult:
        """Request a single-use 120-second challenge or browser login URL; never send the master key here."""
        return auth.create_challenge()

    @server.tool()
    async def auth_verify(challenge_id: str, hmac_response: str) -> AuthVerifyResult:
        """Verify hex HMAC-SHA256(master_key, UTF-8 nonce). Failure consumes the challenge and may lock login for 60s. No bearer is returned; HTTP clients obtain theirs via browser/HTTP login."""
        authenticated, issued_token, _message = auth.verify_hmac(challenge_id, hmac_response)
        # A successful verification rotates the grant, invalidating the inbound
        # bearer. Query expiry with the newly issued credential, never the old one.
        status = auth.status(token=issued_token if authenticated else caller_token())
        return AuthVerifyResult(
            authenticated=authenticated,
            message=("Authenticated. HTTP clients must obtain their bearer through the local login endpoint."
                     if authenticated else
                     "Verification failed. Wait retry_after_sec if locked, then request a new challenge."),
            expires_at=status.expires_at if authenticated else None,
            remaining_sec=status.remaining_sec if authenticated else 0,
            locked=status.locked,
            retry_after_sec=status.retry_after_sec,
        )

    @server.tool()
    async def auth_logout() -> AuthStatusResult:
        """Revoke only the current caller's grant immediately; lockout is not reset."""
        token = caller_token()
        auth.revoke(bearer_token=token)
        return auth.status(token=token)

    @server.tool()
    async def create_session(
        command: str | None = None,
        args: list[str] | None = None,
        cwd: str | None = None,
        env: dict[str, str] | None = None,
        cols: int = 120,
        rows: int = 36,
        idle_timeout_sec: int | None = None,
        name: str | None = None,
        initial_command: str | None = None,
        wait_ms: int = 500,
        strip_ansi: bool = True,
    ) -> CreateSessionResult:
        """Start a persistent PTY (default shell if command omitted) in an allowed workspace directory. Optional initial_command is sent with a newline. Bounds: cols 20..300, rows 5..120, wait_ms 0..30000. Returns session and initial output."""
        require_auth()
        return await sessions.create_session(
            command=command, args=args, cwd=cwd, env=env, cols=cols, rows=rows,
            idle_timeout_sec=idle_timeout_sec, name=name, initial_command=initial_command,
            wait_ms=wait_ms, strip_ansi=strip_ansi,
        )

    @server.tool()
    async def write_input(
        session_id: str, input: str, append_newline: bool = True,
        wait_ms: int = 300, strip_ansi: bool = True,
    ) -> WriteInputResult:
        """Write bounded text to a running PTY; append_newline submits a line. wait_ms 0..30000 collects output after writing (0 returns no output). Do not send credentials."""
        require_auth()
        return await sessions.write_input(session_id, input, append_newline, wait_ms, strip_ansi)

    @server.tool()
    async def read_output(
        session_id: str, cursor: int | None = None, max_chars: int = 32768,
        wait_ms: int = 0, wait_for_regex: str | None = None, strip_ansi: bool = True,
    ) -> OutputChunk:
        """Read incremental PTY output; reuse next_cursor on subsequent reads. A null cursor starts at oldest retained output; truncated signals overwritten data. Long-poll wait_ms 0..30000, optionally until a bounded regex matches."""
        require_auth()
        return await sessions.read_output(session_id, cursor, max_chars, wait_ms, wait_for_regex, strip_ansi)

    @server.tool()
    async def send_control(
        session_id: str, key: ControlKey, wait_ms: int = 200, strip_ansi: bool = True,
    ) -> SendControlResult:
        """Send a control key (including ctrl_c to interrupt a foreground command without terminating its shell). Optionally collect output with wait_ms 0..30000; 0 returns no output."""
        require_auth()
        return await sessions.send_control(session_id, key, wait_ms, strip_ansi)

    @server.tool()
    async def resize_session(session_id: str, cols: int, rows: int) -> SessionSummary:
        """Resize a running PTY to cols 20..300 and rows 5..120; return its updated summary."""
        require_auth()
        return await sessions.resize_session(session_id, cols, rows)

    @server.tool()
    async def get_session(session_id: str) -> SessionSummary:
        """Inspect one session's live status, PID, exit code, workspace directory, timestamps, and buffer cursors."""
        require_auth()
        return sessions.get_session(session_id)

    @server.tool()
    async def list_sessions(include_exited: bool = True) -> ListSessionsResult:
        """List retained sessions and active/capacity counts; set include_exited false to show only running sessions."""
        require_auth()
        return sessions.list_sessions(include_exited)

    @server.tool()
    async def terminate_session(
        session_id: str, grace_ms: int = 1000, remove: bool = False,
    ) -> SessionSummary:
        """Terminate the entire process tree after a bounded graceful wait. Return final summary; remove=true also forgets retained session/output. Use send_control(ctrl_c) for interruption instead."""
        require_auth()
        return await sessions.terminate_session(session_id, grace_ms, remove)

    @server.resource(
        "terminal://sessions", mime_type="application/json",
        description="Authenticated JSON array of all retained terminal session summaries.",
    )
    async def sessions_resource() -> str:
        require_auth()
        return json.dumps([item.model_dump(mode="json") for item in sessions.list_sessions().sessions])

    @server.resource(
        "terminal://sessions/{session_id}/status", mime_type="application/json",
        description="Authenticated JSON summary of one terminal session's live status and metadata.",
    )
    async def session_status_resource(session_id: str) -> str:
        require_auth()
        return sessions.get_session(session_id).model_dump_json()

    return server
