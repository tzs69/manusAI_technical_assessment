"""Shared Pydantic v2 data models and enums for mcp-terminal."""

from __future__ import annotations

from enum import Enum

from pydantic import BaseModel, Field


class SessionStatus(str, Enum):
    RUNNING = "running"
    EXITED = "exited"
    TERMINATED = "terminated"
    TIMED_OUT = "timed_out"


class ControlKey(str, Enum):
    CTRL_C = "ctrl_c"
    CTRL_D = "ctrl_d"
    CTRL_Z = "ctrl_z"
    ENTER = "enter"
    TAB = "tab"
    ESCAPE = "escape"
    UP = "up"
    DOWN = "down"
    LEFT = "left"
    RIGHT = "right"
    BACKSPACE = "backspace"


CONTROL_KEY_SEQUENCES: dict[ControlKey, str] = {
    ControlKey.CTRL_C: "\x03",
    ControlKey.CTRL_D: "\x04",
    ControlKey.CTRL_Z: "\x1a",
    ControlKey.ENTER: "\r",
    ControlKey.TAB: "\t",
    ControlKey.ESCAPE: "\x1b",
    ControlKey.UP: "\x1b[A",
    ControlKey.DOWN: "\x1b[B",
    ControlKey.RIGHT: "\x1b[C",
    ControlKey.LEFT: "\x1b[D",
    ControlKey.BACKSPACE: "\x7f",
}


class SessionSummary(BaseModel):
    """Metadata and live status snapshot of a terminal session."""

    session_id: str
    name: str | None = None
    status: SessionStatus
    command: str
    cwd: str
    pid: int | None = None
    cols: int
    rows: int
    exit_code: int | None = None
    created_at: str
    last_activity_at: str
    ended_at: str | None = None
    buffer_start_cursor: int = 0
    buffer_end_cursor: int = 0
    idle_timeout_sec: int


class OutputChunk(BaseModel):
    """Incremental cursor-indexed output read from a terminal session."""

    session_id: str
    output: str
    start_cursor: int
    next_cursor: int
    truncated: bool = False
    matched_regex: bool | None = None
    status: SessionStatus
    exit_code: int | None = None


class CreateSessionResult(BaseModel):
    """Return payload for create_session."""

    session: SessionSummary
    initial_output: OutputChunk


class WriteInputResult(BaseModel):
    """Return payload for write_input."""

    session_id: str
    written_chars: int
    output: OutputChunk | None = None


class SendControlResult(BaseModel):
    """Return payload for send_control."""

    session_id: str
    key: ControlKey
    output: OutputChunk | None = None


class ListSessionsResult(BaseModel):
    """Return payload for list_sessions."""

    active_count: int
    max_sessions: int
    sessions: list[SessionSummary] = Field(default_factory=list)


class AuthStatusResult(BaseModel):
    """Return payload for auth_status."""

    auth_required: bool
    authenticated: bool
    expires_at: str | None = None
    remaining_sec: int = 0
    locked: bool = False
    retry_after_sec: int = 0
    login_url: str | None = None


class AuthChallengeResult(BaseModel):
    """Return payload for auth_request_challenge."""

    challenge_id: str
    nonce: str
    expires_at: str
    login_url: str | None = None
    instructions: str


class AuthVerifyResult(BaseModel):
    """Return payload for auth_verify."""

    authenticated: bool
    message: str
    expires_at: str | None = None
    remaining_sec: int = 0
    locked: bool = False
    retry_after_sec: int = 0


class PolicyDecision(BaseModel):
    """Result returned by CommandPolicyEngine."""

    allowed: bool
    reason: str | None = None
    rule: str | None = None
