"""Configuration contract loaded from environment variables and optional JSON policy file."""

from __future__ import annotations

import json
import os
import secrets
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

PolicyMode = Literal["interactive", "allowlist"]


def _parse_bool(raw: str | None, default: bool) -> bool:
    if raw is None or not raw.strip():
        return default
    normalized = raw.strip().lower()
    if normalized in {"1", "true", "yes", "on"}:
        return True
    if normalized in {"0", "false", "no", "off"}:
        return False
    raise ValueError(f"Invalid boolean configuration value: {raw!r}")


def _parse_int(raw: str | None, default: int, *, minimum: int | None = None, maximum: int | None = None) -> int:
    if raw is None or not raw.strip():
        val = default
    else:
        val = int(raw.strip())
    if minimum is not None and val < minimum:
        raise ValueError(f"Configuration value {val} is below minimum {minimum}")
    if maximum is not None and val > maximum:
        raise ValueError(f"Configuration value {val} exceeds maximum {maximum}")
    return val


def _parse_csv(raw: str | None) -> tuple[str, ...]:
    if not raw:
        return ()
    return tuple(item.strip() for item in raw.split(",") if item.strip())


def _default_shell() -> str:
    if sys.platform == "win32":
        return "powershell.exe"
    return os.environ.get("SHELL", "/bin/bash")


@dataclass(frozen=True, slots=True)
class PolicyOverrides:
    """Optional policy customizations loaded from MCP_TERM_POLICY_FILE."""

    allowed_executables: tuple[str, ...] = ()
    blocked_executables: tuple[str, ...] = ()
    blocked_patterns: tuple[str, ...] = ()
    allowed_env_passthrough: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class Settings:
    """Immutable runtime settings for mcp-terminal."""

    # Workspace & shell
    allowed_roots: tuple[Path, ...]
    default_shell: str

    # Resource bounds
    max_sessions: int = 10
    max_retained_sessions: int = 50
    max_buffer_chars: int = 524_288
    max_input_chars: int = 16_384
    idle_timeout_sec: int = 900
    max_lifetime_sec: int = 3600

    # Policy & environment hygiene
    policy_mode: PolicyMode = "interactive"
    policy_overrides: PolicyOverrides = field(default_factory=PolicyOverrides)
    env_passthrough: tuple[str, ...] = ()

    # Authentication
    auth_required: bool = True
    auth_key: str = ""
    auth_key_generated: bool = False
    auth_ttl_sec: int = 1800
    auth_lockout_sec: int = 60
    auth_max_failures: int = 1
    auth_http_port: int = 0

    # Audit logging
    audit_log_path: Path | None = Path(".mcp_terminal_audit.jsonl")
    audit_stderr: bool = False

    # Streamable HTTP transport
    http_host: str = "127.0.0.1"
    http_port: int = 8765
    allowed_origins: tuple[str, ...] = ("http://127.0.0.1", "http://localhost")

    @classmethod
    def from_env(cls, env: dict[str, str] | None = None) -> Settings:
        """Build Settings from environment variables (defaults to os.environ)."""
        source = os.environ if env is None else env

        # Allowed roots
        raw_roots = source.get("MCP_TERM_ALLOWED_ROOTS", "").strip()
        if raw_roots:
            sep = os.pathsep
            parts = [p.strip() for p in raw_roots.split(sep) if p.strip()]
            roots = tuple(Path(os.path.realpath(p)) for p in parts)
        else:
            roots = (Path(os.path.realpath(os.getcwd())),)

        # Optional JSON policy file
        overrides = PolicyOverrides()
        policy_file_raw = source.get("MCP_TERM_POLICY_FILE", "").strip()
        if policy_file_raw:
            policy_path = Path(policy_file_raw)
            data = json.loads(policy_path.read_text(encoding="utf-8"))
            overrides = PolicyOverrides(
                allowed_executables=tuple(str(x) for x in data.get("allowed_executables", ())),
                blocked_executables=tuple(str(x) for x in data.get("blocked_executables", ())),
                blocked_patterns=tuple(str(x) for x in data.get("blocked_patterns", ())),
                allowed_env_passthrough=tuple(str(x) for x in data.get("allowed_env_passthrough", ())),
            )

        policy_mode_raw = source.get("MCP_TERM_POLICY_MODE", "interactive").strip().lower()
        if policy_mode_raw not in ("interactive", "allowlist"):
            raise ValueError(f"Unsupported MCP_TERM_POLICY_MODE: {policy_mode_raw!r}")
        policy_mode: PolicyMode = policy_mode_raw  # type: ignore[assignment]

        env_passthrough = tuple(
            dict.fromkeys((*_parse_csv(source.get("MCP_TERM_ENV_PASSTHROUGH")), *overrides.allowed_env_passthrough))
        )

        # Auth settings
        auth_required = _parse_bool(source.get("MCP_TERM_AUTH_REQUIRED"), True)
        raw_key = source.get("MCP_TERM_AUTH_KEY", "").strip()
        if raw_key:
            auth_key = raw_key
            auth_key_generated = False
        elif auth_required:
            auth_key = secrets.token_urlsafe(24)
            auth_key_generated = True
        else:
            auth_key = ""
            auth_key_generated = False

        # Audit log path
        raw_audit = source.get("MCP_TERM_AUDIT_LOG")
        if raw_audit is None:
            audit_log_path: Path | None = roots[0] / ".mcp_terminal_audit.jsonl"
        elif raw_audit.strip() == "":
            audit_log_path = None
        else:
            audit_log_path = Path(raw_audit.strip())

        allowed_origins = _parse_csv(source.get("MCP_TERM_ALLOWED_ORIGINS")) or (
            "http://127.0.0.1",
            "http://localhost",
        )

        return cls(
            allowed_roots=roots,
            default_shell=source.get("MCP_TERM_DEFAULT_SHELL", "").strip() or _default_shell(),
            max_sessions=_parse_int(source.get("MCP_TERM_MAX_SESSIONS"), 10, minimum=1, maximum=100),
            max_retained_sessions=_parse_int(
                source.get("MCP_TERM_MAX_RETAINED_SESSIONS"), 50, minimum=1, maximum=500
            ),
            max_buffer_chars=_parse_int(
                source.get("MCP_TERM_MAX_BUFFER_CHARS"), 524_288, minimum=4096, maximum=16_777_216
            ),
            max_input_chars=_parse_int(source.get("MCP_TERM_MAX_INPUT_CHARS"), 16_384, minimum=64, maximum=262_144),
            idle_timeout_sec=_parse_int(source.get("MCP_TERM_IDLE_TIMEOUT_SEC"), 900, minimum=5, maximum=86_400),
            max_lifetime_sec=_parse_int(source.get("MCP_TERM_MAX_LIFETIME_SEC"), 3600, minimum=10, maximum=86_400),
            policy_mode=policy_mode,
            policy_overrides=overrides,
            env_passthrough=env_passthrough,
            auth_required=auth_required,
            auth_key=auth_key,
            auth_key_generated=auth_key_generated,
            auth_ttl_sec=_parse_int(source.get("MCP_TERM_AUTH_TTL_SEC"), 1800, minimum=5, maximum=86_400),
            auth_lockout_sec=_parse_int(source.get("MCP_TERM_AUTH_LOCKOUT_SEC"), 60, minimum=1, maximum=3600),
            auth_max_failures=_parse_int(source.get("MCP_TERM_AUTH_MAX_FAILURES"), 1, minimum=1, maximum=20),
            auth_http_port=_parse_int(source.get("MCP_TERM_AUTH_HTTP_PORT"), 0, minimum=0, maximum=65535),
            audit_log_path=audit_log_path,
            audit_stderr=_parse_bool(source.get("MCP_TERM_AUDIT_STDERR"), False),
            http_host=source.get("MCP_TERM_HTTP_HOST", "127.0.0.1").strip() or "127.0.0.1",
            http_port=_parse_int(source.get("MCP_TERM_HTTP_PORT"), 8765, minimum=1, maximum=65535),
            allowed_origins=allowed_origins,
        )
