"""Configuration security defaults and shared wire-model contracts (SPEC 4, 7)."""

from __future__ import annotations

import json
import os
from dataclasses import FrozenInstanceError
from pathlib import Path

import pytest
from pydantic import ValidationError

from mcp_terminal.config import PolicyOverrides, Settings
from mcp_terminal.models import (
    CONTROL_KEY_SEQUENCES,
    AuthChallengeResult,
    AuthStatusResult,
    AuthVerifyResult,
    ControlKey,
    CreateSessionResult,
    ListSessionsResult,
    OutputChunk,
    PolicyDecision,
    SendControlResult,
    SessionStatus,
    SessionSummary,
    WriteInputResult,
)


@pytest.fixture
def config_env(tmp_path: Path) -> dict[str, str]:
    """Avoid ambient credentials and policy files when testing from_env."""
    return {
        "MCP_TERM_ALLOWED_ROOTS": str(tmp_path),
        "MCP_TERM_AUTH_KEY": "synthetic-config-test-key",
    }


def test_secure_defaults(config_env, tmp_path):
    configured = Settings.from_env(config_env)
    assert configured.allowed_roots == (tmp_path.resolve(),)
    assert configured.auth_required is True
    assert configured.auth_key == "synthetic-config-test-key"
    assert configured.auth_key_generated is False
    assert (configured.auth_ttl_sec, configured.auth_lockout_sec, configured.auth_max_failures) == (1800, 60, 1)
    assert configured.auth_http_port == 0
    assert configured.policy_mode == "interactive"
    assert configured.policy_overrides == PolicyOverrides()
    assert configured.env_passthrough == ()
    assert configured.audit_log_path == tmp_path.resolve() / ".mcp_terminal_audit.jsonl"
    assert configured.audit_stderr is False
    assert configured.http_host == "127.0.0.1"
    assert configured.http_port == 8765
    assert configured.allowed_origins == ("http://127.0.0.1", "http://localhost")
    assert (configured.max_sessions, configured.max_retained_sessions) == (10, 50)
    assert (configured.max_buffer_chars, configured.max_input_chars) == (524_288, 16_384)
    assert (configured.idle_timeout_sec, configured.max_lifetime_sec) == (900, 3600)
    assert configured.default_shell


@pytest.mark.parametrize("variable", ["MCP_TERM_AUTH_REQUIRED", "MCP_TERM_AUDIT_STDERR"])
@pytest.mark.parametrize(
    ("raw", "expected"),
    [("1", True), ("true", True), ("yes", True), ("on", True),
     ("0", False), ("false", False), ("no", False), ("off", False),
     ("  TrUe  ", True), ("  FaLsE  ", False)],
)
def test_boolean_spellings(config_env, variable, raw, expected):
    config_env[variable] = raw
    field = "auth_required" if variable == "MCP_TERM_AUTH_REQUIRED" else "audit_stderr"
    assert getattr(Settings.from_env(config_env), field) is expected


@pytest.mark.parametrize("variable", ["MCP_TERM_AUTH_REQUIRED", "MCP_TERM_AUDIT_STDERR"])
@pytest.mark.parametrize("raw", ["tru", "disabled", "2", "-1", "none", "true false"])
def test_invalid_boolean_fails_closed(config_env, variable, raw):
    config_env[variable] = raw
    with pytest.raises(ValueError, match="Invalid boolean configuration value"):
        Settings.from_env(config_env)


@pytest.mark.parametrize("raw", ["", " \t "])
def test_blank_booleans_keep_secure_defaults(config_env, raw):
    config_env.update(MCP_TERM_AUTH_REQUIRED=raw, MCP_TERM_AUDIT_STDERR=raw)
    configured = Settings.from_env(config_env)
    assert configured.auth_required is True
    assert configured.audit_stderr is False


INTEGER_BOUNDS = [
    ("MCP_TERM_AUTH_TTL_SEC", "auth_ttl_sec", 5, 86_400),
    ("MCP_TERM_AUTH_LOCKOUT_SEC", "auth_lockout_sec", 1, 3600),
    ("MCP_TERM_AUTH_MAX_FAILURES", "auth_max_failures", 1, 20),
    ("MCP_TERM_AUTH_HTTP_PORT", "auth_http_port", 0, 65535),
    ("MCP_TERM_MAX_SESSIONS", "max_sessions", 1, 100),
    ("MCP_TERM_MAX_RETAINED_SESSIONS", "max_retained_sessions", 1, 500),
    ("MCP_TERM_MAX_BUFFER_CHARS", "max_buffer_chars", 4096, 16_777_216),
    ("MCP_TERM_MAX_INPUT_CHARS", "max_input_chars", 64, 262_144),
    ("MCP_TERM_IDLE_TIMEOUT_SEC", "idle_timeout_sec", 5, 86_400),
    ("MCP_TERM_MAX_LIFETIME_SEC", "max_lifetime_sec", 10, 86_400),
    ("MCP_TERM_HTTP_PORT", "http_port", 1, 65535),
]


@pytest.mark.parametrize(("variable", "field", "minimum", "maximum"), INTEGER_BOUNDS)
@pytest.mark.parametrize("side", ["minimum", "maximum"])
def test_integer_bounds_are_inclusive(config_env, variable, field, minimum, maximum, side):
    value = minimum if side == "minimum" else maximum
    config_env[variable] = f"  {value}  "
    assert getattr(Settings.from_env(config_env), field) == value


@pytest.mark.parametrize(("variable", "field", "minimum", "maximum"), INTEGER_BOUNDS)
@pytest.mark.parametrize("side", ["below", "above"])
def test_integer_values_outside_either_bound_are_rejected(config_env, variable, field, minimum, maximum, side):
    config_env[variable] = str(minimum - 1 if side == "below" else maximum + 1)
    with pytest.raises(ValueError, match="below minimum|exceeds maximum"):
        Settings.from_env(config_env)


@pytest.mark.parametrize("raw", ["abc", "1.5", "true"])
@pytest.mark.parametrize("variable", [entry[0] for entry in INTEGER_BOUNDS])
def test_noninteger_settings_are_rejected(config_env, variable, raw):
    config_env[variable] = raw
    with pytest.raises(ValueError):
        Settings.from_env(config_env)


def test_blank_numeric_auth_settings_use_defaults(config_env):
    for variable in ("MCP_TERM_AUTH_TTL_SEC", "MCP_TERM_AUTH_LOCKOUT_SEC", "MCP_TERM_AUTH_MAX_FAILURES"):
        config_env[variable] = "  "
    configured = Settings.from_env(config_env)
    assert (configured.auth_ttl_sec, configured.auth_lockout_sec, configured.auth_max_failures) == (1800, 60, 1)


def test_missing_required_key_is_generated(config_env, monkeypatch):
    config_env.pop("MCP_TERM_AUTH_KEY")
    requested_sizes = []

    def fake_token_urlsafe(size):
        requested_sizes.append(size)
        return "synthetic-generated-key"

    monkeypatch.setattr("mcp_terminal.config.secrets.token_urlsafe", fake_token_urlsafe)
    configured = Settings.from_env(config_env)
    assert configured.auth_required is True
    assert configured.auth_key == "synthetic-generated-key"
    assert configured.auth_key_generated is True
    assert requested_sizes == [24]


@pytest.mark.parametrize("raw_key", ["", "  "])
def test_auth_disabled_does_not_generate_a_key(config_env, monkeypatch, raw_key):
    config_env.update(MCP_TERM_AUTH_REQUIRED="false", MCP_TERM_AUTH_KEY=raw_key)

    def unexpected_generation(*args, **kwargs):
        pytest.fail("Disabled authentication must not generate a master key")

    monkeypatch.setattr("mcp_terminal.config.secrets.token_urlsafe", unexpected_generation)
    configured = Settings.from_env(config_env)
    assert configured.auth_key == ""
    assert configured.auth_key_generated is False


def test_explicit_key_is_trimmed_even_with_auth_disabled(config_env):
    config_env.update(MCP_TERM_AUTH_REQUIRED="false", MCP_TERM_AUTH_KEY="  synthetic-key  ")
    configured = Settings.from_env(config_env)
    assert configured.auth_key == "synthetic-key"
    assert configured.auth_key_generated is False


def test_policy_json_overrides_and_passthrough_merge(config_env, tmp_path):
    policy_path = tmp_path / "policy.json"
    policy_path.write_text(json.dumps({
        "allowed_executables": ["python.exe", "git.exe"],
        "blocked_executables": ["unsafe.exe"],
        "blocked_patterns": [r"danger\s+command"],
        "allowed_env_passthrough": ["CUSTOM", "POLICY_ONLY", "CUSTOM"],
    }), encoding="utf-8")
    config_env.update(
        MCP_TERM_POLICY_FILE=str(policy_path),
        MCP_TERM_POLICY_MODE="  ALLOWLIST  ",
        MCP_TERM_ENV_PASSTHROUGH=" CUSTOM, ENV_ONLY, , CUSTOM ",
    )
    configured = Settings.from_env(config_env)
    assert configured.policy_mode == "allowlist"
    assert configured.policy_overrides == PolicyOverrides(
        allowed_executables=("python.exe", "git.exe"),
        blocked_executables=("unsafe.exe",),
        blocked_patterns=(r"danger\s+command",),
        allowed_env_passthrough=("CUSTOM", "POLICY_ONLY", "CUSTOM"),
    )
    assert configured.env_passthrough == ("CUSTOM", "ENV_ONLY", "POLICY_ONLY")


def test_empty_policy_object_preserves_empty_overrides(config_env, tmp_path):
    policy_path = tmp_path / "policy.json"
    policy_path.write_text("{}", encoding="utf-8")
    config_env["MCP_TERM_POLICY_FILE"] = str(policy_path)
    assert Settings.from_env(config_env).policy_overrides == PolicyOverrides()


def test_invalid_policy_json_fails_closed(config_env, tmp_path):
    policy_path = tmp_path / "policy.json"
    policy_path.write_text("{not valid json}", encoding="utf-8")
    config_env["MCP_TERM_POLICY_FILE"] = str(policy_path)
    with pytest.raises(json.JSONDecodeError):
        Settings.from_env(config_env)


def test_missing_policy_file_is_not_silently_ignored(config_env, tmp_path):
    config_env["MCP_TERM_POLICY_FILE"] = str(tmp_path / "missing.json")
    with pytest.raises(FileNotFoundError):
        Settings.from_env(config_env)


@pytest.mark.parametrize("mode", ["", "permissive", "allow-all"])
def test_unknown_policy_mode_is_rejected(config_env, mode):
    config_env["MCP_TERM_POLICY_MODE"] = mode
    with pytest.raises(ValueError, match="Unsupported MCP_TERM_POLICY_MODE"):
        Settings.from_env(config_env)


def test_allowed_roots_use_platform_separator_and_canonical_paths(config_env, tmp_path):
    second = tmp_path / "second"
    second.mkdir()
    config_env["MCP_TERM_ALLOWED_ROOTS"] = os.pathsep.join([f" {tmp_path} ", "", str(second / "..")])
    assert Settings.from_env(config_env).allowed_roots == (tmp_path.resolve(), tmp_path.resolve())


def test_default_root_uses_current_working_directory(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    assert Settings.from_env({"MCP_TERM_AUTH_KEY": "synthetic-key"}).allowed_roots == (tmp_path.resolve(),)


def test_from_env_without_mapping_reads_process_environment(monkeypatch, tmp_path):
    for name in tuple(os.environ):
        if name.startswith("MCP_TERM_"):
            monkeypatch.delenv(name)
    monkeypatch.setenv("MCP_TERM_ALLOWED_ROOTS", str(tmp_path))
    monkeypatch.setenv("MCP_TERM_AUTH_KEY", "synthetic-process-env-key")
    monkeypatch.setenv("MCP_TERM_AUTH_REQUIRED", "false")
    assert Settings.from_env().auth_key == "synthetic-process-env-key"
    assert Settings.from_env().auth_required is False


@pytest.mark.parametrize("raw", ["", "   "])
def test_empty_audit_path_disables_file_output(config_env, raw):
    config_env["MCP_TERM_AUDIT_LOG"] = raw
    assert Settings.from_env(config_env).audit_log_path is None


def test_explicit_audit_path_and_transport_settings(config_env, tmp_path):
    audit_path = tmp_path / "events.jsonl"
    config_env.update(
        MCP_TERM_AUDIT_LOG=f"  {audit_path}  ",
        MCP_TERM_DEFAULT_SHELL=" custom-shell.exe ",
        MCP_TERM_HTTP_HOST=" localhost ",
        MCP_TERM_ALLOWED_ORIGINS=" http://localhost:8765, , https://example.test ",
    )
    configured = Settings.from_env(config_env)
    assert configured.audit_log_path == audit_path
    assert configured.default_shell == "custom-shell.exe"
    assert configured.http_host == "localhost"
    assert configured.allowed_origins == ("http://localhost:8765", "https://example.test")


def test_settings_and_policy_overrides_are_immutable(config_env):
    configured = Settings.from_env(config_env)
    with pytest.raises(FrozenInstanceError):
        configured.auth_required = False
    with pytest.raises(FrozenInstanceError):
        configured.policy_overrides.blocked_executables = ()


SUMMARY_PAYLOAD = {
    "session_id": "session-1", "name": "test", "status": "running",
    "command": "python.exe", "cwd": "workspace", "pid": 123,
    "cols": 120, "rows": 36, "exit_code": None,
    "created_at": "2026-01-01T00:00:00Z", "last_activity_at": "2026-01-01T00:00:01Z",
    "ended_at": None, "buffer_start_cursor": 10, "buffer_end_cursor": 14,
    "idle_timeout_sec": 900,
}
CHUNK_PAYLOAD = {
    "session_id": "session-1", "output": "test", "start_cursor": 10,
    "next_cursor": 14, "truncated": True, "matched_regex": None,
    "status": "running", "exit_code": None,
}
MODEL_PAYLOADS = [
    (SessionSummary, SUMMARY_PAYLOAD),
    (OutputChunk, CHUNK_PAYLOAD),
    (AuthStatusResult, {
        "auth_required": True, "authenticated": False, "expires_at": None,
        "remaining_sec": 0, "locked": True, "retry_after_sec": 60, "login_url": None,
    }),
    (AuthChallengeResult, {
        "challenge_id": "challenge-1", "nonce": "synthetic-nonce",
        "expires_at": "2026-01-01T00:02:00Z", "login_url": None, "instructions": "Use HMAC",
    }),
    (PolicyDecision, {"allowed": False, "reason": "blocked", "rule": "test-rule"}),
    (CreateSessionResult, {"session": SUMMARY_PAYLOAD, "initial_output": CHUNK_PAYLOAD}),
    (WriteInputResult, {"session_id": "session-1", "written_chars": 4, "output": CHUNK_PAYLOAD}),
    (SendControlResult, {"session_id": "session-1", "key": "ctrl_c", "output": None}),
    (ListSessionsResult, {"active_count": 1, "max_sessions": 10, "sessions": [SUMMARY_PAYLOAD]}),
    (AuthVerifyResult, {
        "authenticated": False, "message": "Locked", "expires_at": None,
        "remaining_sec": 0, "locked": True, "retry_after_sec": 60,
    }),
]


@pytest.mark.parametrize(("model_class", "payload"), MODEL_PAYLOADS, ids=[model.__name__ for model, _ in MODEL_PAYLOADS])
def test_shared_models_preserve_fields_and_json_wire_values(model_class, payload):
    model = model_class.model_validate(payload)
    assert set(model_class.model_fields) == set(payload)
    assert model.model_dump(mode="json") == payload
    assert json.loads(model.model_dump_json()) == payload
    assert model_class.model_validate_json(model.model_dump_json()) == model


def test_session_status_wire_contract():
    assert {status.value for status in SessionStatus} == {"running", "exited", "terminated", "timed_out"}
    for status in SessionStatus:
        assert isinstance(status, str)
        assert SessionStatus(status.value) is status
        assert OutputChunk.model_validate({**CHUNK_PAYLOAD, "status": status}).model_dump(mode="json")["status"] == status.value


def test_control_keys_and_sequences_wire_contract():
    expected = {
        "ctrl_c": "\x03", "ctrl_d": "\x04", "ctrl_z": "\x1a", "enter": "\r",
        "tab": "\t", "escape": "\x1b", "up": "\x1b[A", "down": "\x1b[B",
        "right": "\x1b[C", "left": "\x1b[D", "backspace": "\x7f",
    }
    assert {key.value for key in ControlKey} == set(expected)
    assert set(CONTROL_KEY_SEQUENCES) == set(ControlKey)
    for key in ControlKey:
        assert isinstance(key, str)
        assert CONTROL_KEY_SEQUENCES[key] == expected[key.value]
        assert SendControlResult(session_id="session-1", key=key).model_dump(mode="json")["key"] == key.value


@pytest.mark.parametrize(("model_class", "payload", "field", "invalid"), [
    (SessionSummary, SUMMARY_PAYLOAD, "status", "unknown"),
    (OutputChunk, CHUNK_PAYLOAD, "status", "RUNNING"),
    (SendControlResult, {"session_id": "session-1", "key": "ctrl_c"}, "key", "ctrl_x"),
])
def test_invalid_enum_values_are_rejected(model_class, payload, field, invalid):
    with pytest.raises(ValidationError):
        model_class.model_validate({**payload, field: invalid})


def test_optional_model_defaults_and_list_isolation():
    summary = SessionSummary.model_validate({
        key: value for key, value in SUMMARY_PAYLOAD.items()
        if key not in {"name", "pid", "exit_code", "ended_at", "buffer_start_cursor", "buffer_end_cursor"}
    })
    assert (summary.name, summary.pid, summary.exit_code, summary.ended_at) == (None, None, None, None)
    assert (summary.buffer_start_cursor, summary.buffer_end_cursor) == (0, 0)
    chunk = OutputChunk(session_id="s", output="", start_cursor=0, next_cursor=0, status="exited")
    assert chunk.truncated is False
    assert chunk.matched_regex is None
    assert chunk.exit_code is None
    assert PolicyDecision(allowed=True).model_dump() == {"allowed": True, "reason": None, "rule": None}
    first = ListSessionsResult(active_count=0, max_sessions=10)
    second = ListSessionsResult(active_count=0, max_sessions=10)
    first.sessions.append(summary)
    assert second.sessions == []
