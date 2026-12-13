"""Environment hygiene and fail-closed override checks (SPEC sections 4 and 7)."""

from dataclasses import replace
import json
from types import SimpleNamespace

import pytest

from mcp_terminal.exceptions import SecurityError
from mcp_terminal.security import env_sanitizer as sanitizer_module
from mcp_terminal.security.env_sanitizer import EnvSanitizer


@pytest.fixture(params=("nt", "posix"), ids=("windows", "posix"))
def host_env(request, monkeypatch):
    """Exercise both naming policies without patching the shared os module."""
    environment = {}
    monkeypatch.setattr(
        sanitizer_module,
        "os",
        SimpleNamespace(name=request.param, environ=environment),
    )
    return request.param, environment


@pytest.fixture
def sanitizer(settings, audit, host_env):
    return EnvSanitizer(replace(settings, env_passthrough=()), audit=audit)


def assert_env_denied(sanitizer, overrides, audit_events):
    """Every rejected environment must produce the contract error and audit event."""
    before = len(audit_events())
    with pytest.raises(SecurityError) as caught:
        sanitizer.build_env(overrides)
    assert caught.value.code == "ENV_DENIED"
    events = audit_events()[before:]
    assert len(events) == 1
    assert events[0]["event"] == "env.denied"
    assert events[0]["outcome"] == "denied"
    assert events[0]["reason"] == caught.value.details["reason"]
    return caught.value, events


def test_curated_safe_host_allowlist_is_inherited(sanitizer, host_env, audit_events):
    _, environment = host_env
    safe = {
        "PATH": "synthetic-bin",
        "SYSTEMROOT": "synthetic-system-root",
        "COMSPEC": "synthetic-command-shell",
        "TEMP": "synthetic-temp",
        "TMP": "synthetic-tmp",
        "PATHEXT": ".EXE;.CMD",
        "WINDIR": "synthetic-windows-dir",
        "OS": "synthetic-os",
        "LANG": "en_US.UTF-8",
        "TERM": "xterm",
    }
    environment.update(safe)
    environment["UNRELATED_HOST_SETTING"] = "not-allowlisted"

    assert sanitizer.build_env() == safe
    assert audit_events() == []


def test_three_fake_host_secrets_are_stripped(sanitizer, host_env):
    _, environment = host_env
    environment.update(
        {
            "TEST_FAKE_API_KEY": "fake-api-key-value",
            "AWS_SECRET_ACCESS_KEY": "fake-aws-secret-value",
            "MCP_TERM_AUTH_KEY": "fake-server-master-key",
            "LANG": "C",
        }
    )

    result = sanitizer.build_env()

    assert result == {"LANG": "C"}
    assert all(name not in result for name in (
        "TEST_FAKE_API_KEY", "AWS_SECRET_ACCESS_KEY", "MCP_TERM_AUTH_KEY"
    ))
    assert not set(environment.values()).difference({"C"}).intersection(result.values())


def test_explicit_passthrough_is_an_opt_in(settings, audit, host_env):
    _, environment = host_env
    environment.update(
        {"TEST_FAKE_API_KEY": "fake-opted-in-value", "PROJECT_SETTING": "enabled"}
    )
    sanitizer = EnvSanitizer(
        replace(settings, env_passthrough=("TEST_FAKE_API_KEY", "PROJECT_SETTING")),
        audit=audit,
    )

    assert sanitizer.build_env() == environment


@pytest.mark.parametrize("name", ("MCP_TERM_AUTH_KEY", "mcp_term_custom_control"))
def test_server_control_variables_never_pass_through(name, settings, audit, host_env):
    _, environment = host_env
    environment[name] = "fake-server-control-value"
    sanitizer = EnvSanitizer(replace(settings, env_passthrough=(name,)), audit=audit)

    assert sanitizer.build_env() == {}


@pytest.mark.parametrize(
    "protected_name",
    (
        "NODE_OPTIONS",
        "PYTHONSTARTUP",
        "PYTHONPATH",
        "LD_PRELOAD",
        "PATH",
        "MCP_TERM_AUTH_KEY",
        "MCP_TERM_CUSTOM_CONTROL",
    ),
)
@pytest.mark.parametrize("casing", ("upper", "lower", "mixed"))
def test_protected_overrides_are_case_insensitively_denied(
    protected_name, casing, sanitizer, audit_events
):
    name = {
        "upper": protected_name,
        "lower": protected_name.lower(),
        "mixed": protected_name.title(),
    }[casing]
    value = "fake-injection-value-never-log"

    error, events = assert_env_denied(sanitizer, {name: value}, audit_events)

    assert error.details["reason"] == "protected variable override"
    assert value not in str(error)
    assert value not in json.dumps(events)


def test_ordinary_project_overrides_are_allowed_and_do_not_mutate_inputs(
    sanitizer, host_env, audit_events
):
    platform, environment = host_env
    environment["LANG"] = "C"
    overrides = {"LANG": "en_GB.UTF-8", "project_mode": "test"}
    original = overrides.copy()

    first = sanitizer.build_env(overrides)
    expected_name = "PROJECT_MODE" if platform == "nt" else "project_mode"
    assert first == {"LANG": "en_GB.UTF-8", expected_name: "test"}
    assert overrides == original
    assert environment == {"LANG": "C"}
    first["LANG"] = "changed-by-child"
    assert sanitizer.build_env() == {"LANG": "C"}
    assert audit_events() == []


def test_duplicate_override_casing_obeys_platform_policy(sanitizer, host_env, audit_events):
    platform, _ = host_env
    overrides = {"PROJECT_MODE": "first", "project_mode": "second"}

    if platform == "nt":
        error, _ = assert_env_denied(sanitizer, overrides, audit_events)
        assert error.details["reason"] == "duplicate override variable name"
    else:
        assert sanitizer.build_env(overrides) == overrides
        assert audit_events() == []


def test_duplicate_host_casing_obeys_platform_policy(sanitizer, host_env, audit_events):
    platform, environment = host_env
    environment.update({"LANG": "C", "lang": "other"})

    if platform == "nt":
        error, _ = assert_env_denied(sanitizer, None, audit_events)
        assert error.details["reason"] == "duplicate host variable name"
    else:
        # POSIX safe-host inheritance uses exact names; lowercase lang is not safe.
        assert sanitizer.build_env() == {"LANG": "C"}
        assert audit_events() == []


def test_override_value_at_4096_character_limit_is_allowed(sanitizer):
    value = "x" * 4096
    assert sanitizer.build_env({"PROJECT_VALUE": value}) == {"PROJECT_VALUE": value}


@pytest.mark.parametrize("length", (4097, 65536))
def test_oversized_override_values_are_denied(length, sanitizer, audit_events):
    value = "x" * length

    error, events = assert_env_denied(sanitizer, {"PROJECT_VALUE": value}, audit_events)

    assert error.details["reason"] == "variable value exceeds size limit"
    assert value not in str(error)
    assert value not in json.dumps(events)


@pytest.mark.parametrize("name", ("", "1INVALID", "HAS=EQUALS", "HAS SPACE", "X" * 129))
def test_invalid_override_names_are_denied(name, sanitizer, audit_events):
    assert_env_denied(sanitizer, {name: "fake-value"}, audit_events)


@pytest.mark.parametrize("value", (None, 123, "before\x00after", "\ud800"))
def test_invalid_override_values_are_denied(value, sanitizer, audit_events):
    assert_env_denied(sanitizer, {"PROJECT_VALUE": value}, audit_events)
