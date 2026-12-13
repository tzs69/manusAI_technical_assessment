"""Privilege and audit contracts; all identities and sensitive values are synthetic."""

from __future__ import annotations

import ctypes
import io
import json
import os
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import datetime, timedelta
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from mcp_terminal.exceptions import PrivilegeError
from mcp_terminal.security import audit as audit_module
from mcp_terminal.security import privilege as privilege_module
from mcp_terminal.security.audit import AuditLogger
from mcp_terminal.security.privilege import PrivilegeGuard


@pytest.mark.skipif(os.name != "nt", reason="Real Windows process-token inspection")
def test_actual_windows_shell_is_unprivileged(audit, audit_events):
    """Inspect the existing token only; never request elevation or spawn a shell."""
    guard = PrivilegeGuard()
    denied, reason = guard.is_privileged()
    assert denied is False, reason
    assert isinstance(reason, str) and reason
    guard.assert_unprivileged(audit=audit)
    assert audit_events() == []


@pytest.mark.parametrize("reason", [
    "Windows process token is elevated",
    "Windows process user is SYSTEM (S-1-5-18)",
    "Windows process token has administrative group rights",
])
def test_windows_privileged_identity_is_denied(monkeypatch, audit, audit_events, reason):
    monkeypatch.setattr(privilege_module, "os", SimpleNamespace(name="nt"))
    monkeypatch.setattr(privilege_module, "_windows_privilege", lambda: (True, reason))
    with pytest.raises(PrivilegeError) as raised:
        PrivilegeGuard().assert_unprivileged(audit=audit)
    assert raised.value.code == "PRIVILEGE_DENIED"
    assert raised.value.details == {"reason": reason}
    events = audit_events()
    assert len(events) == 1
    assert events[0]["event"] == "security.privilege_denied"
    assert events[0]["outcome"] == "denied"
    assert events[0]["reason"] == reason


@pytest.mark.parametrize("uid,euid", [(0, 1000), (1000, 0), (0, 0)])
def test_mocked_posix_root_is_denied(monkeypatch, audit, audit_events, uid, euid):
    monkeypatch.setattr(privilege_module, "os", SimpleNamespace(
        name="posix", getuid=lambda: uid, geteuid=lambda: euid,
    ))
    with pytest.raises(PrivilegeError):
        PrivilegeGuard().assert_unprivileged(audit=audit)
    assert audit_events()[0]["event"] == "security.privilege_denied"
    assert audit_events()[0]["outcome"] == "denied"


def test_mocked_nonroot_is_allowed_without_audit(monkeypatch, audit_events, audit):
    monkeypatch.setattr(privilege_module, "os", SimpleNamespace(
        name="posix", getuid=lambda: 1000, geteuid=lambda: 1001,
    ))
    assert PrivilegeGuard().is_privileged()[0] is False
    PrivilegeGuard().assert_unprivileged(audit=audit)
    assert audit_events() == []


@pytest.mark.parametrize("identity", [True, -1, None, "1000", 1.5])
def test_ambiguous_posix_identity_fails_closed(monkeypatch, audit, audit_events, identity):
    monkeypatch.setattr(privilege_module, "os", SimpleNamespace(
        name="posix", getuid=lambda: identity, geteuid=lambda: 1000,
    ))
    with pytest.raises(PrivilegeError):
        PrivilegeGuard().assert_unprivileged(audit=audit)
    assert audit_events()[0]["event"] == "security.privilege_denied"


@pytest.mark.parametrize("platform", ["nt", "posix", "unsupported"])
def test_os_errors_or_unknown_platform_fail_closed(monkeypatch, audit, audit_events, platform):
    synthetic_secret = "synthetic-os-error-secret"

    def fail():
        raise OSError(synthetic_secret)

    monkeypatch.setattr(privilege_module, "os", SimpleNamespace(
        name=platform, getuid=fail, geteuid=fail,
    ))
    monkeypatch.setattr(privilege_module, "_windows_privilege", fail)
    with pytest.raises(PrivilegeError) as raised:
        PrivilegeGuard().assert_unprivileged(audit=audit)
    events = audit_events()
    assert events[0]["event"] == "security.privilege_denied"
    assert events[0]["outcome"] == "denied"
    assert synthetic_secret not in str(raised.value)
    assert synthetic_secret not in json.dumps(events)


@pytest.mark.parametrize("result", [(1, "elevated"), (False, ""), (False, None), None])
def test_ambiguous_guard_result_cannot_allow_execution(monkeypatch, audit, audit_events, result):
    guard = PrivilegeGuard()
    monkeypatch.setattr(guard, "is_privileged", lambda: result)
    with pytest.raises(PrivilegeError):
        guard.assert_unprivileged(audit=audit)
    assert audit_events()[0]["event"] == "security.privilege_denied"


def test_guard_rechecks_instead_of_caching(monkeypatch, audit, audit_events):
    guard = PrivilegeGuard()
    checker = Mock(side_effect=[(False, "ordinary user"), (True, "elevated")])
    monkeypatch.setattr(guard, "is_privileged", checker)
    guard.assert_unprivileged(audit=audit)
    with pytest.raises(PrivilegeError):
        guard.assert_unprivileged(audit=audit)
    assert checker.call_count == 2
    assert len(audit_events()) == 1


def test_audit_failure_never_masks_privilege_denial(monkeypatch):
    guard = PrivilegeGuard()
    monkeypatch.setattr(guard, "is_privileged", lambda: (True, "elevated"))
    failure = OSError("synthetic audit sink failure")
    sink = SimpleNamespace(log=Mock(side_effect=failure))
    with pytest.raises(PrivilegeError) as raised:
        guard.assert_unprivileged(audit=sink)
    assert raised.value.code == "PRIVILEGE_DENIED"
    assert raised.value.__cause__ is failure
    sink.log.assert_called_once_with("security.privilege_denied", "denied", reason="elevated")


@pytest.mark.skipif(os.name != "nt", reason="Mock Windows ctypes token API")
@pytest.mark.parametrize("failure", [None, "open", "elevation", "close"])
def test_native_windows_elevated_token_and_api_failures(monkeypatch, audit, audit_events, failure):
    """Fake only Win32 query APIs; no token or OS privileges are changed."""
    def open_token(process, access, token):
        if failure == "open":
            return False
        ctypes.cast(token, ctypes.POINTER(privilege_module.wintypes.HANDLE))[0] = 321
        return True

    def token_info(token, kind, buffer, size, returned):
        assert kind == privilege_module._TOKEN_ELEVATION
        if failure == "elevation":
            return False
        ctypes.cast(buffer, ctypes.POINTER(privilege_module.wintypes.DWORD))[0] = 1
        ctypes.cast(returned, ctypes.POINTER(privilege_module.wintypes.DWORD))[0] = size
        return True

    close = Mock(return_value=failure != "close")
    kernel = SimpleNamespace(GetCurrentProcess=Mock(return_value=123), CloseHandle=close)
    advapi = SimpleNamespace(
        OpenProcessToken=Mock(side_effect=open_token),
        GetTokenInformation=Mock(side_effect=token_info),
        IsValidSid=Mock(), IsWellKnownSid=Mock(),
    )
    loader = Mock(side_effect=lambda name, **kwargs: {"kernel32": kernel, "advapi32": advapi}[name])
    monkeypatch.setattr(privilege_module.ctypes, "WinDLL", loader)
    with pytest.raises(PrivilegeError):
        PrivilegeGuard().assert_unprivileged(audit=audit)
    assert audit_events()[0]["event"] == "security.privilege_denied"
    assert audit_events()[0]["outcome"] == "denied"
    assert close.call_count == (0 if failure == "open" else 1)
    advapi.IsValidSid.assert_not_called()
    advapi.IsWellKnownSid.assert_not_called()


def test_audit_is_lf_jsonl_with_authoritative_utc_timestamp(settings, audit, audit_events):
    first = audit.log("session.created", "success", session_id="synthetic-id", ts="forged", count=3)
    second = audit.log("session.input", "success", written_chars=4, note="line one\nline two \u2603")
    raw = settings.audit_log_path.read_bytes()
    assert raw.endswith(b"\n")
    assert b"\r" not in raw
    lines = raw.splitlines()
    assert len(lines) == 2
    assert [json.loads(line) for line in lines] == [first, second] == audit_events()
    assert first["event"] == "session.created"
    assert first["outcome"] == "success"
    assert first["session_id"] == "synthetic-id"
    assert first["count"] == 3
    timestamp = datetime.fromisoformat(first["ts"])
    assert timestamp.utcoffset() == timedelta(0)
    assert first["ts"] != "forged"


@pytest.mark.parametrize("field", [
    "token", "access_TOKEN", "secret", "PASSWORD", "passwd", "api_key",
    "authorization", "hmac", "credential", "cookie", "nonce",
    "command", "initial_command", "input", "args", "argv", "env",
    "overrides", "output", "text", "data", "stdin", "stdout", "stderr", "body", "headers",
])
def test_sensitive_and_raw_fields_are_recursively_redacted(audit, audit_events, field):
    value = "synthetic-sensitive-value-do-not-log"
    record = audit.log("session.input", "success", **{
        field: value,
        "metadata": [{field: value, "safe": "visible"}],
    })
    assert record[field] == "[REDACTED]"
    assert record["metadata"][0][field] == "[REDACTED]"
    assert record["metadata"][0]["safe"] == "visible"
    assert value not in json.dumps(audit_events())


def test_free_text_master_bearer_and_assignment_redaction(settings, audit, audit_events):
    assert settings.auth_key, "Fixture must supply a synthetic master key"
    record = audit.log(
        "auth.failed", "denied",
        reason=f"prefix {settings.auth_key} suffix",
        metadata={
            "description": "Bearer synthetic-bearer-value",
            "message": 'password="synthetic multi word secret" trailing',
            f"label-{settings.auth_key}": "safe",
        },
    )
    serialized = json.dumps(audit_events())
    for secret in (settings.auth_key, "synthetic-bearer-value", "synthetic multi word secret"):
        assert secret not in serialized
    assert record["reason"] == "prefix [REDACTED] suffix"
    assert record["metadata"]["description"] == "Bearer [REDACTED]"
    assert record["metadata"]["message"] == "[REDACTED]"
    assert "label-[REDACTED]" in record["metadata"]


def test_unsafe_objects_and_nonfinite_numbers_are_not_stringified(audit, audit_events):
    class Unsafe:
        def __repr__(self):
            raise AssertionError("Audit must not call repr")

        def __str__(self):
            raise AssertionError("Audit must not call str")

    record = audit.log("test.clean", "success", obj=Unsafe(), values=[float("nan"), float("inf")],
                       safe=[None, True, 3, 1.5], metadata={5: "discard", "ok": "kept"})
    assert record["obj"] == "[OMITTED]"
    assert record["values"] == ["[OMITTED]", "[OMITTED]"]
    assert record["safe"] == [None, True, 3, 1.5]
    assert record["metadata"] == {"ok": "kept"}
    assert audit_events() == [record]


def test_audit_file_and_stderr_receive_identical_sanitized_records(settings, monkeypatch):
    stderr, stdout = io.StringIO(), io.StringIO()
    monkeypatch.setattr(audit_module.sys, "stderr", stderr)
    monkeypatch.setattr(audit_module.sys, "stdout", stdout)
    logger = AuditLogger(replace(settings, audit_stderr=True))
    record = logger.log("session.input", "success", input="synthetic raw input")
    assert stdout.getvalue() == ""
    assert settings.audit_log_path.read_bytes() == stderr.getvalue().encode("utf-8")
    assert json.loads(stderr.getvalue()) == record
    assert record["input"] == "[REDACTED]"


def test_audit_can_use_stderr_without_file(settings, monkeypatch):
    stderr = io.StringIO()
    monkeypatch.setattr(audit_module.sys, "stderr", stderr)
    logger = AuditLogger(replace(settings, audit_log_path=None, audit_stderr=True))
    record = logger.log("test.stderr", "success")
    assert json.loads(stderr.getvalue()) == record
    assert not settings.audit_log_path.exists()


def test_audit_thread_safety_across_logger_instances(settings, audit_events, monkeypatch):
    stderr = io.StringIO()
    monkeypatch.setattr(audit_module.sys, "stderr", stderr)
    loggers = [AuditLogger(replace(settings, audit_stderr=True)) for _ in range(4)]

    def emit(index):
        return loggers[index % len(loggers)].log("test.concurrent", "success", index=index,
                                               note="x" * 2000, input="synthetic raw input")

    with ThreadPoolExecutor(max_workers=8) as pool:
        returned = list(pool.map(emit, range(80)))
    records = audit_events()
    assert len(records) == len(returned) == 80
    assert {record["index"] for record in records} == set(range(80))
    assert all(record["input"] == "[REDACTED]" for record in records)
    assert settings.audit_log_path.read_bytes() == stderr.getvalue().encode("utf-8")
    assert [json.loads(line) for line in stderr.getvalue().splitlines()] == records
    assert {record["index"]: record for record in records} == {
        record["index"]: record for record in returned
    }


def test_audit_refuses_file_that_is_redirected_stdout(settings, audit, monkeypatch):
    """Simulate descriptor identity without redirecting the process's real stdout."""
    settings.audit_log_path.touch()
    destination = settings.audit_log_path.stat()
    actual_fstat = os.fstat

    def fake_fstat(fd):
        return destination if fd == 1 else actual_fstat(fd)

    local_os = SimpleNamespace(**vars(os))
    local_os.fstat = fake_fstat
    monkeypatch.setattr(audit_module, "os", local_os)
    with pytest.raises(OSError, match="stdout"):
        audit.log("test.redirect", "denied")
    assert settings.audit_log_path.read_bytes() == b""


def test_audit_sink_os_error_propagates(settings, audit, monkeypatch):
    local_os = SimpleNamespace(**vars(os))
    local_os.open = Mock(side_effect=OSError("synthetic write failure"))
    monkeypatch.setattr(audit_module, "os", local_os)
    with pytest.raises(OSError, match="synthetic write failure"):
        audit.log("test.write_failure", "denied")
    assert not settings.audit_log_path.exists()
