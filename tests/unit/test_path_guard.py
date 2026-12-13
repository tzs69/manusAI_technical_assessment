"""Launch-directory confinement tests; hostile spellings are never opened here."""

from __future__ import annotations

import os
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from mcp_terminal.config import Settings
from mcp_terminal.exceptions import SecurityError
from mcp_terminal.security.audit import AuditLogger
from mcp_terminal.security.path_guard import PathGuard


AuditEvents = Callable[[], list[dict[str, Any]]]


def _assert_denied(
    guard: PathGuard, cwd: str, audit_events: AuditEvents
) -> None:
    before = len(audit_events())
    with pytest.raises(SecurityError) as caught:
        guard.validate_cwd(cwd)
    assert caught.value.code == "PATH_DENIED"
    assert caught.value.message
    events = audit_events()[before:]
    assert len(events) == 1
    assert events[0]["event"] == "path.denied"
    assert events[0]["outcome"] == "denied"
    assert events[0]["reason"]


def test_default_cwd_is_first_canonical_root(
    settings: Settings, audit: AuditLogger, audit_events: AuditEvents
) -> None:
    guard = PathGuard(settings, audit)
    assert guard.validate_cwd(None) == settings.allowed_roots[0].resolve(strict=True)
    assert audit_events() == []


@pytest.mark.parametrize("absolute", [False, True], ids=["relative", "absolute"])
def test_existing_subdirectory_is_accepted(
    settings: Settings,
    audit: AuditLogger,
    audit_events: AuditEvents,
    absolute: bool,
) -> None:
    root = settings.allowed_roots[0]
    child = root / "project" / "src"
    child.mkdir(parents=True)
    guard = PathGuard(settings, audit)
    cwd = str(child) if absolute else "project/src"
    assert guard.validate_cwd(cwd) == child.resolve(strict=True)
    assert audit_events() == []


def test_relative_cwd_is_anchored_to_root_not_process_cwd(
    settings: Settings,
    audit: AuditLogger,
    audit_events: AuditEvents,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    child = settings.allowed_roots[0] / "relative-child"
    child.mkdir()
    unrelated = tmp_path / "unrelated-process-cwd"
    unrelated.mkdir()
    guard = PathGuard(settings, audit)
    monkeypatch.chdir(unrelated)
    assert guard.validate_cwd("relative-child") == child.resolve(strict=True)
    assert guard.validate_cwd(None) == settings.allowed_roots[0].resolve(strict=True)
    assert audit_events() == []


@pytest.mark.parametrize(
    "cwd",
    [
        pytest.param("../outside", id="parent-traversal"),
        pytest.param("../../Windows", id="multiple-parent-traversal"),
        pytest.param("project/../src", id="internal-parent-traversal"),
        pytest.param(r"project\..\src", id="backslash-traversal"),
        pytest.param("project/..\\src", id="mixed-separator-traversal"),
        pytest.param(r"\\server\share", id="unc"),
        pytest.param(r"\\127.0.0.1\c$", id="loopback-admin-share"),
        pytest.param("//server/share", id="forward-slash-unc"),
        pytest.param("/\\server/share", id="mixed-unc-forward-first"),
        pytest.param("\\/server/share", id="mixed-unc-backslash-first"),
        pytest.param(r"\\?\C:\Windows", id="extended-device-path"),
        pytest.param(r"\\.\C:\Windows", id="device-namespace"),
        pytest.param(r"\\?\UNC\server\share", id="extended-unc"),
        pytest.param("/\\?\\C:/Windows", id="mixed-device-path"),
        pytest.param("project:stream", id="ads"),
        pytest.param("project/file:stream:$DATA", id="typed-ads"),
        pytest.param("CON", id="reserved-con"),
        pytest.param("NUL.txt", id="reserved-nul-with-extension"),
        pytest.param("project/con.txt", id="nested-reserved-name"),
        pytest.param("nul.TXT", id="case-insensitive-reserved-name"),
        pytest.param("CON .txt", id="reserved-space-before-extension"),
        pytest.param("project\x00name", id="null-byte"),
        pytest.param("", id="empty-cwd"),
        pytest.param("project.", id="trailing-dot-alias"),
        pytest.param("project ", id="trailing-space-alias"),
        pytest.param("C:project", id="drive-relative"),
    ],
)
def test_unsafe_syntax_is_denied_before_filesystem_resolution(
    settings: Settings,
    audit: AuditLogger,
    audit_events: AuditEvents,
    monkeypatch: pytest.MonkeyPatch,
    cwd: str,
) -> None:
    guard = PathGuard(settings, audit)

    def unexpected_resolution(*args: Any, **kwargs: Any) -> str:
        pytest.fail("Unsafe syntax reached filesystem resolution")

    # Construct the guard first so its trusted roots can resolve normally. No
    # hostile string is passed to Path(), stat(), open(), or any network API.
    monkeypatch.setattr(os.path, "realpath", unexpected_resolution)
    _assert_denied(guard, cwd, audit_events)


def test_existing_sibling_with_root_prefix_is_denied(
    settings: Settings, audit: AuditLogger, audit_events: AuditEvents
) -> None:
    root = settings.allowed_roots[0]
    sibling = root.with_name(root.name + "_evil")
    sibling.mkdir()
    guard = PathGuard(settings, audit)
    _assert_denied(guard, str(sibling), audit_events)


@pytest.mark.skipif(os.name != "nt", reason="Requires a real Windows NTFS junction")
def test_junction_resolving_outside_root_is_denied(
    settings: Settings,
    audit: AuditLogger,
    audit_events: AuditEvents,
    outside_junction: Path,
) -> None:
    # The shared fixture creates and removes the real junction. Do not replace
    # realpath with a mock: this test exercises the OS canonicalization boundary.
    guard = PathGuard(settings, audit)
    _assert_denied(guard, str(outside_junction), audit_events)


def test_existing_file_is_not_a_valid_launch_directory(
    settings: Settings, audit: AuditLogger, audit_events: AuditEvents
) -> None:
    file_path = settings.allowed_roots[0] / "not-a-directory.txt"
    file_path.write_text("fixture", encoding="utf-8")
    guard = PathGuard(settings, audit)
    _assert_denied(guard, str(file_path), audit_events)


def test_missing_directory_is_denied(
    settings: Settings, audit: AuditLogger, audit_events: AuditEvents
) -> None:
    guard = PathGuard(settings, audit)
    _assert_denied(guard, "does-not-exist", audit_events)
