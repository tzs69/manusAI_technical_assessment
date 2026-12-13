"""Wave 1 fixtures: isolated filesystem, real security components, no transport."""

import asyncio
import json
import os
import subprocess
import sys
from contextlib import asynccontextmanager
from dataclasses import replace
from pathlib import Path

import pytest

from mcp_terminal.backend.pty_backend import PtyBackend
from mcp_terminal.config import Settings
from mcp_terminal.models import SessionStatus
from mcp_terminal.security.audit import AuditLogger
from mcp_terminal.security.env_sanitizer import EnvSanitizer
from mcp_terminal.security.path_guard import PathGuard
from mcp_terminal.security.policy import CommandPolicyEngine
from mcp_terminal.security.privilege import PrivilegeGuard
from mcp_terminal.sessions.manager import SessionManager


@pytest.fixture
def settings(tmp_path):
    root = tmp_path / "workspace"
    root.mkdir()
    return Settings.from_env({
        "MCP_TERM_ALLOWED_ROOTS": str(root),
        "MCP_TERM_AUDIT_LOG": str(tmp_path / "audit.jsonl"),
        "MCP_TERM_AUTH_KEY": "synthetic-wave-one-fixture",
    })


@pytest.fixture
def audit(settings):
    return AuditLogger(settings)


@pytest.fixture
def audit_events(settings):
    def read():
        path = settings.audit_log_path
        return [json.loads(line) for line in path.read_bytes().splitlines()] if path.exists() else []

    return read


@pytest.fixture
def outside_junction(tmp_path, settings):
    target = tmp_path / "outside"
    target.mkdir()
    link = settings.allowed_roots[0] / "junction"
    if os.name == "nt":
        # Only fixed, relative operands reach cmd.exe; no temp path interpolation.
        cmd = Path(os.environ["SystemRoot"]) / "System32" / "cmd.exe"
        subprocess.run([cmd, "/d", "/c", "mklink", "/J", r"workspace\junction", "outside"],
                       cwd=tmp_path, capture_output=True, check=True, timeout=10)
    else:
        link.symlink_to(target, target_is_directory=True)
    try:
        assert link.resolve(strict=True) == target.resolve(strict=True)
        if os.name == "nt":
            assert link.is_junction()
        yield link
    finally:
        if os.name == "nt":
            link.rmdir()  # Remove only the junction, not the target.
        else:
            link.unlink()


@pytest.fixture
def manager_factory(settings):
    @asynccontextmanager
    async def open_manager(*, backend=None, **changes):
        config = replace(settings, **changes)
        logger = AuditLogger(config)
        manager = SessionManager(
            config, PtyBackend() if backend is None else backend, PrivilegeGuard(),
            PathGuard(config, logger), EnvSanitizer(config, logger),
            CommandPolicyEngine(config, logger), logger,
        )
        try:
            yield manager
        finally:
            await manager.shutdown()
            assert manager.list_sessions().active_count == 0

    return open_manager


@pytest.fixture
async def manager(manager_factory):
    async with manager_factory() as instance:
        yield instance


@pytest.fixture
def python_exe():
    # Launch the actual interpreter, not the Windows venv redirector. The PID
    # under test should belong to the interactive Python process itself.
    return sys.base_exec_prefix + "\\python.exe" if os.name == "nt" else sys.executable


@pytest.fixture
def wait_output():
    async def read(manager, sid, pattern, *, cursor=0, wait_ms=8000):
        chunk = await manager.read_output(sid, cursor=cursor, wait_for_regex=pattern, wait_ms=wait_ms)
        assert chunk.matched_regex, (pattern, chunk.status, chunk.output[-1200:])
        return chunk

    return read


@pytest.fixture
def wait_ended():
    async def wait(manager, sid, timeout=15):
        # get_session is passive; read_output would reset the inactivity clock.
        async with asyncio.timeout(timeout):
            while (summary := manager.get_session(sid)).status is SessionStatus.RUNNING:
                await asyncio.sleep(0.05)
        return summary

    return wait
