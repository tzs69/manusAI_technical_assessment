"""Run the terminal controller locally over stdio or Streamable HTTP."""

from __future__ import annotations

import argparse
import asyncio
import os
import socket
import sys
from collections.abc import AsyncIterator, Sequence
from contextlib import asynccontextmanager, contextmanager, nullcontext
from dataclasses import dataclass

import uvicorn
from mcp.server.mcpserver import MCPServer
from starlette.applications import Starlette
from starlette.routing import Mount
from starlette.types import ASGIApp

from ..backend import PtyBackend
from ..config import Settings
from ..exceptions import PrivilegeError
from ..security import AuditLogger, AuthManager, CommandPolicyEngine, EnvSanitizer, PathGuard, PrivilegeGuard
from ..sessions.manager import SessionManager
from . import request_bearer
from .auth_http import SecurityBoundary, auth_routes, sdk_security
from .mcp_app import create_mcp_server


@dataclass(frozen=True, repr=False)
class _Runtime:
    auth: AuthManager
    sessions: SessionManager
    mcp: MCPServer


def _runtime(settings: Settings, *, stdio: bool = False) -> _Runtime:
    audit = AuditLogger(settings)
    guard = PrivilegeGuard()
    guard.assert_unprivileged(audit=audit)  # Before both socket.bind and stdio startup.
    auth = AuthManager(settings, audit)
    sessions = SessionManager(settings, PtyBackend(), guard, PathGuard(settings, audit),
                              EnvSanitizer(settings, audit), CommandPolicyEngine(settings, audit), audit)
    return _Runtime(auth, sessions, create_mcp_server(auth, sessions, stdio=stdio))


def _bind_host(host: str) -> str:
    # No DNS resolution, wildcard listeners, or cleartext credentials on the LAN.
    if host not in {"localhost", "127.0.0.1", "::1"}:
        raise ValueError("The HTTP listener must use a loopback address")
    return "127.0.0.1" if host == "localhost" else host


def _origin(host: str, port: int) -> str:
    return f"http://{'[::1]' if host == '::1' else host}:{port}"


def _http_app(settings: Settings, runtime: _Runtime) -> ASGIApp:
    host = _bind_host(settings.http_host)
    port = settings.http_port
    runtime.auth.set_login_base_url(_origin(host, port))
    # Only the HTTP *protocol* is stateless: the PTYs and their cursors belong to
    # runtime.sessions, not to an SDK connection. No long-lived protocol task
    # should capture a previous HTTP request's bearer context.
    sdk = runtime.mcp.streamable_http_app(streamable_http_path="/mcp", host=settings.http_host,
                                          transport_security=sdk_security(settings, port),
                                          stateless_http=True, json_response=True)

    @asynccontextmanager
    async def lifespan(_: Starlette) -> AsyncIterator[None]:
        token = request_bearer.set("")  # Default for any SDK background task in HTTP mode.
        try:
            async with sdk.router.lifespan_context(sdk):
                yield
        finally:
            try:
                await runtime.sessions.shutdown()
            finally:
                request_bearer.reset(token)

    transport = "streamable-http"
    app = Starlette(routes=[*auth_routes(runtime.auth, transport), Mount("/", app=sdk)], lifespan=lifespan)
    return SecurityBoundary(app, settings=settings, auth=runtime.auth, port=port, transport=transport)


def create_http_app(settings: Settings | None = None) -> ASGIApp:
    """Create a guarded ASGI app; the ASGI host must run the lifespan protocol."""
    settings = settings or Settings.from_env()
    return _http_app(settings, _runtime(settings))


def _notice(settings: Settings, origin: str) -> None:
    print(f"mcp-terminal login_url: {origin}/auth/login", file=sys.stderr, flush=True)
    if settings.auth_key_generated:
        print(f"Generated MCP_TERM_AUTH_KEY: {settings.auth_key}", file=sys.stderr, flush=True)
    if not settings.auth_required:
        print("Warning: terminal authentication is disabled.", file=sys.stderr, flush=True)


def _uvicorn(app: ASGIApp, host: str, port: int) -> uvicorn.Config:
    return uvicorn.Config(app, host=host, port=port, lifespan="on", access_log=False,
                          proxy_headers=False, ws="none", log_config=None, server_header=False,
                          limit_concurrency=128, timeout_graceful_shutdown=5)


class _SidecarServer(uvicorn.Server):
    def capture_signals(self):
        # The stdio runner owns this process. An embedded uvicorn must not
        # swallow Ctrl+C while the MCP server is waiting for more input.
        return nullcontext()


@contextmanager
def _listener(host: str, port: int):
    family = socket.AF_INET6 if host == "::1" else socket.AF_INET
    with socket.socket(family, socket.SOCK_STREAM) as sock:
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        sock.bind((host, port))
        sock.listen(128)
        yield sock  # No close-and-rebind race between discovery and serving.


async def _serve_stdio(settings: Settings, runtime: _Runtime) -> None:
    host = "127.0.0.1"
    with _listener(host, settings.auth_http_port) as sock:
        port = sock.getsockname()[1]
        origin = _origin(host, port)
        runtime.auth.set_login_base_url(origin)
        sidecar_app = SecurityBoundary(Starlette(routes=auth_routes(runtime.auth, "stdio")),
                                       settings=settings, auth=runtime.auth, port=port, transport="stdio")
        server = _SidecarServer(_uvicorn(sidecar_app, host, port))
        async with asyncio.TaskGroup() as group:
            sidecar = group.create_task(server.serve(sockets=[sock]), name="loopback-auth")
            try:
                async with asyncio.timeout(10):
                    while not server.started:
                        if sidecar.done():
                            await sidecar
                            raise RuntimeError("Loopback login server did not start")
                        await asyncio.sleep(0.01)
                _notice(settings, origin)
                await runtime.mcp.run_stdio_async()
            finally:
                server.should_exit = True


async def _run(settings: Settings, transport: str) -> None:
    runtime = _runtime(settings, stdio=transport == "stdio")
    if transport == "stdio":
        try:
            await _serve_stdio(settings, runtime)
        finally:
            await runtime.sessions.shutdown()
        return
    app = _http_app(settings, runtime)
    host, port = _bind_host(settings.http_host), settings.http_port
    with _listener(host, port) as sock:
        _notice(settings, _origin(host, port))
        await uvicorn.Server(_uvicorn(app, host, port)).serve(sockets=[sock])  # lifespan owns PTY shutdown


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="mcp-terminal", description=__doc__, allow_abbrev=False,
                                     epilog="Other settings use MCP_TERM_* environment variables. "
                                            "Set MCP_TERM_AUTH_KEY in the environment, not on the command line.")
    parser.add_argument("--transport", choices=("stdio", "streamable-http"), default="stdio")
    parser.add_argument("--host", dest="http_host", choices=("127.0.0.1", "localhost", "::1"),
                        help="Streamable HTTP bind address (loopback only)")
    parser.add_argument("--port", dest="http_port", type=int, help="Streamable HTTP listener port")
    parser.add_argument("--auth-http-port", type=int, help="stdio loopback login port; 0 selects a free port")
    parser.add_argument("--allowed-roots", nargs="+", metavar="DIR", help="allowed launch directories")
    parser.add_argument("--default-shell", metavar="EXE")
    parser.add_argument("--policy-mode", choices=("interactive", "allowlist"))
    parser.add_argument("--policy-file", metavar="JSON_FILE")
    parser.add_argument("--allowed-origins", metavar="ORIGINS", help="comma-separated HTTP Origin allowlist")
    parser.add_argument("--max-sessions", type=int)
    parser.add_argument("--auth-ttl-sec", type=int)
    parser.add_argument("--audit-log", metavar="FILE", help="JSONL audit log path")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = vars(_parser().parse_args(argv))
    transport = args.pop("transport")
    env = dict(os.environ)
    for name, value in args.items():
        if value is not None:
            env["MCP_TERM_" + name.upper()] = os.pathsep.join(value) if name == "allowed_roots" else str(value)
    try:
        settings = Settings.from_env(env)
        if transport == "streamable-http":
            _bind_host(settings.http_host)
    except (ValueError, OSError, IndexError, TypeError, AttributeError):
        print("Invalid configuration. Check CLI options, MCP_TERM_* values, roots, and policy file.", file=sys.stderr)
        return 2
    try:
        asyncio.run(_run(settings, transport))
    except PrivilegeError as exc:
        print(exc.message, file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130
    except Exception as exc:
        # Exception messages and reprs of configuration objects may contain credentials.
        print(f"Terminal server failed ({type(exc).__name__}). Check listener ports, policy and audit settings.",
              file=sys.stderr)
        return 1
    return 0
