"""Real loopback HTTP authentication and terminal lifecycle through the MCP SDK."""

import asyncio
import socket
from contextlib import asynccontextmanager, nullcontext, suppress
from dataclasses import replace
from urllib.parse import urljoin, urlsplit

import httpx
import httpx2
import pytest
import uvicorn
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

from mcp_terminal.server.cli import create_http_app


class _EmbeddedServer(uvicorn.Server):
    def capture_signals(self):
        # Pytest, not the embedded server, owns this process's signal handlers.
        return nullcontext()


@asynccontextmanager
async def _running_http_app(settings):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        listener.bind(("127.0.0.1", 0))
        listener.listen(128)
        listener.setblocking(False)
        port = listener.getsockname()[1]
        config = replace(settings, http_host="127.0.0.1", http_port=port, auth_required=True)
        # The exact port must be known before building auth URLs/Host allowlists.
        # Pass this same open socket to Uvicorn; never close and rebind it.
        app = create_http_app(config)
        server = _EmbeddedServer(uvicorn.Config(
            app, host=config.http_host, port=port, lifespan="on", ws="none",
            access_log=False, log_config=None, proxy_headers=False,
            timeout_graceful_shutdown=5,
        ))
        task = asyncio.create_task(server.serve(sockets=[listener]), name="http-e2e-server")
        try:
            async with asyncio.timeout(10):
                while not server.started:
                    if task.done():
                        await task
                        raise AssertionError("HTTP E2E server exited before startup")
                    await asyncio.sleep(0.01)
            yield f"http://127.0.0.1:{port}", config
        finally:
            server.should_exit = True
            try:
                # Shield the task so the first deadline permits orderly ASGI
                # lifespan shutdown, which owns PTY/session cleanup.
                async with asyncio.timeout(15):
                    await asyncio.shield(task)
            except TimeoutError:
                task.cancel()
                try:
                    async with asyncio.timeout(5):
                        with suppress(asyncio.CancelledError):
                            await task
                finally:
                    raise AssertionError("HTTP E2E server exceeded its shutdown deadline")


@pytest.mark.asyncio
async def test_http_login_terminal_lifecycle_and_logout(settings, login_form, exercise_terminal):
    async with _running_http_app(settings) as (origin, config):
        async with httpx.AsyncClient(trust_env=False, timeout=10, follow_redirects=False) as browser:
            unauthenticated = await browser.get(f"{origin}/mcp")
            assert unauthenticated.status_code == 401
            assert unauthenticated.headers["www-authenticate"] == "Bearer"
            payload = unauthenticated.json()
            assert payload["error"] == "AUTH_REQUIRED"
            assert isinstance(payload["login_url"], str) and payload["login_url"]
            login_url = urljoin(origin, payload["login_url"])
            target = urlsplit(login_url)
            # Never hand an unvalidated server-supplied destination to login_form.
            assert (target.scheme, target.hostname, target.port) == (
                "http", "127.0.0.1", config.http_port,
            )
            assert target.username is None and target.password is None
            assert target.path == "/auth/login" and not target.fragment
            bearer = await login_form(browser, login_url, config.auth_key)
            assert isinstance(bearer, str) and bearer

            async def require_own_loopback(request):
                assert (request.url.scheme, request.url.host, request.url.port) == (
                    "http", "127.0.0.1", config.http_port,
                )

            # mcp 2.3 uses httpx2, not httpx, for its official HTTP transport.
            async with asyncio.timeout(120):
                async with httpx2.AsyncClient(
                    trust_env=False, timeout=30, follow_redirects=False,
                    headers={"Authorization": f"Bearer {bearer}"},
                    event_hooks={"request": [require_own_loopback]},
                ) as transport_client:
                    async with streamable_http_client(
                        f"{origin}/mcp", http_client=transport_client,
                    ) as (read_stream, write_stream):
                        async with ClientSession(read_stream, write_stream) as session:
                            await session.initialize()
                            await exercise_terminal(session)
                            logout = await session.call_tool("auth_logout", {})
                            assert not logout.is_error
                            assert logout.structured_content is not None
                            assert logout.structured_content["authenticated"] is False

            # Use a raw request so an SDK error cannot obscure HTTP revocation.
            revoked = await browser.get(
                f"{origin}/mcp", headers={"Authorization": f"Bearer {bearer}"},
            )
            assert revoked.status_code == 401
            assert revoked.headers["www-authenticate"] == "Bearer"
            assert revoked.json()["error"] == "AUTH_REQUIRED"
