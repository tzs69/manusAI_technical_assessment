"""Real HTTP boundary tests using synthetic loopback ASGI requests only.

No listener, external request, terminal command, or PTY session is started.
"""

import asyncio
import hashlib
import hmac
import re
from types import SimpleNamespace
from unittest.mock import Mock

import httpx
import pytest

from mcp_terminal.security import auth as auth_module
from mcp_terminal.server import cli


@pytest.fixture
async def http_client(settings, monkeypatch):
    # Model an ordinary account without relying on the test runner's OS token.
    monkeypatch.setattr(cli.PrivilegeGuard, "is_privileged", lambda self: (False, "synthetic ordinary account"))
    listener = Mock(side_effect=AssertionError("ASGI tests must not bind a listener"))
    monkeypatch.setattr(cli, "_listener", listener)
    app = cli.create_http_app(settings)
    # ASGITransport does not run lifespan; enter the real SDK/application lifespan.
    # AnyIO cancel scopes must enter/exit in one task, whereas pytest-asyncio may
    # execute async-generator fixture setup and teardown in different tasks.
    ready = asyncio.get_running_loop().create_future()
    stop = asyncio.Event()

    async def maintain_lifespan():
        try:
            async with app.app.router.lifespan_context(app.app):
                ready.set_result(None)
                await stop.wait()
        except BaseException as exc:
            if not ready.done():
                ready.set_exception(exc)
            raise

    lifespan_task = asyncio.create_task(maintain_lifespan())
    try:
        await ready
        transport = httpx.ASGITransport(app=app, client=("127.0.0.1", 41000))
        async with httpx.AsyncClient(
            transport=transport, base_url=f"http://127.0.0.1:{settings.http_port}",
            follow_redirects=False,
        ) as client:
            yield client
    finally:
        stop.set()
        await lifespan_task
    listener.assert_not_called()


@pytest.fixture
def auth_clock(monkeypatch):
    clock = SimpleNamespace(seconds=1000.0)
    # Patch only auth's reference, not the process-wide time module or event loop.
    monkeypatch.setattr(auth_module, "time", SimpleNamespace(monotonic=lambda: clock.seconds))
    return clock


def assert_security_headers(response):
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["referrer-policy"] == "same-origin"
    csp = response.headers["content-security-policy"]
    for directive in ("default-src 'none'", "base-uri 'none'", "frame-ancestors 'none'", "form-action 'self'"):
        assert directive in csp
    for name in ("content-security-policy", "x-frame-options", "cache-control",
                 "x-content-type-options", "referrer-policy"):
        assert len(response.headers.get_list(name)) == 1


def assert_auth_required(response):
    assert response.status_code == 401
    assert response.headers["www-authenticate"] == "Bearer"
    assert response.json()["error"] == "AUTH_REQUIRED"
    assert response.json()["login_url"].endswith("/auth/login")
    assert_security_headers(response)


def assert_no_auth_failure(audit_events):
    assert not [event for event in audit_events() if event["event"] in {"auth.failed", "auth.lockout"}]


async def challenge_for(client):
    response = await client.post("/auth/challenge", json={})
    assert response.status_code == 200
    assert_security_headers(response)
    challenge = response.json()
    assert re.fullmatch(r"[A-Za-z0-9_-]{1,64}", challenge["challenge_id"])
    assert re.fullmatch(r"[0-9a-f]{64}", challenge["nonce"])
    assert challenge["expires_at"]
    assert challenge["login_url"] == str(client.base_url.join(f"/auth/login?challenge_id={challenge['challenge_id']}"))
    return challenge


def proof_for(settings, challenge):
    return hmac.new(settings.auth_key.encode("utf-8"), challenge["nonce"].encode("ascii"), hashlib.sha256).hexdigest()


async def verify_json(client, settings, challenge):
    return await client.post("/auth/verify", json={
        "challenge_id": challenge["challenge_id"], "hmac_response": proof_for(settings, challenge),
    })


async def assert_bearer_reaches_mcp(client, token):
    # Ping is protocol-only: it cannot create a terminal or execute a command.
    response = await client.post("/mcp", headers={
        "Authorization": f"Bearer {token}", "Accept": "application/json, text/event-stream",
    }, json={"jsonrpc": "2.0", "id": 1, "method": "ping"})
    assert response.status_code == 200
    assert response.json() == {"jsonrpc": "2.0", "id": 1, "result": {}}
    assert_security_headers(response)


async def test_public_root_and_health_are_minimal_without_auth(http_client, settings, audit_events):
    root = await http_client.get("/")
    assert root.status_code == 302
    assert root.headers["location"] == "/auth/login"
    assert_security_headers(root)
    health = await http_client.get("/health")
    assert health.status_code == 200
    assert health.json() == {"status": "ok", "transport": "streamable-http"}
    assert settings.auth_key not in health.text
    assert str(settings.allowed_roots[0]) not in health.text
    assert_security_headers(health)
    assert audit_events() == []


async def test_login_has_matching_fresh_nonce_csp_and_security_headers(http_client):
    nonces = []
    for _ in range(2):
        response = await http_client.get("/auth/login")
        assert response.status_code == 200
        assert_security_headers(response)
        csp = response.headers["content-security-policy"]
        match = re.search(r"script-src 'nonce-([A-Za-z0-9_-]+)'", csp)
        assert match is not None
        nonce = match[1]
        assert f"style-src 'nonce-{nonce}'" in csp
        assert re.findall(r'<(?:script|style) nonce="([^"]+)"', response.text) == [nonce, nonce]
        assert "'unsafe-inline'" not in csp
        nonces.append(nonce)
    assert nonces[0] != nonces[1]


@pytest.mark.parametrize("challenge_id", ["<script>", "<b></b>", '"', "", "contains space", "a" * 65])
async def test_malformed_challenge_id_is_400_without_rendering_or_lockout(
    http_client, settings, audit_events, challenge_id,
):
    # Inert markup only: no code, event handlers, or browser execution.
    response = await http_client.get("/auth/login", params={"challenge_id": challenge_id})
    assert response.status_code == 400
    assert "<script>" not in response.text
    assert "<b>" not in response.text
    assert_security_headers(response)
    assert_no_auth_failure(audit_events)
    verified = await verify_json(http_client, settings, await challenge_for(http_client))
    assert verified.status_code == 200
    assert verified.json()["authenticated"] is True


async def test_duplicate_challenge_id_is_400_without_lockout(http_client, audit_events):
    response = await http_client.get("/auth/login", params=[("challenge_id", "first"), ("challenge_id", "second")])
    assert response.status_code == 400
    assert_security_headers(response)
    await challenge_for(http_client)
    assert_no_auth_failure(audit_events)


@pytest.mark.parametrize("headers, expected", [
    ({"Origin": "https://evil.example"}, 403),
    ({"Origin": "null"}, 403),
    ({"Host": "untrusted.invalid"}, 421),
])
async def test_origin_and_host_denial_do_not_lock_out_login(http_client, settings, audit_events, headers, expected):
    pending = await challenge_for(http_client)
    for path in ("/health", "/auth/login", "/mcp"):
        response = await http_client.get(path, headers=headers)
        assert response.status_code == expected
        assert_security_headers(response)
    mcp_post = await http_client.post('/mcp', headers=headers, json={})
    assert mcp_post.status_code == expected
    login_post = await http_client.post('/auth/login', headers=headers,
                                        data={'challenge_id': pending['challenge_id'], 'master_key': 'synthetic-incorrect'})
    assert login_post.status_code == expected
    assert_no_auth_failure(audit_events)
    verified = await verify_json(http_client, settings, pending)
    assert verified.status_code == 200
    await assert_bearer_reaches_mcp(http_client, verified.json()["token"])


@pytest.mark.parametrize("provenance", [
    "missing",
    "null-origin",
    "null-origin-with-same-origin-referer",
    "cross-origin",
    "other-loopback-origin",
    "wrong-port",
    "cross-origin-referer",
    "cross-site",
])
async def test_browser_login_csrf_denial_does_not_consume_challenge_or_lock_out(
    http_client, settings, audit_events, provenance,
):
    pending = await challenge_for(http_client)
    origin = str(http_client.base_url).rstrip("/")
    referer = f"{origin}/auth/login?challenge_id={pending['challenge_id']}"
    wrong_port = (settings.http_port % 65535) + 1
    # Synthetic headers verify server-side validation; native browser form
    # submission is validated separately in live acceptance testing.
    page = await http_client.get("/auth/login", params={"challenge_id": pending["challenge_id"]})
    assert page.status_code == 200
    assert_security_headers(page)
    cases = {
        "missing": {},
        "null-origin": {"Origin": "null"},
        "null-origin-with-same-origin-referer": {"Origin": "null", "Referer": referer},
        "cross-origin": {"Origin": "https://evil.example"},
        "other-loopback-origin": {"Origin": f"http://localhost:{settings.http_port}"},
        "wrong-port": {"Origin": f"http://127.0.0.1:{wrong_port}"},
        "cross-origin-referer": {"Origin": origin, "Referer": "https://evil.example/form"},
        "cross-site": {"Origin": origin, "Referer": referer, "Sec-Fetch-Site": "cross-site"},
    }
    fields = {"challenge_id": pending["challenge_id"], "master_key": settings.auth_key}
    denied = await http_client.post("/auth/login", data=fields, headers=cases[provenance])
    assert denied.status_code == 403
    assert_security_headers(denied)
    assert_no_auth_failure(audit_events)
    accepted = await http_client.post("/auth/login", data=fields, headers={"Origin": origin, "Referer": referer})
    assert accepted.status_code == 200
    assert "Authenticated" in accepted.text
    token = re.search(r'id="token" readonly value="([A-Za-z0-9_-]+)"', accepted.text)
    assert token is not None
    assert_security_headers(accepted)
    await assert_bearer_reaches_mcp(http_client, token[1])


@pytest.mark.parametrize("authorization", [None, "Bearer synthetic-invalid-token", "Basic synthetic", "Bearer"])
async def test_missing_and_invalid_mcp_bearer_return_401_without_lockout(http_client, audit_events, authorization):
    headers = {} if authorization is None else {"Authorization": authorization}
    assert_auth_required(await http_client.post("/mcp", headers=headers, json={}))
    await challenge_for(http_client)
    assert_no_auth_failure(audit_events)


async def test_json_auth_logout_revokes_bearer_without_default_grant_fallback(
    http_client, settings, audit_events, auth_clock,
):
    verified = await verify_json(http_client, settings, await challenge_for(http_client))
    assert verified.status_code == 200
    payload = verified.json()
    assert payload["authenticated"] is True
    assert payload["expires_at"]
    assert payload["remaining_sec"] == settings.auth_ttl_sec
    assert payload["retry_after_sec"] == 0
    token = payload["token"]
    assert re.fullmatch(r"[A-Za-z0-9_-]{43}", token)
    assert_security_headers(verified)
    await assert_bearer_reaches_mcp(http_client, token)
    # Even with an existing default grant, missing or invalid HTTP credentials fail.
    for headers in ({}, {"Authorization": "Bearer synthetic-invalid-token"}):
        assert_auth_required(await http_client.post("/mcp", headers=headers, json={}))
        assert_auth_required(await http_client.post("/auth/logout", headers=headers, json={}))
    await assert_bearer_reaches_mcp(http_client, token)
    logout = await http_client.post("/auth/logout", headers={"Authorization": f"Bearer {token}"}, json={})
    assert logout.status_code == 200
    assert logout.json() == {"authenticated": False}
    assert_security_headers(logout)
    assert_auth_required(await http_client.post("/mcp", headers={"Authorization": f"Bearer {token}"}, json={}))
    assert_auth_required(await http_client.post("/auth/logout", headers={"Authorization": f"Bearer {token}"}, json={}))
    events = audit_events()
    assert any(event["event"] == "auth.success" for event in events)
    assert any(event["event"] == "auth.logout" and event["outcome"] == "revoked" for event in events)
    assert_no_auth_failure(audit_events)
    serialized = str(events)
    assert settings.auth_key not in serialized
    assert token not in serialized


@pytest.mark.parametrize("failure_method", ["browser", "json"])
async def test_failed_login_exact_60_second_lockout_blocks_valid_credentials_until_deadline(
    http_client, settings, audit_events, auth_clock, failure_method,
):
    assert settings.auth_max_failures == 1
    assert settings.auth_lockout_sec == 60
    failed = await challenge_for(http_client)
    pending = await challenge_for(http_client)
    origin = {"Origin": str(http_client.base_url).rstrip("/")}
    if failure_method == "browser":
        response = await http_client.post("/auth/login", headers=origin, data={
            "challenge_id": failed["challenge_id"], "master_key": "synthetic-wrong-key",
        })
        assert "Locked out" in response.text
    else:
        correct = proof_for(settings, failed)
        wrong = ("1" if correct[0] == "0" else "0") + correct[1:]
        response = await http_client.post("/auth/verify", json={
            "challenge_id": failed["challenge_id"], "hmac_response": wrong,
        })
        assert response.json()["authenticated"] is False
        assert response.json()["error"] == "AUTH_LOCKED"
        assert response.json()["retry_after_sec"] == 60
    assert response.status_code == 429
    assert response.headers["retry-after"] == "60"
    assert_security_headers(response)
    for elapsed, retry in ((0, 60), (59.999, 1)):
        auth_clock.seconds = 1000.0 + elapsed
        for attempt in (
            await verify_json(http_client, settings, pending),
            await http_client.post("/auth/login", headers=origin, data={
                "challenge_id": pending["challenge_id"], "master_key": settings.auth_key,
            }),
            await http_client.post("/auth/challenge", json={}),
        ):
            assert attempt.status_code == 429
            assert attempt.headers["retry-after"] == str(retry)
            assert_security_headers(attempt)
        page = await http_client.get("/auth/login")
        assert page.status_code == 200
        assert "Locked out" in page.text
        assert page.headers["retry-after"] == str(retry)
        assert_auth_required(await http_client.post("/auth/logout", json={}))
    events = audit_events()
    assert len([event for event in events if event["event"] == "auth.failed"]) == 1
    assert not [event for event in events if event["event"] == "auth.success"]
    assert any(event["event"] == "auth.lockout" and event["outcome"] == "locked"
               and event["retry_after_sec"] == 60 for event in events)
    auth_clock.seconds = 1060.0
    recovered = await verify_json(http_client, settings, pending)
    assert recovered.status_code == 200
    assert recovered.json()["authenticated"] is True
    assert recovered.json()["retry_after_sec"] == 0
    assert "retry-after" not in recovered.headers
    await assert_bearer_reaches_mcp(http_client, recovered.json()["token"])


@pytest.mark.parametrize("host", ["0.0.0.0", "192.0.2.1", "::"])
def test_nonloopback_cli_option_exits_2_without_startup(host, monkeypatch, capsys):
    run = Mock(side_effect=AssertionError("invalid host must not start runtime"))
    listener = Mock(side_effect=AssertionError("invalid host must not bind"))
    monkeypatch.setattr(cli, "_run", run)
    monkeypatch.setattr(cli, "_listener", listener)
    with pytest.raises(SystemExit) as exc:
        cli.main(["--transport", "streamable-http", "--host", host])
    assert exc.value.code == 2
    assert "invalid choice" in capsys.readouterr().err
    run.assert_not_called()
    listener.assert_not_called()


def test_nonloopback_environment_host_returns_2_without_startup(settings, monkeypatch, capsys):
    monkeypatch.setattr(cli.os, "environ", {
        "MCP_TERM_HTTP_HOST": "192.0.2.1", "MCP_TERM_ALLOWED_ROOTS": str(settings.allowed_roots[0]),
        "MCP_TERM_AUTH_KEY": settings.auth_key, "MCP_TERM_AUDIT_LOG": str(settings.audit_log_path),
    })
    run = Mock(side_effect=AssertionError("invalid host must not start runtime"))
    listener = Mock(side_effect=AssertionError("invalid host must not bind"))
    monkeypatch.setattr(cli, "_run", run)
    monkeypatch.setattr(cli, "_listener", listener)
    assert cli.main(["--transport", "streamable-http"]) == 2
    assert "Invalid configuration" in capsys.readouterr().err
    run.assert_not_called()
    listener.assert_not_called()


@pytest.mark.parametrize("transport", ["stdio", "streamable-http"])
def test_elevated_mock_cli_returns_1_before_backend_or_bind(settings, audit_events, monkeypatch, capsys, transport):
    monkeypatch.setattr(cli.os, "environ", {
        "MCP_TERM_ALLOWED_ROOTS": str(settings.allowed_roots[0]), "MCP_TERM_AUTH_KEY": settings.auth_key,
        "MCP_TERM_AUDIT_LOG": str(settings.audit_log_path),
    })
    inspection = Mock(return_value=(True, "synthetic elevated process token"))
    monkeypatch.setattr(cli.PrivilegeGuard, "is_privileged", inspection)
    listener = Mock(side_effect=AssertionError("elevated startup must not bind"))
    backend = Mock(side_effect=AssertionError("elevated startup must not construct a PTY backend"))
    monkeypatch.setattr(cli, "_listener", listener)
    monkeypatch.setattr(cli, "PtyBackend", backend)
    assert cli.main(["--transport", transport]) == 1
    inspection.assert_called_once()
    listener.assert_not_called()
    backend.assert_not_called()
    error = capsys.readouterr().err
    assert "Unprivileged execution required" in error
    assert settings.auth_key not in error
    assert any(event["event"] == "security.privilege_denied" and event["outcome"] == "denied"
               for event in audit_events())
