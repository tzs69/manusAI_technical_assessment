"""A real MCP stdio process and its private loopback login sidecar."""

from contextlib import asynccontextmanager
import hashlib
import hmac
import sys
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.shared.exceptions import MCPError


@pytest.fixture
def stdio_server(settings, tmp_path):
    # The SDK inherits only its curated OS env, then applies these explicit settings.
    # A temporary working directory catches accidental dependence on the repository CWD.
    params = StdioServerParameters(
        command=sys.executable, args=['-B', '-m', 'mcp_terminal', '--transport', 'stdio'],
        cwd=str(settings.allowed_roots[0]),
        env={'MCP_TERM_AUTH_KEY': settings.auth_key, 'MCP_TERM_AUTH_REQUIRED': 'true',
             'MCP_TERM_ALLOWED_ROOTS': str(settings.allowed_roots[0]),
             'MCP_TERM_AUTH_HTTP_PORT': '0', 'MCP_TERM_AUDIT_LOG': str(settings.audit_log_path),
             'TEMP': str(tmp_path), 'TMP': str(tmp_path)},
    )

    @asynccontextmanager
    async def connect():
        # Enter and exit AnyIO's SDK task groups in the same pytest test task.
        with (tmp_path / 'server.stderr').open('w+', encoding='utf-8') as err:
            async with stdio_client(params, errlog=err) as (read, write):
                async with ClientSession(read, write, read_timeout_seconds=20) as client:
                    assert (await client.initialize()).server_info.name == 'mcp-terminal'
                    yield client
            err.seek(0)
            assert settings.auth_key not in err.read()
        assert settings.auth_key not in settings.audit_log_path.read_text(encoding='utf-8')

    return connect


async def _call(client, tool, **arguments):
    result = await client.call_tool(tool, arguments)
    assert not result.is_error, tool
    assert isinstance(result.structured_content, dict), tool
    return result.structured_content


async def _denied_login_url(client):
    result = await client.call_tool('create_session', {})
    assert result.is_error and result.structured_content['error'] == 'AUTH_REQUIRED'
    url = result.structured_content['details']['login_url']
    parsed = urlsplit(url)
    assert parsed.scheme == 'http' and parsed.hostname == '127.0.0.1' and parsed.port
    assert parsed.path == '/auth/login' and not (parsed.username or parsed.password or parsed.fragment)
    assert parse_qs(parsed.query).get('challenge_id')
    with pytest.raises(MCPError, match='AUTH_REQUIRED'):
        await client.read_resource('terminal://sessions')
    return url


async def _logout(client):
    assert not (await _call(client, 'auth_logout'))['authenticated']
    assert not (await _call(client, 'auth_status'))['authenticated']
    await _denied_login_url(client)


async def test_browser_unlocks_stdio_terminal(stdio_server, settings, login_form, exercise_terminal):
    async with stdio_server() as client:
        assert not (await _call(client, 'auth_status'))['authenticated']
        login_url = await _denied_login_url(client)
        async with httpx.AsyncClient(trust_env=False, timeout=10, follow_redirects=False) as browser:
            health = await browser.get(login_url.partition('/auth/login')[0] + '/health')
            assert health.status_code == 200 and health.json() == {'status': 'ok', 'transport': 'stdio'}
            await login_form(browser, login_url, settings.auth_key)
        assert (await _call(client, 'auth_status'))['authenticated']
        await exercise_terminal(client)
        await _logout(client)


async def test_hmac_unlocks_stdio_without_plaintext_tool_arguments(stdio_server, settings, exercise_terminal):
    async with stdio_server() as client:
        await _denied_login_url(client)
        challenge = await _call(client, 'auth_request_challenge')
        proof = hmac.new(settings.auth_key.encode(), challenge['nonce'].encode(), hashlib.sha256).hexdigest()
        args = {'challenge_id': challenge['challenge_id'], 'hmac_response': proof}
        # Synthetic sentinel only: neither SDK text nor structured output may echo it.
        rejected = await client.call_tool('auth_verify', {**args, 'master_key': settings.auth_key})
        assert settings.auth_key not in rejected.model_dump_json()
        assert rejected.is_error and rejected.structured_content['error'] == 'INVALID_ARGUMENTS'
        status = await _call(client, 'auth_status')
        assert not status['authenticated'] and not status['locked']
        verified = await _call(client, 'auth_verify', **args)
        assert verified['authenticated'] and verified['remaining_sec'] > 0 and 'token' not in verified
        await exercise_terminal(client)
        await _logout(client)
