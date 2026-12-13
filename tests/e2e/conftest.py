"""Shared black-box client checks: no imports from the terminal server."""

import asyncio
import json
import secrets
from dataclasses import replace
from html.parser import HTMLParser
from urllib.parse import urlsplit

import pytest


@pytest.fixture
def settings(settings):
    # Keep the parent fixture's temporary roots and audit log, but never expose
    # its well-known unit-test master key on an actual loopback listener.
    return replace(settings, auth_key=secrets.token_urlsafe(32))


class _LoginInputs(HTMLParser):
    def __init__(self):
        super().__init__()
        self.challenge = None
        self.token = None
        self.has_form = False

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == 'form' and (attrs.get('method', '').lower(), attrs.get('action')) == ('post', '/auth/login'):
            self.has_form = True
        if tag == 'input' and attrs.get('name') == 'challenge_id':
            self.challenge = attrs.get('value')
        if tag == 'input' and attrs.get('id') == 'token':
            self.token = attrs.get('value')


@pytest.fixture
def login_form():
    async def submit(client, absolute_login_url, synthetic_master_key):
        parts = urlsplit(str(absolute_login_url))
        assert parts.scheme == 'http' and parts.hostname in {'127.0.0.1', '::1', 'localhost'}
        assert parts.port and not (parts.username or parts.password or parts.fragment)
        assert parts.path == '/auth/login'
        origin = f'{parts.scheme}://{parts.netloc}'
        page = await client.get(str(absolute_login_url), follow_redirects=False)
        assert page.status_code == 200
        assert page.headers.get_list('referrer-policy') == ['same-origin']
        form = _LoginInputs()
        form.feed(page.text)
        assert form.has_form and form.challenge
        # Literal Origin: null must stay 403 before verify_key even with same-origin Referer.
        rejected = await client.post(origin + '/auth/login',
                                     headers={'Origin': 'null', 'Referer': str(absolute_login_url)},
                                     data={'challenge_id': form.challenge, 'master_key': 'synthetic-not-verified'},
                                     follow_redirects=False)
        assert rejected.status_code == 403
        assert rejected.headers.get_list('referrer-policy') == ['same-origin']
        # Synthetic headers mirror same-origin policy; native browser acceptance is separate.
        result = await client.post(origin + '/auth/login',
                                   headers={'Origin': origin, 'Referer': str(absolute_login_url)},
                                   data={'challenge_id': form.challenge, 'master_key': synthetic_master_key},
                                   follow_redirects=False)
        assert result.status_code == 200
        assert result.headers.get_list('referrer-policy') == ['same-origin']
        assert synthetic_master_key not in result.text
        logged_in = _LoginInputs()
        logged_in.feed(result.text)
        assert logged_in.token, 'Successful browser login must issue a bearer'
        return logged_in.token

    return submit


async def _call(client, tool, **kwargs):
    async with asyncio.timeout(20):
        result = await client.call_tool(tool, kwargs)
    assert not result.is_error, f'{tool} returned an MCP tool error'
    assert isinstance(result.structured_content, dict), f'{tool} had no structured result'
    return result.structured_content


async def _resource(client, uri):
    async with asyncio.timeout(10):
        response = await client.read_resource(uri)
    assert len(response.contents) == 1
    content = response.contents[0]
    assert content.mime_type == 'application/json'
    return json.loads(content.text)


@pytest.fixture
def exercise_terminal(python_exe):
    async def exercise(client):
        created = await _call(client, 'create_session', command=python_exe, args=['-I', '-S', '-q', '-i'],
                              name='transport-check', wait_ms=0)
        sid = created['session']['session_id']
        try:
            async def expect(pattern, cursor):
                chunk = await _call(client, 'read_output', session_id=sid, cursor=cursor,
                                    wait_for_regex=pattern, wait_ms=8000)
                assert chunk['matched_regex'] and pattern in chunk['output'], pattern
                assert not chunk['truncated'] and cursor == chunk['start_cursor'] < chunk['next_cursor']
                return chunk['next_cursor']

            cursor = await expect('>>> ', 0)
            # Never match the input echo: only the interpreter can assemble the marker.
            line = "import time; n = 6; print('sleep:', n * 7); time.sleep(30)"
            written = await _call(client, 'write_input', session_id=sid, input=line, wait_ms=0)
            assert written['written_chars'] == len(line) + 1
            cursor = await expect('sleep: 42', cursor)
            interrupt = await _call(client, 'send_control', session_id=sid, key='ctrl_c', wait_ms=0)
            assert interrupt['key'] == 'ctrl_c'
            cursor = await expect('KeyboardInterrupt', cursor)
            resized = await _call(client, 'resize_session', session_id=sid, cols=94, rows=23)
            assert (resized['cols'], resized['rows']) == (94, 23)
            await _call(client, 'write_input', session_id=sid, input="print('resumed:', n + 9)", wait_ms=0)
            await expect('resumed: 15', cursor)
            status = await _call(client, 'get_session', session_id=sid)
            assert status['status'] == 'running' and status['pid'] == created['session']['pid']
            listing = await _call(client, 'list_sessions', include_exited=False)
            assert listing['active_count'] == 1 and [s['session_id'] for s in listing['sessions']] == [sid]
            rows = await _resource(client, 'terminal://sessions')
            assert [s['session_id'] for s in rows] == [sid]
            resource = await _resource(client, f'terminal://sessions/{sid}/status')
            assert (resource['session_id'], resource['status'], resource['cols'], resource['rows']) == (sid, 'running', 94, 23)
        finally:
            stopped = await _call(client, 'terminate_session', session_id=sid, grace_ms=0)
            assert stopped['status'] == 'terminated' and stopped['session_id'] == sid
        assert (await _call(client, 'list_sessions', include_exited=False))['active_count'] == 0
        return sid

    return exercise
