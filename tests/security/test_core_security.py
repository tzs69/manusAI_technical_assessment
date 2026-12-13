"""Security contracts through SessionManager; never dispatch denied commands to an OS shell."""

import asyncio

import pytest

from mcp_terminal.config import PolicyOverrides
from mcp_terminal.exceptions import SecurityError, SessionLimitError
from mcp_terminal.models import SessionStatus


class NoSpawn:
    """Tripwire: a request meant to be denied must not cross the process boundary."""

    def spawn(self, *args, **kwargs):
        pytest.fail("manager reached backend.spawn for a denied launch")


async def _assert_denied(awaitable, code, audit_events, event):
    before = len(audit_events())
    with pytest.raises(SecurityError) as err:
        await awaitable
    assert err.value.code == code
    assert any(r['event'] == event and r['outcome'] == 'denied' for r in audit_events()[before:])


@pytest.mark.parametrize('location', ['junction', 'traversal', 'unc'])
async def test_path_rejected_before_spawn(location, request, manager_factory, audit_events):
    if location == 'junction':
        cwd = str(request.getfixturevalue('outside_junction'))
    else:
        cwd = '../../Windows' if location == 'traversal' else r'\\127.0.0.1\c$'
    async with manager_factory(backend=NoSpawn()) as manager:
        await _assert_denied(manager.create_session(cwd=cwd), 'PATH_DENIED', audit_events, 'path.denied')


@pytest.mark.parametrize('name', ['NODE_OPTIONS', 'PYTHONSTARTUP'])
async def test_env_override_rejected_before_spawn(name, manager_factory, audit_events):
    async with manager_factory(backend=NoSpawn()) as manager:
        await _assert_denied(manager.create_session(env={name: 'fixture'}), 'ENV_DENIED', audit_events, 'env.denied')


@pytest.mark.parametrize('exe', ['sudo', 'format'])
async def test_command_rejected_before_spawn(exe, manager_factory, audit_events):
    async with manager_factory(backend=NoSpawn()) as manager:
        await _assert_denied(manager.create_session(exe), 'POLICY_DENIED', audit_events, 'policy.denied')


async def test_fragmented_stdin_is_checked_before_line_is_delivered(manager_factory, python_exe, audit_events, wait_output):
    # Only a data reader receives stdin, never a command interpreter. 'su' is
    # itself a denied executable, so rejection on the first write is valid.
    async with manager_factory(policy_overrides=PolicyOverrides(blocked_executables=('fixtureblocked',))) as manager:
        session = (await manager.create_session(python_exe, ['-I', '-c', 'input()'], wait_ms=0)).session
        sid = session.session_id

        async def send_fragments():
            await manager.write_input(sid, 'su', append_newline=False, wait_ms=0)
            await manager.write_input(sid, 'do id', wait_ms=0)

        await _assert_denied(send_fragments(), 'POLICY_DENIED', audit_events, 'policy.denied')
        # Fresh reader and a harmless configured rule: neither fragment alone
        # can cause a denial, so this independently verifies cross-write state.
        reader = "print('observed:', len(input()))"
        fresh = (await manager.create_session(python_exe, ['-I', '-c', reader], wait_ms=0)).session
        await manager.write_input(fresh.session_id, 'fixture', append_newline=False, wait_ms=0)
        await _assert_denied(manager.write_input(fresh.session_id, 'blocked', wait_ms=0),
                             'POLICY_DENIED', audit_events, 'policy.denied')
        await manager.write_input(fresh.session_id, 'ok', wait_ms=0)
        await wait_output(manager, fresh.session_id, 'observed: 9')  # Only 'fixtureok' arrived.


async def test_secret_absent_from_live_process(manager, python_exe, monkeypatch, wait_ended):
    monkeypatch.setenv('TEST_FAKE_API_KEY', 'synthetic-parent-only-value')
    # Positive control distinguishes a sanitized env from a broken/empty one.
    code = ("import os; print('ENV_CHECK', 'TEST_FAKE_API_KEY' in os.environ, "
            "os.getenv('WAVE_CONTROL', 'MISSING'))")
    result = await manager.create_session(python_exe, ['-I', '-c', code], env={'WAVE_CONTROL': 'present'}, wait_ms=0)
    sid = result.session.session_id
    assert (await wait_ended(manager, sid)).exit_code == 0
    chunk = await manager.read_output(sid, cursor=0)
    assert 'ENV_CHECK False present' in chunk.output
    assert 'synthetic-parent-only-value' not in chunk.output


async def test_concurrent_admission_and_slot_reuse(manager_factory, python_exe):
    async with manager_factory(max_sessions=1) as manager:
        async def create():
            return await manager.create_session(python_exe, ['-I', '-c', 'import time; time.sleep(30)'], wait_ms=0)

        results = await asyncio.gather(create(), create(), return_exceptions=True)
        errors = [r for r in results if isinstance(r, BaseException)]
        assert len(errors) == 1 and isinstance(errors[0], SessionLimitError)
        assert errors[0].code == 'SESSION_LIMIT_REACHED'
        active = manager.list_sessions(include_exited=False)
        assert active.active_count == len(active.sessions) == 1
        await manager.terminate_session(active.sessions[0].session_id, grace_ms=0)
        assert (await create()).session.status is SessionStatus.RUNNING


async def test_two_mib_output_is_bounded_and_signals_loss(manager_factory, python_exe, wait_ended):
    capacity = 8192
    # Fixed 2 MiB workload, plus one end marker. Line breaks allow a terminal
    # renderer to scroll naturally (raw cursors also count its control bytes).
    code = ("import sys; block=('0123456789abcdef'*4+'\\n')*16; "
            "sys.stdout.write((block*2048)[:2097152]+'\\nWAVE_FLOOD_DONE\\n')")
    async with manager_factory(max_buffer_chars=capacity) as manager:
        sid = (await manager.create_session(python_exe, ['-I', '-c', code], wait_ms=0)).session.session_id
        end = await wait_ended(manager, sid, timeout=60)
        assert end.status is SessionStatus.EXITED and end.exit_code == 0
        assert end.buffer_start_cursor > 0
        assert end.buffer_end_cursor - end.buffer_start_cursor == capacity
        chunk = await manager.read_output(sid, cursor=0, max_chars=capacity * 2, strip_ansi=False)
        assert chunk.truncated and len(chunk.output) == capacity
        assert (chunk.start_cursor, chunk.next_cursor) == (end.buffer_start_cursor, end.buffer_end_cursor)
        assert 'WAVE_FLOOD_DONE' in chunk.output
