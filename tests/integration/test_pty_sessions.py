"""Live terminal behavior. Markers are computed, not echoed in the input line."""

import asyncio
import os
import re
from contextlib import ExitStack

import pytest

from mcp_terminal.models import ControlKey, SessionStatus


async def _repl(manager, python_exe, wait_output):
    result = await manager.create_session(python_exe, ["-I", "-S", "-q", "-i"], wait_ms=0)
    sid = result.session.session_id
    prompt = await wait_output(manager, sid, ">>> ")
    return sid, prompt.next_cursor


async def test_shell_retains_directory_and_environment(manager, settings, wait_output):
    (settings.allowed_roots[0] / "nested").mkdir()
    if os.name == "nt":
        shell, args = "cmd.exe", ["/d", "/q"]
        cd, assign = "cd nested", "set WAVE_STATE=state-17"
        probe, marker = "echo %WAVE_STATE%:%CD%", r"state-17:[^\n]*[\\/]nested"
    else:
        shell, args = "/bin/sh", ["-i"]
        cd, assign = "cd nested", "export WAVE_STATE=state-17"
        probe, marker = 'echo "$WAVE_STATE:$PWD"', r"state-17:[^\n]*/nested"
    sid = (await manager.create_session(shell, args, wait_ms=0)).session.session_id
    for line in (cd, assign, probe):
        await manager.write_input(sid, line, wait_ms=0)
    assert (await wait_output(manager, sid, marker)).status is SessionStatus.RUNNING


async def test_repl_incremental_cursor_across_turns(manager, python_exe, wait_output):
    sid, cursor = await _repl(manager, python_exe, wait_output)
    await manager.write_input(sid, "value = 7; print('first:', value * 6)", wait_ms=0)
    first = await wait_output(manager, sid, "first: 42", cursor=cursor)
    assert first.start_cursor == cursor < first.next_cursor
    await manager.write_input(sid, "print('second:', value + 5)", wait_ms=0)
    second = await wait_output(manager, sid, "second: 12", cursor=first.next_cursor)
    assert second.start_cursor == first.next_cursor < second.next_cursor
    assert not second.truncated and "first: 42" not in second.output


async def test_regex_wakes_on_later_match_not_at_timeout(manager, python_exe, wait_output):
    sid, cursor = await _repl(manager, python_exe, wait_output)
    with pytest.raises(ValueError, match="wait_for_regex"):
        await manager.read_output(sid, cursor=cursor, wait_for_regex=r"(?=ready)")
    read = asyncio.create_task(manager.read_output(sid, cursor=cursor, wait_for_regex="answer: 81", wait_ms=20000))
    try:
        await asyncio.sleep(0)  # Register the waiter before producing the answer.
        assert not read.done()
        await manager.write_input(sid, "print('answer:', 9 * 9)", wait_ms=0)
        chunk = await asyncio.wait_for(read, timeout=5)
        assert chunk.matched_regex and "answer: 81" in chunk.output
    finally:
        read.cancel()
        await asyncio.gather(read, return_exceptions=True)


async def test_ctrl_c_interrupts_and_repl_recovers(manager, python_exe, wait_output):
    sid, cursor = await _repl(manager, python_exe, wait_output)
    await manager.write_input(sid, "import time; print('sleep:', 8 * 8); time.sleep(30)", wait_ms=0)
    started = await wait_output(manager, sid, "sleep: 64", cursor=cursor)
    await manager.send_control(sid, ControlKey.CTRL_C, wait_ms=0)
    interrupted = await wait_output(manager, sid, "KeyboardInterrupt", cursor=started.next_cursor)
    await manager.write_input(sid, "print('awake:', 6 * 9)", wait_ms=0)
    recovered = await wait_output(manager, sid, "awake: 54", cursor=interrupted.next_cursor)
    assert recovered.status is SessionStatus.RUNNING


async def test_resize_visible_to_the_child(manager, python_exe, wait_output):
    sid, cursor = await _repl(manager, python_exe, wait_output)
    summary = await manager.resize_session(sid, 96, 24)
    assert (summary.cols, summary.rows) == (96, 24)
    await manager.write_input(sid, "import os; print('size:', *os.get_terminal_size())", wait_ms=0)
    await wait_output(manager, sid, "size: 96 24", cursor=cursor)


async def test_nonzero_exit_code(manager, python_exe, wait_ended):
    sid = (await manager.create_session(python_exe, ["-I", "-c", "import sys; sys.exit(42)"], wait_ms=0)).session.session_id
    summary = await wait_ended(manager, sid)
    assert summary.status is SessionStatus.EXITED and summary.exit_code == 42
    final = await manager.read_output(sid, cursor=summary.buffer_end_cursor)
    assert final.status is SessionStatus.EXITED and final.exit_code == 42


@pytest.mark.skipif(os.name != "nt", reason="Requires Windows process handles and ConPTY")
async def test_terminate_kills_parent_and_child(manager, python_exe, wait_output):
    import _winapi

    # Bounded lifetimes even if cleanup itself regresses. Neither script runs a shell.
    code = ("import os, subprocess, sys, time; "
            "p = subprocess.Popen([sys.executable, '-I', '-c', 'import time; time.sleep(35)']); "
            "print('TREE', os.getpid(), p.pid, 'READY', flush=True); time.sleep(35)")
    session = (await manager.create_session(python_exe, ["-I", "-c", code], wait_ms=0)).session
    pattern = r"TREE (\d+) (\d+) READY"
    output = (await wait_output(manager, session.session_id, pattern)).output
    parent, child = map(int, re.search(pattern, output).groups())
    assert parent == session.pid and parent != child
    # Keep native handles open across termination: no PID reuse and no mistaking
    # access-denied/parse errors for evidence that a process is dead.
    with ExitStack() as stack:
        handles = []
        for pid in (parent, child):
            handle = _winapi.OpenProcess(0x00100000, False, pid)  # SYNCHRONIZE
            stack.callback(_winapi.CloseHandle, handle)
            assert _winapi.WaitForSingleObject(handle, 0) == _winapi.WAIT_TIMEOUT
            handles.append(handle)
        summary = await manager.terminate_session(session.session_id, grace_ms=0)
        assert summary.status is SessionStatus.TERMINATED
        for handle in handles:
            assert _winapi.WaitForSingleObject(handle, 1000) == _winapi.WAIT_OBJECT_0


async def test_idle_reaper_logs_timeout(manager, python_exe, audit_events, wait_ended):
    session = (await manager.create_session(python_exe, ["-I", "-c", "import time; time.sleep(30)"],
                                            idle_timeout_sec=1, wait_ms=0)).session
    ended = await wait_ended(manager, session.session_id)
    assert ended.status is SessionStatus.TIMED_OUT
    async with asyncio.timeout(2):
        while not any(row['event'] == 'session.reaped' and row['session_id'] == session.session_id
                      and row['reason'] == 'idle' for row in audit_events()):
            await asyncio.sleep(0.05)
