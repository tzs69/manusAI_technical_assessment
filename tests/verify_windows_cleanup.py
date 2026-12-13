"""Run pytest in an accounting-only Windows Job Object. No admin rights needed."""

import ctypes
from ctypes import wintypes
from pathlib import Path
import subprocess
import sys
import time


class Accounting(ctypes.Structure):
    _fields_ = [(name, ctypes.c_int64) for name in ('user', 'kernel', 'period_user', 'period_kernel')] + [
        (name, wintypes.DWORD) for name in ('page_faults', 'total', 'active', 'terminated')]


def main():
    if sys.platform != 'win32':
        raise SystemExit('Windows only. On other platforms run python -m pytest directly.')
    import _winapi as win

    kernel = ctypes.WinDLL('kernel32', use_last_error=True)

    def native(name, result_type, *arg_types):
        api = getattr(kernel, name)
        api.restype, api.argtypes = result_type, arg_types
        return api

    handle, ptr, dword = wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD
    create = native('CreateJobObjectW', handle, ptr, wintypes.LPCWSTR)
    assign = native('AssignProcessToJobObject', wintypes.BOOL, handle, handle)
    resume = native('ResumeThread', dword, handle)
    query = native('QueryInformationJobObject', wintypes.BOOL, handle, ctypes.c_int, ptr, dword, ptr)
    stop = native('TerminateJobObject', wintypes.BOOL, handle, wintypes.UINT)
    job = create(None, None)  # No kill-on-close: closing cannot turn a leak into a pass.
    if not job:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        args = [sys.executable, '-m', 'pytest', *sys.argv[1:]]
        process, thread, _, _ = win.CreateProcess(
            sys.executable, subprocess.list2cmdline(args), None, None, True,
            4, None, str(Path(__file__).resolve().parents[1]), subprocess.STARTUPINFO(),  # CREATE_SUSPENDED
        )
        assigned = False
        try:
            if not assign(job, process):
                raise ctypes.WinError(ctypes.get_last_error())
            assigned = True
            if resume(thread) == 0xffffffff:
                raise ctypes.WinError(ctypes.get_last_error())
            if win.WaitForSingleObject(process, 300_000) != win.WAIT_OBJECT_0:
                raise TimeoutError('pytest did not exit within five minutes')
            code = win.GetExitCodeProcess(process)
            info = Accounting()
            deadline = time.monotonic() + 2
            while True:
                if not query(job, 1, ctypes.byref(info), ctypes.sizeof(info), None):
                    raise ctypes.WinError(ctypes.get_last_error())
                if info.active == 0 or time.monotonic() >= deadline:
                    break
                time.sleep(0.05)
            print(f'pytest exit={code}; Windows job: total={info.total}, still active={info.active}', flush=True)
            if info.active:
                raise RuntimeError('A process from this test run survived teardown')
            return code
        except BaseException:
            # Failure-only cleanup. Never terminate by executable name or a PID snapshot.
            if assigned:
                if not stop(job, 1):
                    raise ctypes.WinError(ctypes.get_last_error())
            elif win.WaitForSingleObject(process, 0) == win.WAIT_TIMEOUT:
                win.TerminateProcess(process, 1)  # Our suspended process never started.
            raise
        finally:
            win.CloseHandle(thread)
            win.CloseHandle(process)
    finally:
        win.CloseHandle(job)


if __name__ == '__main__':
    raise SystemExit(main())
