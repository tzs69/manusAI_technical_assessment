"""OS process-tree cleanup. No shell, PATH lookup, or console output."""

from __future__ import annotations

import ctypes
import os
import signal
import subprocess
import time
from ctypes import wintypes


if os.name == "nt":
    _kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    _kernel.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    _kernel.OpenProcess.restype = wintypes.HANDLE
    _kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    _kernel.CloseHandle.restype = wintypes.BOOL
    _kernel.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    _kernel.WaitForSingleObject.restype = wintypes.DWORD
    _kernel.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    _kernel.GetExitCodeProcess.restype = wintypes.BOOL
    _kernel.GetSystemDirectoryW.argtypes = [wintypes.LPWSTR, wintypes.UINT]
    _kernel.GetSystemDirectoryW.restype = wintypes.UINT

    _kernel.GetCurrentProcess.restype = wintypes.HANDLE
    _kernel.DuplicateHandle.argtypes = [wintypes.HANDLE, wintypes.HANDLE,
                                        wintypes.HANDLE, ctypes.POINTER(wintypes.HANDLE),
                                        wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    _kernel.DuplicateHandle.restype = wintypes.BOOL

    class _ProcessEntry(ctypes.Structure):
        _fields_ = [
            ("dwSize", wintypes.DWORD), ("cntUsage", wintypes.DWORD),
            ("th32ProcessID", wintypes.DWORD), ("th32DefaultHeapID", ctypes.c_size_t),
            ("th32ModuleID", wintypes.DWORD), ("cntThreads", wintypes.DWORD),
            ("th32ParentProcessID", wintypes.DWORD), ("pcPriClassBase", wintypes.LONG),
            ("dwFlags", wintypes.DWORD), ("szExeFile", wintypes.WCHAR * 260),
        ]

    _kernel.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    _kernel.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    for _name in ("Process32FirstW", "Process32NextW"):
        _fn = getattr(_kernel, _name)
        _fn.argtypes = [wintypes.HANDLE, ctypes.POINTER(_ProcessEntry)]
        _fn.restype = wintypes.BOOL


def _validate(pid: int, grace_ms: int) -> None:
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
        raise ValueError("pid must be a positive integer")
    if pid == os.getpid():
        raise ValueError("refusing to terminate the server process")
    if isinstance(grace_ms, bool) or not isinstance(grace_ms, int) or grace_ms < 0:
        raise ValueError("grace_ms must be a nonnegative integer")


def _open_process(pid: int):
    handle = _kernel.OpenProcess(0x100000 | 0x1000, False, pid)
    if not handle:
        error = ctypes.get_last_error()
        if error == 87:  # ERROR_INVALID_PARAMETER: no such PID
            return None
        raise ctypes.WinError(error)
    return handle


def _retain_process_handle(handle: int):
    duplicate = wintypes.HANDLE()
    current = _kernel.GetCurrentProcess()
    if not _kernel.DuplicateHandle(current, handle, current, ctypes.byref(duplicate), 0, False, 2):
        raise ctypes.WinError(ctypes.get_last_error())
    return duplicate


def _windows_exit_code(handle) -> int | None:
    status = _kernel.WaitForSingleObject(handle, 0)
    if status == 258:
        return None
    if status != 0:
        raise ctypes.WinError(ctypes.get_last_error())
    code = wintypes.DWORD()
    if not _kernel.GetExitCodeProcess(handle, ctypes.byref(code)):
        raise ctypes.WinError(ctypes.get_last_error())
    # STILL_ACTIVE (259) is also a valid application exit code. Only the
    # signaled process handle, not that value alone, determines liveness.
    return code.value


def _windows_descendants(pid: int) -> list[int]:
    snapshot = _kernel.CreateToolhelp32Snapshot(2, 0)
    if snapshot == ctypes.c_void_p(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    parents: dict[int, int] = {}
    try:
        entry = _ProcessEntry()
        entry.dwSize = ctypes.sizeof(entry)
        found = _kernel.Process32FirstW(snapshot, ctypes.byref(entry))
        while found:
            parents[entry.th32ProcessID] = entry.th32ParentProcessID
            found = _kernel.Process32NextW(snapshot, ctypes.byref(entry))
    finally:
        _kernel.CloseHandle(snapshot)
    selected = {pid}
    while True:
        added = {child for child, parent in parents.items() if parent in selected}
        if added <= selected:
            break
        selected.update(added)
    selected.discard(pid)
    return sorted(selected)


def _taskkill_path() -> str:
    buffer = ctypes.create_unicode_buffer(32768)
    length = _kernel.GetSystemDirectoryW(buffer, len(buffer))
    if not length or length >= len(buffer):
        raise ctypes.WinError(ctypes.get_last_error())
    return os.path.join(buffer.value, "taskkill.exe")


def _graceful_windows_close(pid: int) -> None:
    """WM_CLOSE only to top-level windows owned by this exact child."""
    user = ctypes.WinDLL("user32", use_last_error=True)
    callback_type = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
    user.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
    user.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
    user.EnumWindows.argtypes = [callback_type, wintypes.LPARAM]
    @callback_type
    def visit(window, _):
        owner = wintypes.DWORD()
        user.GetWindowThreadProcessId(window, ctypes.byref(owner))
        if owner.value == pid:
            user.PostMessageW(window, 0x0010, 0, 0)
        return True
    user.EnumWindows(visit, 0)


def kill_process_tree(pid: int, grace_ms: int = 1000) -> None:
    """Terminate a PTY root and its descendants, raising if cleanup fails.

    POSIX roots MUST be session/group leaders (as created by PtyBackend).
    Windows descendants are snapshotted before a graceful close, so an exiting
    root cannot hide the already-existing children from taskkill verification.
    The backend additionally uses a Job Object for descendants born during kill.
    """
    _validate(pid, grace_ms)
    if os.name != "nt":
        # Never obtain a possibly reused PID's new group: the PTY group is pid.
        if pid == os.getpgrp():
            raise ValueError("refusing to terminate the server process group")
        try:
            os.killpg(pid, signal.SIGTERM)
        except ProcessLookupError:
            return
        deadline = time.monotonic() + grace_ms / 1000
        while time.monotonic() < deadline:
            try:
                os.killpg(pid, 0)
            except ProcessLookupError:
                return
            time.sleep(0.01)
        try:
            os.killpg(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        return

    targets = [pid, *_windows_descendants(pid)]
    handles = {}
    try:
        for target in targets:
            handle = _open_process(target)
            if handle is not None:
                handles[target] = handle
        if grace_ms and pid in handles and _kernel.WaitForSingleObject(handles[pid], 0) == 258:
            _graceful_windows_close(pid)
            # Console applications usually own no window; do not broadcast a
            # console control event, which could interrupt the MCP server.
            _kernel.WaitForSingleObject(handles[pid], grace_ms)
        executable = _taskkill_path()
        # Always perform the required full-tree command, even for an exited root.
        result = subprocess.run(
            [executable, "/PID", str(pid), "/T", "/F"],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            creationflags=subprocess.CREATE_NO_WINDOW, timeout=15, check=False,
        )
        for target, handle in handles.items():
            if target != pid and _kernel.WaitForSingleObject(handle, 0) == 258:
                subprocess.run(
                    [executable, "/PID", str(target), "/T", "/F"],
                    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    creationflags=subprocess.CREATE_NO_WINDOW, timeout=15, check=False,
                )
        for target, handle in handles.items():
            if _kernel.WaitForSingleObject(handle, 5000) != 0:
                raise RuntimeError(f"process-tree termination failed for PID {target} (taskkill={result.returncode})")
    finally:
        for handle in handles.values():
            _kernel.CloseHandle(handle)


class _WindowsJob:
    """Kill-on-close job supplements taskkill if the root exits before cleanup."""

    def __init__(self):
        class Basic(ctypes.Structure):
            _fields_ = [("PerProcessUserTimeLimit", ctypes.c_int64),
                        ("PerJobUserTimeLimit", ctypes.c_int64), ("LimitFlags", wintypes.DWORD),
                        ("MinimumWorkingSetSize", ctypes.c_size_t), ("MaximumWorkingSetSize", ctypes.c_size_t),
                        ("ActiveProcessLimit", wintypes.DWORD), ("Affinity", ctypes.c_size_t),
                        ("PriorityClass", wintypes.DWORD), ("SchedulingClass", wintypes.DWORD)]
        class Counters(ctypes.Structure):
            _fields_ = [(name, ctypes.c_uint64) for name in
                        ("ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
                         "ReadTransferCount", "WriteTransferCount", "OtherTransferCount")]
        class Extended(ctypes.Structure):
            _fields_ = [("BasicLimitInformation", Basic), ("IoInfo", Counters),
                        ("ProcessMemoryLimit", ctypes.c_size_t), ("JobMemoryLimit", ctypes.c_size_t),
                        ("PeakProcessMemoryUsed", ctypes.c_size_t), ("PeakJobMemoryUsed", ctypes.c_size_t)]
        _kernel.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
        _kernel.CreateJobObjectW.restype = wintypes.HANDLE
        _kernel.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
        _kernel.SetInformationJobObject.restype = wintypes.BOOL
        _kernel.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
        _kernel.AssignProcessToJobObject.restype = wintypes.BOOL
        _kernel.TerminateJobObject.argtypes = [wintypes.HANDLE, wintypes.UINT]
        _kernel.TerminateJobObject.restype = wintypes.BOOL
        self.handle = _kernel.CreateJobObjectW(None, None)
        if not self.handle:
            raise ctypes.WinError(ctypes.get_last_error())
        info = Extended()
        info.BasicLimitInformation.LimitFlags = 0x2000  # KILL_ON_JOB_CLOSE
        if not _kernel.SetInformationJobObject(self.handle, 9, ctypes.byref(info), ctypes.sizeof(info)):
            error = ctypes.get_last_error()
            self.close()
            raise ctypes.WinError(error)

    def assign(self, pid: int) -> bool:
        process = _kernel.OpenProcess(0x0100 | 0x0001 | 0x100000, False, pid)
        if not process:
            if ctypes.get_last_error() == 87:
                return False  # rapid natural exit
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            if not _kernel.AssignProcessToJobObject(self.handle, process):
                error = ctypes.get_last_error()
                if _kernel.WaitForSingleObject(process, 0) == 0:
                    return False
                raise ctypes.WinError(error)
            return True
        finally:
            _kernel.CloseHandle(process)

    def terminate(self) -> None:
        if self.handle and not _kernel.TerminateJobObject(self.handle, 1):
            raise ctypes.WinError(ctypes.get_last_error())
        if not self.handle:
            return
        class Accounting(ctypes.Structure):
            _fields_ = [("TotalUserTime", ctypes.c_int64), ("TotalKernelTime", ctypes.c_int64),
                        ("ThisPeriodTotalUserTime", ctypes.c_int64), ("ThisPeriodTotalKernelTime", ctypes.c_int64),
                        ("TotalPageFaultCount", wintypes.DWORD), ("TotalProcesses", wintypes.DWORD),
                        ("ActiveProcesses", wintypes.DWORD), ("TotalTerminatedProcesses", wintypes.DWORD)]
        _kernel.QueryInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int,
                                                       ctypes.c_void_p, wintypes.DWORD,
                                                       ctypes.POINTER(wintypes.DWORD)]
        _kernel.QueryInformationJobObject.restype = wintypes.BOOL
        deadline = time.monotonic() + 5
        while True:
            info = Accounting()
            if not _kernel.QueryInformationJobObject(self.handle, 1, ctypes.byref(info), ctypes.sizeof(info), None):
                raise ctypes.WinError(ctypes.get_last_error())
            if info.ActiveProcesses == 0:
                return
            if time.monotonic() >= deadline:
                raise RuntimeError("Windows job descendants did not exit")
            time.sleep(0.01)

    def close(self) -> None:
        if getattr(self, "handle", None):
            _kernel.CloseHandle(self.handle)
            self.handle = None

    def __del__(self):
        self.close()
