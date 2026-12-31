# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""Win32 ctypes bindings for Windows Child Session readiness probing and official UAC elevation."""

from __future__ import annotations

import contextlib
import ctypes
import os
import sys
from pathlib import Path
from typing import Any, Literal, cast

ServiceState = Literal[
    "running",
    "stopped",
    "start_pending",
    "stop_pending",
    "paused",
    "missing",
    "access_denied",
    "unknown",
]
ServiceStartType = Literal["auto", "manual", "disabled", "unknown"]

NO_CHILD_SESSION = 0xFFFFFFFF
ERROR_CANCELLED = 1223
WAIT_TIMEOUT = 0x00000102

_ERROR_ACCESS_DENIED = 5
_ERROR_INSUFFICIENT_BUFFER = 122
_ERROR_SERVICE_DOES_NOT_EXIST = 1060

_SC_MANAGER_CONNECT = 0x0001
_SERVICE_QUERY_CONFIG = 0x0001
_SERVICE_QUERY_STATUS = 0x0004
_SC_STATUS_PROCESS_INFO = 0
_SERVICE_STOPPED = 1
_SERVICE_START_PENDING = 2
_SERVICE_STOP_PENDING = 3
_SERVICE_RUNNING = 4
_SERVICE_PAUSED = 7
_SERVICE_BOOT_START = 0
_SERVICE_SYSTEM_START = 1
_SERVICE_AUTO_START = 2
_SERVICE_DEMAND_START = 3
_SERVICE_DISABLED = 4
_TOKEN_QUERY = 0x0008
_TOKEN_ELEVATION = 20
_SEE_MASK_NOCLOSEPROCESS = 0x00000040
_SEE_MASK_NOASYNC = 0x00000100
_SW_HIDE = 0
_WAIT_OBJECT_0 = 0
_COINIT_APARTMENTTHREADED = 0x2
_COINIT_DISABLE_OLE1DDE = 0x4
_WTS_CONNECT_STATE = 8
WTS_ACTIVE = 0
_UOI_FLAGS = 1
_WSF_VISIBLE = 0x0001
_PROCESS_TERMINATE = 0x0001
_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_SYNCHRONIZE = 0x00100000
_STILL_ACTIVE = 259
_ERROR_INVALID_PARAMETER = 87
_WAIT_FAILED = 0xFFFFFFFF


class _UserObjectFlags(ctypes.Structure):
    _fields_ = [
        ("fInherit", ctypes.c_int),
        ("fReserved", ctypes.c_int),
        ("dwFlags", ctypes.c_uint32),
    ]


def _last_error() -> int:
    return int(cast(Any, ctypes).get_last_error())


def read_windows_edition() -> str:
    if sys.platform != "win32":
        return ""
    import winreg

    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion") as key:
            val, _ = winreg.QueryValueEx(key, "EditionID")
            return str(val).strip()
    except OSError:
        return ""


def mstscax_present() -> bool:
    if sys.platform != "win32":
        return False
    root = os.environ.get("SystemRoot", r"C:\Windows")
    return (Path(root) / "System32" / "mstscax.dll").is_file()


def query_token_elevated() -> bool | None:
    if sys.platform != "win32":
        return None
    k32 = cast(Any, ctypes).WinDLL("kernel32", use_last_error=True)
    adv = cast(Any, ctypes).WinDLL("advapi32", use_last_error=True)
    k32.GetCurrentProcess.argtypes = []
    k32.GetCurrentProcess.restype = ctypes.c_void_p
    k32.CloseHandle.argtypes = [ctypes.c_void_p]
    k32.CloseHandle.restype = ctypes.c_int
    adv.OpenProcessToken.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.POINTER(ctypes.c_void_p)]
    adv.OpenProcessToken.restype = ctypes.c_int
    adv.GetTokenInformation.argtypes = [
        ctypes.c_void_p,
        ctypes.c_int,
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_uint32),
    ]
    adv.GetTokenInformation.restype = ctypes.c_int

    token = ctypes.c_void_p()
    if not adv.OpenProcessToken(k32.GetCurrentProcess(), _TOKEN_QUERY, ctypes.byref(token)):
        return None
    try:
        elev = ctypes.c_uint32(0)
        ret_len = ctypes.c_uint32(0)
        ok = bool(
            adv.GetTokenInformation(
                token,
                _TOKEN_ELEVATION,
                ctypes.byref(elev),
                ctypes.sizeof(elev),
                ctypes.byref(ret_len),
            )
        )
        return bool(elev.value) if ok else None
    finally:
        k32.CloseHandle(token)


class _ServiceStatusProcess(ctypes.Structure):
    _fields_ = [
        ("dwServiceType", ctypes.c_uint32),
        ("dwCurrentState", ctypes.c_uint32),
        ("dwControlsAccepted", ctypes.c_uint32),
        ("dwWin32ExitCode", ctypes.c_uint32),
        ("dwServiceSpecificExitCode", ctypes.c_uint32),
        ("dwCheckPoint", ctypes.c_uint32),
        ("dwWaitHint", ctypes.c_uint32),
        ("dwProcessId", ctypes.c_uint32),
        ("dwServiceFlags", ctypes.c_uint32),
    ]


class _QueryServiceConfigW(ctypes.Structure):
    _fields_ = [
        ("dwServiceType", ctypes.c_uint32),
        ("dwStartType", ctypes.c_uint32),
        ("dwErrorControl", ctypes.c_uint32),
        ("lpBinaryPathName", ctypes.c_wchar_p),
        ("lpLoadOrderGroup", ctypes.c_wchar_p),
        ("dwTagId", ctypes.c_uint32),
        ("lpDependencies", ctypes.c_wchar_p),
        ("lpServiceStartName", ctypes.c_wchar_p),
        ("lpDisplayName", ctypes.c_wchar_p),
    ]


def query_termservice() -> tuple[ServiceState, ServiceStartType]:
    if sys.platform != "win32":
        return "unknown", "unknown"
    adv = cast(Any, ctypes).WinDLL("advapi32", use_last_error=True)
    adv.OpenSCManagerW.argtypes = [ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_uint32]
    adv.OpenSCManagerW.restype = ctypes.c_void_p
    adv.OpenServiceW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_uint32]
    adv.OpenServiceW.restype = ctypes.c_void_p
    adv.CloseServiceHandle.argtypes = [ctypes.c_void_p]
    adv.CloseServiceHandle.restype = ctypes.c_int
    adv.QueryServiceStatusEx.argtypes = [
        ctypes.c_void_p,
        ctypes.c_int,
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_uint32),
    ]
    adv.QueryServiceStatusEx.restype = ctypes.c_int
    adv.QueryServiceConfigW.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_uint32),
    ]
    adv.QueryServiceConfigW.restype = ctypes.c_int

    scm = adv.OpenSCManagerW(None, None, _SC_MANAGER_CONNECT)
    if not scm:
        return ("access_denied" if _last_error() == _ERROR_ACCESS_DENIED else "unknown"), "unknown"
    try:
        svc = adv.OpenServiceW(scm, "TermService", _SERVICE_QUERY_STATUS | _SERVICE_QUERY_CONFIG)
        if not svc:
            err = _last_error()
            if err == _ERROR_SERVICE_DOES_NOT_EXIST:
                return "missing", "unknown"
            if err == _ERROR_ACCESS_DENIED:
                return "access_denied", "unknown"
            return "unknown", "unknown"
        try:
            ssp = _ServiceStatusProcess()
            needed = ctypes.c_uint32(0)
            state: ServiceState = "unknown"
            if adv.QueryServiceStatusEx(
                svc, _SC_STATUS_PROCESS_INFO, ctypes.byref(ssp), ctypes.sizeof(ssp), ctypes.byref(needed)
            ):
                state = cast(
                    ServiceState,
                    {
                        _SERVICE_RUNNING: "running",
                        _SERVICE_STOPPED: "stopped",
                        _SERVICE_START_PENDING: "start_pending",
                        _SERVICE_STOP_PENDING: "stop_pending",
                        _SERVICE_PAUSED: "paused",
                    }.get(int(ssp.dwCurrentState), "unknown"),
                )
            start_type: ServiceStartType = "unknown"
            cfg_needed = ctypes.c_uint32(0)
            ok_cfg = adv.QueryServiceConfigW(svc, None, 0, ctypes.byref(cfg_needed))
            if (ok_cfg or _last_error() == _ERROR_INSUFFICIENT_BUFFER) and 0 < cfg_needed.value <= 65536:
                buf = ctypes.create_string_buffer(cfg_needed.value)
                if adv.QueryServiceConfigW(svc, buf, cfg_needed.value, ctypes.byref(cfg_needed)):
                    cfg = _QueryServiceConfigW.from_buffer(buf)
                    start_type = cast(
                        ServiceStartType,
                        {
                            _SERVICE_AUTO_START: "auto",
                            _SERVICE_BOOT_START: "auto",
                            _SERVICE_SYSTEM_START: "auto",
                            _SERVICE_DEMAND_START: "manual",
                            _SERVICE_DISABLED: "disabled",
                        }.get(int(cfg.dwStartType), "unknown"),
                    )
            return state, start_type
        finally:
            adv.CloseServiceHandle(svc)
    finally:
        adv.CloseServiceHandle(scm)


def query_wts_child_sessions() -> tuple[bool | None, int | None]:
    if sys.platform != "win32":
        return None, None
    try:
        wts = cast(Any, ctypes).WinDLL("wtsapi32", use_last_error=True)
    except OSError:
        return None, None
    wts.WTSIsChildSessionsEnabled.argtypes = [ctypes.POINTER(ctypes.c_int)]
    wts.WTSIsChildSessionsEnabled.restype = ctypes.c_int
    wts.WTSGetChildSessionId.argtypes = [ctypes.POINTER(ctypes.c_uint32)]
    wts.WTSGetChildSessionId.restype = ctypes.c_int

    enabled_val = ctypes.c_int(0)
    child_enabled: bool | None = (
        bool(enabled_val.value) if wts.WTSIsChildSessionsEnabled(ctypes.byref(enabled_val)) else None
    )
    sid_val = ctypes.c_uint32(0)
    child_sid: int | None = None
    if wts.WTSGetChildSessionId(ctypes.byref(sid_val)) and int(sid_val.value) != NO_CHILD_SESSION:
        child_sid = int(sid_val.value)
    return child_enabled, child_sid


class _ShellExecuteInfoW(ctypes.Structure):
    _fields_ = [
        ("cbSize", ctypes.c_uint32),
        ("fMask", ctypes.c_uint32),
        ("hwnd", ctypes.c_void_p),
        ("lpVerb", ctypes.c_wchar_p),
        ("lpFile", ctypes.c_wchar_p),
        ("lpParameters", ctypes.c_wchar_p),
        ("lpDirectory", ctypes.c_wchar_p),
        ("nShow", ctypes.c_int),
        ("hInstApp", ctypes.c_void_p),
        ("lpIDList", ctypes.c_void_p),
        ("lpClass", ctypes.c_wchar_p),
        ("hkeyClass", ctypes.c_void_p),
        ("dwHotKey", ctypes.c_uint32),
        ("hIconOrMonitor", ctypes.c_void_p),
        ("hProcess", ctypes.c_void_p),
    ]


def run_elevated_binary(binary: Path, params: str, timeout: float) -> tuple[bool, int | None, int]:
    """Launch *binary* via official Win32 ``ShellExecuteExW("runas")`` and wait boundedly."""
    if sys.platform != "win32":
        return False, None, 0
    ole32 = cast(Any, ctypes).WinDLL("ole32", use_last_error=True)
    shell32 = cast(Any, ctypes).WinDLL("shell32", use_last_error=True)
    k32 = cast(Any, ctypes).WinDLL("kernel32", use_last_error=True)
    ole32.CoInitializeEx.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
    ole32.CoInitializeEx.restype = ctypes.c_long
    ole32.CoUninitialize.argtypes = []
    ole32.CoUninitialize.restype = None
    shell32.ShellExecuteExW.argtypes = [ctypes.POINTER(_ShellExecuteInfoW)]
    shell32.ShellExecuteExW.restype = ctypes.c_int
    k32.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
    k32.WaitForSingleObject.restype = ctypes.c_uint32
    k32.GetExitCodeProcess.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32)]
    k32.GetExitCodeProcess.restype = ctypes.c_int
    k32.CloseHandle.argtypes = [ctypes.c_void_p]
    k32.CloseHandle.restype = ctypes.c_int

    hr = int(ole32.CoInitializeEx(None, _COINIT_APARTMENTTHREADED | _COINIT_DISABLE_OLE1DDE))
    com_init = hr in (0, 1)
    try:
        info = _ShellExecuteInfoW()
        info.cbSize = ctypes.sizeof(_ShellExecuteInfoW)
        info.fMask = _SEE_MASK_NOCLOSEPROCESS | _SEE_MASK_NOASYNC
        info.lpVerb = "runas"
        info.lpFile = os.path.abspath(str(binary))
        info.lpParameters = params
        info.nShow = _SW_HIDE
        if not shell32.ShellExecuteExW(ctypes.byref(info)):
            return False, None, _last_error()
        hproc = info.hProcess
        if not hproc:
            return True, None, 0
        try:
            wait_ms = max(1000, int(timeout * 1000))
            wait_rc = int(k32.WaitForSingleObject(hproc, wait_ms))
            if wait_rc == WAIT_TIMEOUT:
                return True, None, WAIT_TIMEOUT
            if wait_rc != _WAIT_OBJECT_0:
                return True, None, _last_error()
            code = ctypes.c_uint32(0)
            if k32.GetExitCodeProcess(hproc, ctypes.byref(code)):
                return True, int(code.value), 0
            return True, None, _last_error()
        finally:
            k32.CloseHandle(hproc)
    finally:
        if com_init:
            with contextlib.suppress(Exception):
                ole32.CoUninitialize()


def query_session_connect_state(session_id: int) -> int | None:
    """Return WTS connect state (0 == ``WTSActive``) for *session_id*, or ``None`` if unreadable."""
    if sys.platform != "win32":
        return None
    try:
        wts = cast(Any, ctypes).WinDLL("wtsapi32", use_last_error=True)
    except OSError:
        return None
    wts.WTSQuerySessionInformationW.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_int,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_uint32),
    ]
    wts.WTSQuerySessionInformationW.restype = ctypes.c_int
    wts.WTSFreeMemory.argtypes = [ctypes.c_void_p]
    wts.WTSFreeMemory.restype = None

    buf = ctypes.c_void_p()
    returned = ctypes.c_uint32(0)
    if not wts.WTSQuerySessionInformationW(
        None, int(session_id), _WTS_CONNECT_STATE, ctypes.byref(buf), ctypes.byref(returned)
    ):
        return None
    try:
        if not buf.value or returned.value < ctypes.sizeof(ctypes.c_int):
            return None
        return int(ctypes.cast(buf, ctypes.POINTER(ctypes.c_int)).contents.value)
    finally:
        if buf.value:
            wts.WTSFreeMemory(buf)


def is_interactive_window_station() -> bool | None:
    """Return True if the current process window station has ``WSF_VISIBLE``, or ``None`` on query failure."""
    if sys.platform != "win32":
        return None
    try:
        u32 = cast(Any, ctypes).WinDLL("user32", use_last_error=True)
    except OSError:
        return None
    u32.GetProcessWindowStation.argtypes = []
    u32.GetProcessWindowStation.restype = ctypes.c_void_p
    u32.GetUserObjectInformationW.argtypes = [
        ctypes.c_void_p,
        ctypes.c_int,
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_uint32),
    ]
    u32.GetUserObjectInformationW.restype = ctypes.c_int

    hwinsta = u32.GetProcessWindowStation()
    if not hwinsta:
        return None
    flags = _UserObjectFlags()
    needed = ctypes.c_uint32(0)
    if not u32.GetUserObjectInformationW(
        hwinsta, _UOI_FLAGS, ctypes.byref(flags), ctypes.sizeof(flags), ctypes.byref(needed)
    ):
        return None
    return bool(flags.dwFlags & _WSF_VISIBLE)


def is_process_alive(pid: int) -> bool | None:
    """Return True if Windows process *pid* is running, False if positively exited, or None if indeterminate."""
    if sys.platform != "win32" or pid <= 0:
        return None
    k32 = cast(Any, ctypes).WinDLL("kernel32", use_last_error=True)
    k32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
    k32.OpenProcess.restype = ctypes.c_void_p
    k32.GetExitCodeProcess.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32)]
    k32.GetExitCodeProcess.restype = ctypes.c_int
    k32.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
    k32.WaitForSingleObject.restype = ctypes.c_uint32
    k32.CloseHandle.argtypes = [ctypes.c_void_p]
    k32.CloseHandle.restype = ctypes.c_int

    hproc = k32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION | _SYNCHRONIZE, 0, int(pid))
    if not hproc:
        err = _last_error()
        return False if err == _ERROR_INVALID_PARAMETER else None
    try:
        wait_rc = int(k32.WaitForSingleObject(hproc, 0))
        if wait_rc == _WAIT_OBJECT_0:
            return False
        code = ctypes.c_uint32(0)
        if k32.GetExitCodeProcess(hproc, ctypes.byref(code)):
            return int(code.value) == _STILL_ACTIVE
        return None
    finally:
        k32.CloseHandle(hproc)


def open_process_handle(pid: int) -> int | None:
    """Open a pinned Win32 handle to *pid* (query + synchronize + terminate) to prevent PID-reuse races."""
    if sys.platform != "win32" or pid <= 0:
        return None
    k32 = cast(Any, ctypes).WinDLL("kernel32", use_last_error=True)
    k32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
    k32.OpenProcess.restype = ctypes.c_void_p
    hproc = k32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION | _SYNCHRONIZE | _PROCESS_TERMINATE, 0, int(pid))
    return int(hproc) if hproc else None


def is_handle_alive(handle: int) -> bool | None:
    """Return True if pinned process *handle* is running, False if positively exited, or None if indeterminate."""
    if sys.platform != "win32" or not handle:
        return None
    k32 = cast(Any, ctypes).WinDLL("kernel32", use_last_error=True)
    k32.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
    k32.WaitForSingleObject.restype = ctypes.c_uint32
    wait_rc = int(k32.WaitForSingleObject(ctypes.c_void_p(int(handle)), 0))
    if wait_rc == _WAIT_OBJECT_0:
        return False
    if wait_rc == WAIT_TIMEOUT:
        return True
    if wait_rc == _WAIT_FAILED:
        return None
    return None


def terminate_process_handle(handle: int) -> bool:
    """Terminate ONLY the exact pinned process (never recursive ``taskkill /F /T``)."""
    if sys.platform != "win32" or not handle:
        return False
    k32 = cast(Any, ctypes).WinDLL("kernel32", use_last_error=True)
    k32.TerminateProcess.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
    k32.TerminateProcess.restype = ctypes.c_int
    return bool(k32.TerminateProcess(ctypes.c_void_p(int(handle)), 1))


def terminate_single_pid(pid: int) -> bool:
    """Non-recursive single-process termination fallback (never kills detached breakaway child apps)."""
    if sys.platform != "win32" or pid <= 0:
        return False
    k32 = cast(Any, ctypes).WinDLL("kernel32", use_last_error=True)
    k32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
    k32.OpenProcess.restype = ctypes.c_void_p
    k32.TerminateProcess.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
    k32.TerminateProcess.restype = ctypes.c_int
    k32.CloseHandle.argtypes = [ctypes.c_void_p]
    k32.CloseHandle.restype = ctypes.c_int
    hproc = k32.OpenProcess(_PROCESS_TERMINATE, 0, int(pid))
    if not hproc:
        return False
    try:
        return bool(k32.TerminateProcess(hproc, 1))
    finally:
        k32.CloseHandle(hproc)


def close_handle(handle: int) -> None:
    if sys.platform != "win32" or not handle:
        return
    k32 = cast(Any, ctypes).WinDLL("kernel32", use_last_error=True)
    k32.CloseHandle.argtypes = [ctypes.c_void_p]
    k32.CloseHandle.restype = ctypes.c_int
    k32.CloseHandle(ctypes.c_void_p(int(handle)))


def wait_named_pipe(pipe_path: str, timeout_ms: int) -> bool:
    """Check whether a Windows Named Pipe server instance is ready without connecting or consuming it."""
    if sys.platform != "win32":
        return False
    k32 = cast(Any, ctypes).WinDLL("kernel32", use_last_error=True)
    k32.WaitNamedPipeW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32]
    k32.WaitNamedPipeW.restype = ctypes.c_int
    return bool(k32.WaitNamedPipeW(pipe_path, max(1, int(timeout_ms))))
