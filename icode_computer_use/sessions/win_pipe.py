# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""Hardened Win32 Named Pipe IPC (overlapped full-duplex, owner-only DACL, peer session/PID & token auth)."""

from __future__ import annotations

import contextlib
import ctypes
import functools
import hmac
import json
import os
import re
import secrets
import stat
import sys
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any, Final, cast

from ..protocol import ComputerError

_PIPE_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
_AUTH_MAX_BYTES: Final = 4096
_PIPE_BUFFER_BYTES: Final = 65536
_WAIT_SLICE_MS: Final = 200

_INVALID_HANDLE: Final = ctypes.c_void_p(-1).value
_PIPE_OPEN_MODE: Final = 0x00000003 | 0x00080000 | 0x40000000  # DUPLEX | FIRST_PIPE_INSTANCE | OVERLAPPED
_PIPE_MODE: Final = 0x00000008  # TYPE_BYTE | READMODE_BYTE | WAIT | REJECT_REMOTE_CLIENTS
_CLIENT_FLAGS: Final = 0x40000000 | 0x00100000 | 0x00010000  # OVERLAPPED | SQOS_PRESENT | IDENTIFICATION
_CLIENT_ACCESS: Final = 0x80000000 | 0x40000000  # GENERIC_READ | GENERIC_WRITE
_OPEN_EXISTING: Final = 3
_TOKEN_QUERY: Final = 0x0008
_TOKEN_USER: Final = 1
_SDDL_REVISION_1: Final = 1
_WAIT_OBJECT_0: Final = 0
_WAIT_FAILED: Final = 0xFFFFFFFF
_ERROR_PIPE_CONNECTED: Final = 535
_ERROR_OPERATION_ABORTED: Final = 995
_ERROR_IO_PENDING: Final = 997
_EOF_ERRORS: Final = frozenset(
    {109, 232, 233, _ERROR_OPERATION_ABORTED}
)  # BROKEN_PIPE, NO_DATA, NOT_CONNECTED, ABORTED


def pipe_full_path(pipe_id: str) -> str:
    """Validate *pipe_id* and return the local Win32 Named Pipe path ``\\\\.\\pipe\\icode-cua-<id>``."""
    cleaned = pipe_id.strip().lower()
    if not _PIPE_NAME_RE.fullmatch(cleaned) or ".." in cleaned:
        raise ComputerError("bad_request", f"Invalid Named Pipe identifier {pipe_id!r}.")
    return rf"\\.\pipe\icode-cua-{cleaned}"


def generate_auth_token() -> str:
    return secrets.token_hex(32)


def write_private_token(path: Path, token: str) -> None:
    """Write a secret handshake token to an owner-only regular file, rejecting symlinks and junctions."""
    if path.parent.is_symlink() or path.parent.is_junction():
        raise ComputerError("permission_denied", "Token parent directory must not be a symlink or junction.")
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if path.is_symlink() or path.is_junction():
        raise ComputerError("permission_denied", "Token file path must not be a symlink or junction.")
    flags = os.O_CREAT | os.O_WRONLY | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(path), flags, 0o600)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ComputerError("permission_denied", "Token path is not a regular file.")
        os.write(fd, (token + "\n").encode("ascii"))
    finally:
        os.close(fd)


def _read_token_file(path: Path) -> str:
    if path.is_symlink() or path.is_junction() or path.parent.is_symlink() or path.parent.is_junction():
        raise ComputerError("permission_denied", "Refusing symlink/junction token path.")
    try:
        fd = os.open(str(path), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except OSError as exc:
        raise ComputerError("unavailable", f"Cannot open token file: {exc}") from exc
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ComputerError("permission_denied", "Token path is not a regular file.")
        raw = os.read(fd, 512).decode("ascii").strip()
    finally:
        os.close(fd)
    if len(raw) < 32:
        raise ComputerError("permission_denied", "Handshake token is missing or too short.")
    return raw


read_private_token = _read_token_file


if sys.platform == "win32":
    from ctypes import wintypes

    class _SecurityAttributes(ctypes.Structure):
        _fields_ = [
            ("nLength", wintypes.DWORD),
            ("lpSecurityDescriptor", wintypes.LPVOID),
            ("bInheritHandle", wintypes.BOOL),
        ]

    class _Overlapped(ctypes.Structure):
        _fields_ = [
            ("Internal", ctypes.c_size_t),
            ("InternalHigh", ctypes.c_size_t),
            ("Offset", wintypes.DWORD),
            ("OffsetHigh", wintypes.DWORD),
            ("hEvent", wintypes.HANDLE),
        ]

    def _pin(lib: Any, name: str, restype: Any, *argtypes: Any) -> None:
        fn = getattr(lib, name)
        fn.restype = restype
        fn.argtypes = list(argtypes)

    @functools.cache
    def _k32() -> Any:
        dll = cast(Any, ctypes).WinDLL("kernel32", use_last_error=True)
        h, d, b, p, s = wintypes.HANDLE, wintypes.DWORD, wintypes.BOOL, wintypes.LPVOID, wintypes.LPCWSTR
        lp_d, lp_ov, lp_sa = wintypes.LPDWORD, ctypes.POINTER(_Overlapped), ctypes.POINTER(_SecurityAttributes)
        for name, res, args in (
            ("GetCurrentProcess", h, ()),
            ("GetCurrentProcessId", d, ()),
            ("ProcessIdToSessionId", b, (d, lp_d)),
            ("CreateNamedPipeW", h, (s, d, d, d, d, d, d, lp_sa)),
            ("ConnectNamedPipe", b, (h, lp_ov)),
            ("DisconnectNamedPipe", b, (h,)),
            ("FlushFileBuffers", b, (h,)),
            ("CreateFileW", h, (s, d, d, p, d, d, h)),
            ("ReadFile", b, (h, p, d, lp_d, lp_ov)),
            ("WriteFile", b, (h, wintypes.LPCVOID, d, lp_d, lp_ov)),
            ("GetOverlappedResult", b, (h, lp_ov, lp_d, b)),
            ("CancelIoEx", b, (h, lp_ov)),
            ("CreateEventW", h, (p, b, b, s)),
            ("WaitForSingleObject", d, (h, d)),
            ("GetNamedPipeClientProcessId", b, (h, lp_d)),
            ("GetNamedPipeClientSessionId", b, (h, lp_d)),
            ("GetNamedPipeServerSessionId", b, (h, lp_d)),
            ("CloseHandle", b, (h,)),
            ("LocalFree", wintypes.HLOCAL, (wintypes.HLOCAL,)),
        ):
            _pin(dll, name, res, *args)
        return dll

    @functools.cache
    def _advapi32() -> Any:
        dll = cast(Any, ctypes).WinDLL("advapi32", use_last_error=True)
        h, d, b, p = wintypes.HANDLE, wintypes.DWORD, wintypes.BOOL, wintypes.LPVOID
        for name, res, args in (
            ("OpenProcessToken", b, (h, d, ctypes.POINTER(h))),
            ("GetTokenInformation", b, (h, ctypes.c_int, p, d, wintypes.LPDWORD)),
            ("ConvertSidToStringSidW", b, (p, ctypes.POINTER(wintypes.LPWSTR))),
            (
                "ConvertStringSecurityDescriptorToSecurityDescriptorW",
                b,
                (wintypes.LPCWSTR, d, ctypes.POINTER(p), wintypes.LPDWORD),
            ),
        ):
            _pin(dll, name, res, *args)
        return dll

    def _finish_overlapped(
        handle: int,
        ov: _Overlapped,
        event: Any,
        *,
        deadline: float | None,
        is_closed: Callable[[], bool],
    ) -> tuple[bool, int, int]:
        """Wait for a pending overlapped op, strictly confirming kernel completion before returning.

        Returns ``(ok, transferred_bytes, win32_error)``. Raises ``TimeoutError`` on deadline expiry
        only *after* ``CancelIoEx`` + ``GetOverlappedResult(..., True)`` confirms the kernel released ``ov``.
        """
        k32 = _k32()
        transferred = wintypes.DWORD(0)
        timed_out = False
        while True:
            if is_closed():
                k32.CancelIoEx(handle, ctypes.byref(ov))
                break
            if deadline is not None:
                left_ms = int((deadline - time.monotonic()) * 1000)
                if left_ms <= 0:
                    timed_out = True
                    k32.CancelIoEx(handle, ctypes.byref(ov))
                    break
                slice_ms = min(_WAIT_SLICE_MS, left_ms)
            else:
                slice_ms = _WAIT_SLICE_MS
            wres = int(k32.WaitForSingleObject(event, slice_ms))
            if wres == _WAIT_OBJECT_0:
                break
            if wres == _WAIT_FAILED:
                err = ctypes.get_last_error()
                k32.CancelIoEx(handle, ctypes.byref(ov))
                k32.GetOverlappedResult(handle, ctypes.byref(ov), ctypes.byref(transferred), True)
                return False, int(transferred.value), err
        ok = bool(k32.GetOverlappedResult(handle, ctypes.byref(ov), ctypes.byref(transferred), True))
        err = 0 if ok else ctypes.get_last_error()
        if timed_out and not ok and err == _ERROR_OPERATION_ABORTED:
            raise TimeoutError("Timed out waiting for Named Pipe I/O.")
        return ok, int(transferred.value), err


def current_session_id() -> int:
    """Return the Windows Terminal Services session ID of the current process (0 on non-Windows)."""
    if sys.platform != "win32":
        return 0
    k32 = _k32()
    sid = ctypes.c_uint32(0)
    if not k32.ProcessIdToSessionId(k32.GetCurrentProcessId(), ctypes.byref(sid)):
        raise ComputerError("unavailable", f"ProcessIdToSessionId failed (winerr={ctypes.get_last_error()}).")
    return int(sid.value)


def current_user_sid() -> str:
    """Return the current process user's Windows SID string (used to build owner-only pipe DACLs)."""
    if sys.platform != "win32":
        raise ComputerError("unavailable", "Windows SID lookup is only supported on Windows.")
    k32, adv = _k32(), _advapi32()
    token = wintypes.HANDLE()
    if not adv.OpenProcessToken(k32.GetCurrentProcess(), _TOKEN_QUERY, ctypes.byref(token)):
        raise ComputerError("permission_denied", f"OpenProcessToken failed (winerr={ctypes.get_last_error()}).")
    try:
        needed = wintypes.DWORD(0)
        adv.GetTokenInformation(token, _TOKEN_USER, None, 0, ctypes.byref(needed))
        if needed.value == 0:
            raise ComputerError("permission_denied", "GetTokenInformation(TokenUser) returned 0 size.")
        buf = (ctypes.c_ubyte * needed.value)()
        if not adv.GetTokenInformation(token, _TOKEN_USER, buf, needed.value, ctypes.byref(needed)):
            raise ComputerError("permission_denied", f"GetTokenInformation failed (winerr={ctypes.get_last_error()}).")
        sid_ptr = ctypes.c_void_p.from_buffer(buf).value
        str_ptr = wintypes.LPWSTR()
        if not adv.ConvertSidToStringSidW(sid_ptr, ctypes.byref(str_ptr)):
            raise ComputerError(
                "permission_denied", f"ConvertSidToStringSidW failed (winerr={ctypes.get_last_error()})."
            )
        try:
            sid_text = str_ptr.value or ""
        finally:
            k32.LocalFree(str_ptr)
        if not sid_text.startswith("S-1-"):
            raise ComputerError("permission_denied", f"Unexpected user SID {sid_text!r}.")
        return sid_text
    finally:
        k32.CloseHandle(token)


class Win32PipeConn:
    """Full-duplex overlapped Win32 Named Pipe handle with bounded line framing and safe flush/cancel."""

    def __init__(self, handle: int, *, is_server: bool) -> None:
        self._handle: int | None = handle
        self._is_server = is_server
        self._state_lock = threading.Lock()
        self._write_lock = threading.Lock()
        self._read_buf = bytearray()
        self._closed = False
        self._active_ops = 0

    @property
    def closed(self) -> bool:
        with self._state_lock:
            return self._closed

    def _begin_op(self) -> int | None:
        with self._state_lock:
            if self._closed or self._handle is None:
                return None
            self._active_ops += 1
            return self._handle

    def _end_op(self) -> None:
        handle_to_close: int | None = None
        with self._state_lock:
            self._active_ops -= 1
            if self._closed and self._active_ops == 0 and self._handle is not None:
                handle_to_close, self._handle = self._handle, None
        if handle_to_close is not None:
            self._close_raw_handle(handle_to_close)

    def _close_raw_handle(self, handle: int) -> None:
        k32 = _k32()
        if self._is_server:
            k32.DisconnectNamedPipe(handle)
        k32.CloseHandle(handle)

    @contextlib.contextmanager
    def _io_op(self) -> Any:
        """Acquire an active pipe handle + manual-reset Win32 Event, releasing both on exit."""
        handle = self._begin_op()
        if handle is None:
            yield None, None
            return
        k32 = _k32()
        event = k32.CreateEventW(None, True, False, None)
        if not event:
            self._end_op()
            raise ComputerError("unavailable", "CreateEventW failed for Named Pipe I/O.")
        try:
            yield handle, event
        finally:
            k32.CloseHandle(event)
            self._end_op()

    def peer_disconnected(self) -> bool:
        """Non-blocking disconnect probe via 0-byte WriteFile (works even with unread inbound bytes)."""
        if not self._write_lock.acquire(blocking=False):
            return False
        try:
            with self._io_op() as (handle, ev):
                if handle is None:
                    return True
                ov = _Overlapped(hEvent=ev)
                dummy = (ctypes.c_ubyte * 1)()
                if _k32().WriteFile(handle, dummy, 0, None, ctypes.byref(ov)):
                    return False
                err = ctypes.get_last_error()
                if err in _EOF_ERRORS:
                    return True
                if err == _ERROR_IO_PENDING:
                    try:
                        ok2, _, err2 = _finish_overlapped(
                            handle, ov, ev, deadline=time.monotonic() + 0.05, is_closed=lambda: self.closed
                        )
                    except TimeoutError:
                        return False
                    return not ok2 and err2 in _EOF_ERRORS
                return False
        finally:
            self._write_lock.release()

    def flush_outbound(self, *, timeout_s: float = 2.0) -> None:
        """Wait up to *timeout_s* for the peer to consume buffered outbound bytes before disconnecting."""
        handle = self._begin_op()
        if handle is None:
            return
        k32 = _k32()
        timer = threading.Timer(max(0.05, timeout_s), lambda: k32.CancelIoEx(handle, None))
        timer.daemon = True
        timer.start()
        try:
            k32.FlushFileBuffers(handle)
        finally:
            timer.cancel()
            self._end_op()

    def close(self, *, flush_grace_s: float = 0.0) -> None:
        if flush_grace_s > 0 and self._is_server and not self.closed:
            self.flush_outbound(timeout_s=flush_grace_s)
        handle_to_cancel: int | None = None
        handle_to_close: int | None = None
        with self._state_lock:
            if self._closed:
                return
            self._closed = True
            if self._active_ops > 0:
                handle_to_cancel = self._handle
            elif self._handle is not None:
                handle_to_close, self._handle = self._handle, None
        if handle_to_cancel is not None:
            _k32().CancelIoEx(handle_to_cancel, None)
        if handle_to_close is not None:
            self._close_raw_handle(handle_to_close)

    def _query_pipe_dword(self, api_name: str) -> int:
        handle = self._begin_op()
        if handle is None:
            raise ComputerError("unavailable", "Pipe connection is closed.")
        try:
            val = wintypes.DWORD(0)
            if not getattr(_k32(), api_name)(handle, ctypes.byref(val)):
                raise ComputerError("permission_denied", f"{api_name} failed ({ctypes.get_last_error()}).")
            return int(val.value)
        finally:
            self._end_op()

    def peer_identity(self) -> tuple[int, int]:
        """Return ``(client_pid, client_session_id)`` for a connected server pipe handle."""
        return (
            self._query_pipe_dword("GetNamedPipeClientProcessId"),
            self._query_pipe_dword("GetNamedPipeClientSessionId"),
        )

    def server_session_id(self) -> int:
        """Return the Windows session ID of the connected Named Pipe server."""
        return self._query_pipe_dword("GetNamedPipeServerSessionId")

    def read_some(self, max_bytes: int = _PIPE_BUFFER_BYTES, *, deadline: float | None = None) -> bytes:
        if deadline is not None and time.monotonic() >= deadline:
            raise TimeoutError("Timed out reading from Named Pipe.")
        with self._io_op() as (handle, event):
            if handle is None:
                return b""
            buf = (ctypes.c_ubyte * max(1, max_bytes))()
            ov = _Overlapped(hEvent=event)
            if not _k32().ReadFile(handle, buf, len(buf), None, ctypes.byref(ov)):
                err = ctypes.get_last_error()
                if err in _EOF_ERRORS:
                    return b""
                if err != _ERROR_IO_PENDING:
                    raise OSError(f"Named pipe ReadFile failed (winerr={err}).")
            ok2, nread, err2 = _finish_overlapped(handle, ov, event, deadline=deadline, is_closed=lambda: self.closed)
            if not ok2:
                if err2 in _EOF_ERRORS:
                    return b""
                raise OSError(f"Named pipe read failed (winerr={err2}).")
            return bytes(buf[:nread])

    def read_line(self, *, max_bytes: int, timeout_ms: int | None = None) -> bytes | None:
        """Read one newline-terminated line bounded to *max_bytes* under one whole-frame *timeout_ms*."""
        deadline = None if timeout_ms is None else time.monotonic() + max(0, timeout_ms) / 1000.0
        while True:
            nl = self._read_buf.find(b"\n")
            if nl != -1:
                line_len = nl + 1
                if line_len > max_bytes:
                    raise ComputerError("unavailable", f"Named pipe frame exceeded {max_bytes} bytes.")
                line = bytes(self._read_buf[:line_len])
                del self._read_buf[:line_len]
                return line
            if len(self._read_buf) >= max_bytes:
                raise ComputerError("unavailable", f"Named pipe frame exceeded {max_bytes} bytes.")
            if deadline is not None and time.monotonic() >= deadline:
                raise TimeoutError("Timed out reading from Named Pipe.")
            chunk = self.read_some(min(_PIPE_BUFFER_BYTES, max_bytes - len(self._read_buf) + 1), deadline=deadline)
            if not chunk:
                if self._read_buf:
                    line = bytes(self._read_buf)
                    self._read_buf.clear()
                    return line
                return None
            self._read_buf.extend(chunk)

    def write_all(self, data: bytes, *, timeout_ms: int | None = None) -> None:
        """Write every byte in *data* atomically across concurrent writers with unified overlapped cleanup."""
        if not data:
            return
        deadline = None if timeout_ms is None else time.monotonic() + max(0, timeout_ms) / 1000.0
        if deadline is None:
            self._write_lock.acquire()
        elif not self._write_lock.acquire(timeout=max(0.0, deadline - time.monotonic())):
            raise TimeoutError("Timed out acquiring Named Pipe write lock.")
        try:
            with self._io_op() as (handle, event):
                if handle is None:
                    raise OSError("Named pipe is closed.")
                view = memoryview(data)
                offset = 0
                while offset < len(view):
                    if deadline is not None and time.monotonic() >= deadline:
                        raise TimeoutError("Timed out writing to Named Pipe.")
                    chunk = bytes(view[offset:])
                    ov = _Overlapped(hEvent=event)
                    if not _k32().WriteFile(handle, chunk, len(chunk), None, ctypes.byref(ov)):
                        err = ctypes.get_last_error()
                        if err != _ERROR_IO_PENDING:
                            raise OSError(f"Named pipe WriteFile failed (winerr={err}).")
                    ok2, written, err2 = _finish_overlapped(
                        handle, ov, event, deadline=deadline, is_closed=lambda: self.closed
                    )
                    if not ok2 or written <= 0:
                        raise OSError(f"Named pipe write failed (winerr={err2}, written={written}).")
                    offset += written
        finally:
            self._write_lock.release()


def create_server_pipe(pipe_id: str) -> Win32PipeConn:
    """Create a single-instance, owner-only, local-only Win32 Named Pipe server endpoint."""
    if sys.platform != "win32":
        raise ComputerError("unavailable", "Win32 Named Pipe server is only supported on Windows.")
    full_name = pipe_full_path(pipe_id)
    sddl = f"D:P(A;;GA;;;{current_user_sid()})"
    k32, adv = _k32(), _advapi32()
    sd_ptr = wintypes.LPVOID()
    if not adv.ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, _SDDL_REVISION_1, ctypes.byref(sd_ptr), None):
        raise ComputerError("permission_denied", f"Failed to build pipe DACL (winerr={ctypes.get_last_error()}).")
    try:
        sa = _SecurityAttributes(ctypes.sizeof(_SecurityAttributes), sd_ptr, False)
        handle = k32.CreateNamedPipeW(
            full_name, _PIPE_OPEN_MODE, _PIPE_MODE, 1, _PIPE_BUFFER_BYTES, _PIPE_BUFFER_BYTES, 0, ctypes.byref(sa)
        )
        if not handle or handle == _INVALID_HANDLE:
            err = ctypes.get_last_error()
            raise ComputerError("permission_denied", f"CreateNamedPipeW failed for {pipe_id!r} (winerr={err}).")
        return Win32PipeConn(int(handle), is_server=True)
    finally:
        k32.LocalFree(sd_ptr)


def accept_pipe_client(server: Win32PipeConn, *, timeout_s: float = 15.0) -> None:
    """Wait up to *timeout_s* for one client to connect to *server* (cancellable via ``server.close()``)."""
    with server._io_op() as (handle, event):
        if handle is None:
            raise ComputerError("unavailable", "Pipe server closed before accept.")
        ov = _Overlapped(hEvent=event)
        if not _k32().ConnectNamedPipe(handle, ctypes.byref(ov)):
            err = ctypes.get_last_error()
            if err == _ERROR_PIPE_CONNECTED:
                return
            if err != _ERROR_IO_PENDING:
                raise ComputerError("unavailable", f"ConnectNamedPipe failed (winerr={err}).")
            deadline = time.monotonic() + max(0.05, timeout_s)
            try:
                ok2, _, err2 = _finish_overlapped(handle, ov, event, deadline=deadline, is_closed=lambda: server.closed)
            except TimeoutError as exc:
                raise ComputerError("timeout", f"Timed out waiting {timeout_s:g}s for pipe client.") from exc
            if not ok2:
                raise ComputerError("unavailable", f"ConnectNamedPipe failed (winerr={err2}).")


def connect_pipe_client(pipe_id: str) -> Win32PipeConn:
    """Connect to an existing local Named Pipe with ``SECURITY_IDENTIFICATION`` (blocks server impersonation)."""
    if sys.platform != "win32":
        raise ComputerError("unavailable", "Win32 Named Pipe client is only supported on Windows.")
    full_name = pipe_full_path(pipe_id)
    handle = _k32().CreateFileW(full_name, _CLIENT_ACCESS, 0, None, _OPEN_EXISTING, _CLIENT_FLAGS, None)
    if not handle or handle == _INVALID_HANDLE:
        raise ComputerError("unavailable", f"Failed to open Named Pipe {pipe_id!r} (winerr={ctypes.get_last_error()}).")
    return Win32PipeConn(int(handle), is_server=False)


def server_verify_handshake(
    conn: Win32PipeConn,
    expected_token: str,
    *,
    expected_session_id: int | None = None,
    timeout_ms: int = 5000,
) -> tuple[int, int]:
    """Authenticate peer PID, optional Windows Session ID, and constant-time shared token."""
    peer_pid, peer_sid = conn.peer_identity()
    if expected_session_id is not None and peer_sid != expected_session_id:
        raise ComputerError(
            "permission_denied",
            f"Rejected pipe client from unexpected Windows session {peer_sid} (expected {expected_session_id}).",
        )
    try:
        raw = conn.read_line(max_bytes=_AUTH_MAX_BYTES, timeout_ms=timeout_ms)
    except (OSError, TimeoutError) as exc:
        raise ComputerError("permission_denied", f"Handshake read failed: {exc}") from exc
    if raw is None:
        raise ComputerError("permission_denied", "Pipe client closed before completing auth handshake.")
    try:
        msg = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ComputerError("permission_denied", "Malformed pipe auth handshake.") from exc
    token = msg.get("cua_auth") if isinstance(msg, dict) else None
    if not isinstance(token, str) or not hmac.compare_digest(token, expected_token):
        with contextlib.suppress(OSError):
            conn.write_all(b'{"cua_auth":"denied"}\n', timeout_ms=1000)
            conn.flush_outbound(timeout_s=0.5)
        raise ComputerError("permission_denied", "Invalid Named Pipe auth token.")
    conn.write_all(b'{"cua_auth":"ok"}\n', timeout_ms=timeout_ms)
    return peer_pid, peer_sid


def client_send_handshake(conn: Win32PipeConn, token: str, *, timeout_ms: int = 5000) -> None:
    """Send the one-time shared-secret auth frame and verify server acknowledgement."""
    frame = json.dumps({"cua_auth": token}, separators=(",", ":")).encode("utf-8") + b"\n"
    try:
        conn.write_all(frame, timeout_ms=timeout_ms)
        raw = conn.read_line(max_bytes=_AUTH_MAX_BYTES, timeout_ms=timeout_ms)
    except (OSError, TimeoutError) as exc:
        raise ComputerError("unavailable", f"Pipe auth handshake failed: {exc}") from exc
    if raw is None:
        raise ComputerError("permission_denied", "Pipe server rejected connection during handshake.")
    try:
        msg = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ComputerError("unavailable", "Malformed handshake reply from pipe server.") from exc
    if not isinstance(msg, dict) or msg.get("cua_auth") != "ok":
        raise ComputerError("permission_denied", "Pipe server denied authentication.")


__all__ = [
    "Win32PipeConn",
    "accept_pipe_client",
    "client_send_handshake",
    "connect_pipe_client",
    "create_server_pipe",
    "current_session_id",
    "current_user_sid",
    "generate_auth_token",
    "pipe_full_path",
    "read_private_token",
    "server_verify_handshake",
    "write_private_token",
]
