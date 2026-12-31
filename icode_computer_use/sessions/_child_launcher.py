# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""Non-elevated Windows Task Scheduler in-session worker launcher with inert bootstrap control pipe."""

from __future__ import annotations

import contextlib
import json
import logging
import os
import secrets
import stat
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..helper._win32 import cleanup_temp_dir, windows_hidden_kwargs, windows_system_exe
from ..lease import default_private_lease_dir
from ..policy import ComputerConfig, scrub_child_env
from ..protocol import ComputerError, ErrorCode
from . import _isolation_win32 as _win
from .backend import OperationalFallbackError
from .win_pipe import (
    Win32PipeConn,
    accept_pipe_client,
    create_server_pipe,
    current_session_id,
    current_user_sid,
    generate_auth_token,
    server_verify_handshake,
    write_private_token,
)

logger = logging.getLogger(__name__)

_CTRL_LINE_MAX_BYTES = 16 * 1024
_BOOTSTRAP_TTL_SECONDS = 30.0
_TASK_NAME_PREFIX = "icode-cua-worker-"
_STDLIB_SUBPROCESS_RUN = subprocess.run


def _platform() -> str:
    return sys.platform


# Static PowerShell script reading ALL parameters from env vars (zero string interpolation / quoting risk).
_TASK_LAUNCH_PS = r"""
$ErrorActionPreference = "Stop"
$name = $env:ICODE_TS_NAME
$exe  = $env:ICODE_TS_EXE
$args = $env:ICODE_TS_ARGS
$cwd  = $env:ICODE_TS_CWD
$sid  = [int]$env:ICODE_TS_SID
$svc  = New-Object -ComObject Schedule.Service
$svc.Connect()
$folder = $svc.GetFolder("\")
$registered = $false
$dispatched = $false
try {
    $td = $svc.NewTask(0)
    $td.Principal.LogonType = 3
    $td.Principal.RunLevel = 0
    $td.Settings.Enabled = $true
    $td.Settings.Hidden = $true
    $td.Settings.AllowDemandStart = $true
    $td.Settings.DisallowStartIfOnBatteries = $false
    $td.Settings.StopIfGoingOnBatteries = $false
    $td.Settings.ExecutionTimeLimit = "PT4H"
    $td.Settings.MultipleInstances = 0
    $act = $td.Actions.Create(0)
    $act.Path = $exe
    $act.Arguments = $args
    $act.WorkingDirectory = $cwd
    # TASK_CREATE = 2 (fail if task name already exists), TASK_LOGON_INTERACTIVE_TOKEN = 3
    $task = $folder.RegisterTaskDefinition($name, $td, 2, $null, $null, 3)
    $registered = $true
    # Mark dispatch attempted BEFORE invoking RunEx so RPC_S_CALL_FAILED mid-call never falls back!
    $dispatched = $true
    # TASK_RUN_USE_SESSION_ID = 4
    $running = $task.RunEx($null, 4, $sid, $null)
    [Console]::Out.WriteLine("RUNEX_OK:" + $running.InstanceGuid)
    [Console]::Out.Flush()
} catch {
    if ($_.Exception.HResult -eq -2147024891 -or $_.Exception -is [System.UnauthorizedAccessException]) {
        [Console]::Error.WriteLine("TASK_ACCESS_DENIED:" + $_.Exception.Message)
        [Console]::Error.Flush()
        exit 5
    }
    if (-not $dispatched) {
        [Console]::Error.WriteLine("TASK_PRE_DISPATCH_ERR:" + $_.Exception.Message)
        [Console]::Error.Flush()
        exit 6
    }
    throw
} finally {
    if ($registered) {
        try {
            $folder.DeleteTask($name, 0)
        } catch {
            [Console]::Error.WriteLine("TASK_DELETE_ERR:" + $_.Exception.Message)
            [Console]::Error.Flush()
        }
    }
}
"""

_TASK_DELETE_PS = r"""
$ErrorActionPreference = "Stop"
$name = $env:ICODE_TS_NAME
$svc  = New-Object -ComObject Schedule.Service
$svc.Connect()
$folder = $svc.GetFolder("\")
try {
    $folder.DeleteTask($name, 0)
    [Console]::Out.WriteLine("TASK_DELETED")
    [Console]::Out.Flush()
} catch {
    if ($_.Exception.HResult -eq -2147024894) {
        [Console]::Out.WriteLine("TASK_NOT_FOUND")
        [Console]::Out.Flush()
    } else {
        throw
    }
}
"""


def _delete_scheduled_task_best_effort(task_name: str, *, timeout_s: float = 5.0) -> bool:
    """Bounded, ownership-prefixed compensating cleanup for temporary worker scheduled tasks."""
    if not task_name.startswith(_TASK_NAME_PREFIX):
        return False
    ps_exe = windows_system_exe("System32", "WindowsPowerShell", "v1.0", "powershell.exe")
    env = scrub_child_env(keep_cua=False)
    env["ICODE_TS_NAME"] = task_name
    hidden = windows_hidden_kwargs()
    try:
        res = subprocess.run(
            [ps_exe, "-NoProfile", "-Command", _TASK_DELETE_PS],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=env,
            timeout=max(1.0, timeout_s),
            check=False,
            creationflags=int(hidden.get("creationflags", 0)),
            startupinfo=hidden.get("startupinfo"),
        )
    except OSError, subprocess.SubprocessError:
        logger.warning("Compensating cleanup of temporary scheduled task %s failed.", task_name, exc_info=True)
        return False
    if res.returncode != 0:
        logger.warning(
            "Compensating cleanup of temporary scheduled task %s exited %d: %s",
            task_name,
            res.returncode,
            (res.stderr or "").strip(),
        )
        return False
    return True


def _worker_python_executable() -> str:
    """Prefer headless ``pythonw.exe`` sibling of ``sys.executable`` on Windows to avoid console flicker."""
    exe = Path(os.path.abspath(sys.executable))
    if sys.platform == "win32" and exe.name.lower() == "python.exe":
        pythonw = exe.with_name("pythonw.exe")
        if pythonw.is_file():
            return str(pythonw)
    return str(exe)


_WORKER_BOOTSTRAP_CODE = (
    "import runpy, sys; "
    "sys.path.insert(0, sys.argv.pop(1)); "
    "runpy.run_module('icode_computer_use.sessions.worker', run_name='__main__', alter_sys=True)"
)


def _worker_package_root() -> str:
    return str(Path(os.path.abspath(__file__)).parents[2])


def _write_private_json(path: Path, payload: dict[str, Any]) -> None:
    if path.parent.is_symlink() or path.parent.is_junction():
        raise ComputerError("permission_denied", "Bootstrap directory must not be a symlink or junction.")
    if path.exists() or path.is_symlink() or path.is_junction():
        raise ComputerError("permission_denied", "Bootstrap file path already exists.")
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0)
    data = (json.dumps(payload, separators=(",", ":")) + "\n").encode("utf-8")
    fd = os.open(str(path), flags, 0o600)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ComputerError("permission_denied", "Bootstrap path is not a regular file.")
        os.write(fd, data)
    finally:
        os.close(fd)


def _serialize_worker_config(config: ComputerConfig) -> dict[str, Any]:
    # Resolve configured paths to absolute before passing to the scheduled worker (which runs with CWD=pkg_root).
    return {
        "helper_path": os.path.abspath(config.helper_path) if config.helper_path else "",
        "lease_dir": os.path.abspath(config.lease_dir) if config.lease_dir else "",
        "block_system_input": config.block_system_input,
        "allow_elevated": config.allow_elevated,
        "allow_agent_host": config.allow_agent_host,
        "allowed_apps": sorted(config.allowed_apps),
        "blocked_apps": sorted(config.blocked_apps),
        "blocked_hotkeys": sorted(config.blocked_hotkeys),
        "session_idle_seconds": config.session_idle_seconds,
        "close_timeout": config.close_timeout,
    }


def _handle_scheduler_timeout(
    task_name: str, out_raw: str | bytes | None, err_raw: str | bytes | None
) -> ComputerError:
    _delete_scheduled_task_best_effort(task_name)
    err_txt = _coerce_text(err_raw).strip()
    out_txt = _coerce_text(out_raw).strip()
    if _is_access_denied_output(0, err_txt, out_txt):
        return ComputerError(
            "permission_denied", f"Task Scheduler access denied during dispatch timeout: {err_txt or out_txt}"
        )
    # Dispatch timeout is ambiguous (RunEx may already have launched the worker) -> always fail closed!
    return ComputerError("timeout", "Task Scheduler worker dispatch timed out.")


def _launch_via_task_scheduler(
    *,
    task_name: str,
    exe_path: str,
    arguments: str,
    working_dir: str,
    target_session_id: int,
    timeout_s: float = 10.0,
) -> None:
    ps_exe = windows_system_exe("System32", "WindowsPowerShell", "v1.0", "powershell.exe")
    env = scrub_child_env(keep_cua=False)
    env.update(
        {
            "ICODE_TS_NAME": task_name,
            "ICODE_TS_EXE": exe_path,
            "ICODE_TS_ARGS": arguments,
            "ICODE_TS_CWD": working_dir,
            "ICODE_TS_SID": str(int(target_session_id)),
        }
    )
    hidden = windows_hidden_kwargs()
    cmd = [ps_exe, "-NoProfile", "-Command", _TASK_LAUNCH_PS]
    wait_s = max(0.5, timeout_s)
    common_kw: dict[str, Any] = {
        "stdin": subprocess.DEVNULL,
        "text": True,
        "encoding": "utf-8",
        "errors": "replace",
        "env": env,
        "creationflags": int(hidden.get("creationflags", 0)),
        "startupinfo": hidden.get("startupinfo"),
    }
    if subprocess.run is _STDLIB_SUBPROCESS_RUN:
        try:
            proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, **common_kw)
        except PermissionError as exc:
            raise ComputerError("permission_denied", f"Task Scheduler launcher permission denied: {exc}") from exc
        except FileNotFoundError as exc:
            raise OperationalFallbackError("unavailable", f"PowerShell launcher binary not found: {exc}") from exc
        except OSError as exc:
            raise ComputerError("unavailable", f"Failed to spawn Task Scheduler launcher: {exc}") from exc
        try:
            with proc:
                try:
                    stdout_raw, stderr_raw = proc.communicate(timeout=wait_s)
                except subprocess.TimeoutExpired as exc:
                    with contextlib.suppress(OSError):
                        proc.kill()
                    out_to, err_to = exc.stdout, exc.stderr
                    with contextlib.suppress(OSError, subprocess.SubprocessError):
                        out_to, err_to = proc.communicate(timeout=1.0)
                    raise _handle_scheduler_timeout(task_name, out_to, err_to) from exc
            res = subprocess.CompletedProcess(cmd, int(proc.returncode or 0), stdout_raw, stderr_raw)
        except ComputerError:
            raise
        except PermissionError as exc:
            raise ComputerError("permission_denied", f"Task Scheduler launcher permission denied: {exc}") from exc
        except OSError as exc:
            # Post-spawn communication/teardown OSError (including FileNotFoundError) is ambiguous -> FAIL CLOSED!
            raise ComputerError("unavailable", f"Failed during Task Scheduler launcher execution: {exc}") from exc
    else:
        try:
            res = subprocess.run(cmd, capture_output=True, timeout=wait_s, check=False, **common_kw)
        except subprocess.TimeoutExpired as exc:
            raise _handle_scheduler_timeout(task_name, exc.stdout, exc.stderr) from exc
        except PermissionError as exc:
            raise ComputerError("permission_denied", f"Task Scheduler launcher permission denied: {exc}") from exc
        except FileNotFoundError as exc:
            raise OperationalFallbackError("unavailable", f"PowerShell launcher binary not found: {exc}") from exc
        except OSError as exc:
            raise ComputerError("unavailable", f"Failed during Task Scheduler launcher execution: {exc}") from exc

    stderr = (res.stderr or "").strip()
    if "TASK_DELETE_ERR:" in stderr:
        logger.warning("Temporary scheduled task %s cleanup reported error; retrying delete: %s", task_name, stderr)
        _delete_scheduled_task_best_effort(task_name)
    stdout = (res.stdout or "").strip()
    if res.returncode != 0 or "RUNEX_OK:" not in stdout:
        detail = stderr or stdout or f"exit={res.returncode}"
        if _is_access_denied_output(res.returncode, stderr, stdout):
            raise ComputerError(
                "permission_denied", f"Task Scheduler access denied for child session {target_session_id}: {detail}"
            )
        # Only permit operational fallback with affirmative proof that RunEx never launched a worker!
        if res.returncode == 6 and "TASK_PRE_DISPATCH_ERR:" in stderr and "RUNEX_OK:" not in stdout:
            raise OperationalFallbackError(
                "unavailable",
                f"Task Scheduler failed before worker dispatch for child session {target_session_id}: {detail}",
            )
        raise ComputerError(
            "unavailable",
            f"Task Scheduler dispatch outcome was ambiguous for child session {target_session_id} (rc={res.returncode}): {detail}",
        )


def _open_worker_handle(pid: int) -> int | None:
    return _win.open_process_handle(pid)


def _coerce_text(val: str | bytes | None) -> str:
    if val is None:
        return ""
    if isinstance(val, bytes):
        return val.decode("utf-8", errors="replace")
    return val


def _is_access_denied_output(returncode: int, stderr: str, stdout: str) -> bool:
    if returncode == 5 or "TASK_ACCESS_DENIED:" in stderr:
        return True
    combined = f"{stderr}\n{stdout}".lower()
    return any(
        marker in combined
        for marker in ("0x80070005", "-2147024891", "access is denied", "e_accessdenied", "unauthorizedaccess")
    )


@dataclass(slots=True)
class BootstrapHandle:
    """Inert child-session worker handle connected on the control pipe BEFORE acquiring any desktop lease."""

    ctrl_conn: Win32PipeConn
    worker_pid: int
    worker_session_id: int
    data_pipe_id: str
    token_file: Path
    scratch_dir: Path
    worker_handle: int | None = None
    _settled: bool = False

    def take_worker_handle(self) -> int | None:
        """Transfer ownership of the pinned Win32 worker process handle to ``ChildSessionDriver``."""
        handle, self.worker_handle = self.worker_handle, None
        return handle

    def authorize_start(self, *, timeout_s: float = 10.0, abort_on_error: bool = True) -> None:
        """Authorize the inert worker to acquire its worker lease and bind the data Named Pipe."""
        if self._settled:
            raise ComputerError("unavailable", "Worker bootstrap handle was already settled.")
        self._settled = True
        timeout_ms = max(250, int(timeout_s * 1000))
        try:
            self.ctrl_conn.write_all(b'{"cmd":"start"}\n', timeout_ms=timeout_ms)
            raw = self.ctrl_conn.read_line(max_bytes=_CTRL_LINE_MAX_BYTES, timeout_ms=timeout_ms)
        except (OSError, TimeoutError) as exc:
            if abort_on_error:
                self.abort()
            raise ComputerError("unavailable", f"Child worker failed to confirm data pipe startup: {exc}") from exc
        if raw is None:
            if abort_on_error:
                self.abort()
            raise ComputerError("unavailable", "Child worker exited before data pipe became ready.")
        try:
            msg = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            if abort_on_error:
                self.abort()
            raise ComputerError("unavailable", "Child worker returned malformed startup response.") from exc
        if not isinstance(msg, dict) or msg.get("event") != "data_pipe_ready":
            raw_code = str(msg.get("code") or "unavailable") if isinstance(msg, dict) else "unavailable"
            code: ErrorCode = (
                raw_code  # type: ignore[assignment]
                if raw_code
                in {"bad_request", "not_found", "permission_denied", "blocked", "timeout", "unavailable", "lease_busy"}
                else "unavailable"
            )
            detail = str(msg.get("message") or msg) if isinstance(msg, dict) else "unexpected startup reply"
            if abort_on_error:
                self.abort()
            raise ComputerError(code, f"Child worker rejected startup: {detail}")

    def abort(self) -> None:
        """Cancel an inert worker cleanly without ever acquiring a desktop lease or spawning native helper."""
        self._settled = True
        with contextlib.suppress(OSError, TimeoutError, ComputerError):
            if not self.ctrl_conn.closed:
                self.ctrl_conn.write_all(b'{"cmd":"abort"}\n', timeout_ms=300)
                self.ctrl_conn.flush_outbound(timeout_s=0.2)
        self.ctrl_conn.close()
        handle, self.worker_handle = self.worker_handle, None
        if handle is not None:
            try:
                deadline = time.monotonic() + 0.25
                while time.monotonic() < deadline and _win.is_handle_alive(handle) is True:
                    time.sleep(0.02)
                if _win.is_handle_alive(handle) is not False:
                    _win.terminate_process_handle(handle)
            finally:
                _win.close_handle(handle)
        cleanup_temp_dir(self.scratch_dir, timeout=0.5)


def bootstrap_inert_worker(
    *,
    child_session_id: int,
    resource_id: str,
    config: ComputerConfig,
    timeout_s: float = 15.0,
    cancel_event: threading.Event | None = None,
) -> BootstrapHandle:
    """Spawn an inert worker inside *child_session_id* and verify kernel session/PID on the control pipe.

    Acquires ZERO desktop leases and spawns ZERO native helpers until ``handle.authorize_start()`` is called.
    """
    if _platform() != "win32":
        raise ComputerError("unavailable", "In-session worker bootstrap requires Windows.")
    if cancel_event is not None and cancel_event.is_set():
        raise ComputerError("unavailable", "Child worker bootstrap cancelled.")

    deadline = time.monotonic() + max(0.2, float(timeout_s))
    host_sid = current_session_id()
    user_sid = current_user_sid()
    base_dir = Path(os.path.abspath(config.lease_dir)) if config.lease_dir else default_private_lease_dir()
    base_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    scratch_dir = Path(tempfile.mkdtemp(prefix="cua-child-", dir=str(base_dir)))
    with contextlib.suppress(OSError):
        os.chmod(scratch_dir, 0o700)

    suffix = secrets.token_hex(8)
    ctrl_pipe_id = f"ctrl-{suffix}"
    data_pipe_id = f"data-{suffix}"
    ctrl_token = generate_auth_token()
    data_token = generate_auth_token()
    token_file = scratch_dir / "bridge.token"
    bootstrap_file = scratch_dir / "bootstrap.json"
    task_name = f"{_TASK_NAME_PREFIX}{suffix}"

    ctrl_srv: Win32PipeConn | None = None
    worker_handle: int | None = None
    try:
        write_private_token(token_file, data_token)
        _write_private_json(
            bootstrap_file,
            {
                "version": 1,
                "ctrl_pipe_id": ctrl_pipe_id,
                "ctrl_token": ctrl_token,
                "data_pipe_id": data_pipe_id,
                "data_token": data_token,
                "expected_client_session_id": host_sid,
                "expected_child_session_id": int(child_session_id),
                "expected_user_sid": user_sid,
                "resource_id": resource_id,
                "worker_lease_dir": str(base_dir),
                "expires_at": time.time() + max(_BOOTSTRAP_TTL_SECONDS, timeout_s + 10.0),
                "config": _serialize_worker_config(config),
            },
        )
        ctrl_srv = create_server_pipe(ctrl_pipe_id)
        done_accept = threading.Event()
        if cancel_event is not None:

            def _watch_cancel(srv: Win32PipeConn = ctrl_srv) -> None:
                while not done_accept.is_set():
                    if cancel_event.wait(timeout=0.05):
                        srv.close()
                        return

            threading.Thread(target=_watch_cancel, name="cua-boot-cancel", daemon=True).start()

        pkg_root = _worker_package_root()
        args_str = subprocess.list2cmdline(
            ["-u", "-c", _WORKER_BOOTSTRAP_CODE, pkg_root, "--bootstrap", str(bootstrap_file)]
        )
        _launch_via_task_scheduler(
            task_name=task_name,
            exe_path=_worker_python_executable(),
            arguments=args_str,
            working_dir=pkg_root,
            target_session_id=child_session_id,
            timeout_s=max(0.5, min(10.0, deadline - time.monotonic())),
        )
        if cancel_event is not None and cancel_event.is_set():
            raise ComputerError("unavailable", "Child worker bootstrap cancelled.")

        try:
            try:
                accept_pipe_client(ctrl_srv, timeout_s=max(0.2, deadline - time.monotonic()))
            except (TimeoutError, ComputerError) as exc:
                if isinstance(exc, ComputerError) and exc.code != "timeout":
                    raise
                if cancel_event is not None and cancel_event.is_set():
                    raise ComputerError("unavailable", "Child worker bootstrap cancelled.") from exc
                # Once RUNEX_OK succeeded, any accept timeout is ambiguous (the worker may have run and rejected
                # authorization before connecting) -> always fail closed, never auto-fallback to main desktop!
                if not bootstrap_file.exists():
                    raise ComputerError(
                        "permission_denied",
                        "Child Session worker exited after reading bootstrap without completing authentication.",
                    ) from exc
                raise ComputerError(
                    "timeout",
                    "Timed out waiting for Child Session worker to authenticate after Task Scheduler dispatch.",
                ) from exc
            rem_ms = max(500, min(5000, int(max(0.5, deadline - time.monotonic()) * 1000)))
            peer_pid, peer_sid = server_verify_handshake(
                ctrl_srv, ctrl_token, expected_session_id=int(child_session_id), timeout_ms=rem_ms
            )
            worker_handle = _open_worker_handle(peer_pid)
            if _platform() == "win32" and worker_handle is None:
                raise ComputerError(
                    "unavailable", f"Failed to open process handle for authenticated child worker pid={peer_pid}."
                )
            try:
                raw = ctrl_srv.read_line(max_bytes=_CTRL_LINE_MAX_BYTES, timeout_ms=rem_ms)
            except TimeoutError as exc:
                raise ComputerError("timeout", "Timed out waiting for child worker readiness frame.") from exc
        finally:
            done_accept.set()
        if raw is None:
            raise ComputerError("unavailable", "Child worker closed control channel before reporting readiness.")
        try:
            ready = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ComputerError("unavailable", "Child worker returned malformed bootstrap readiness frame.") from exc
        if not isinstance(ready, dict):
            raise ComputerError("unavailable", f"Unexpected child worker readiness frame: {ready!r}")
        if ready.get("event") == "auth_error" or ready.get("code") == "permission_denied":
            detail = str(ready.get("message") or "Child worker authorization rejected.")
            raise ComputerError("permission_denied", detail)
        if ready.get("event") != "bootstrap_ready":
            raise ComputerError("unavailable", f"Unexpected child worker readiness frame: {ready!r}")

        handle = BootstrapHandle(
            ctrl_conn=ctrl_srv,
            worker_pid=peer_pid,
            worker_session_id=peer_sid,
            data_pipe_id=data_pipe_id,
            token_file=token_file,
            scratch_dir=scratch_dir,
            worker_handle=worker_handle,
        )
        ctrl_srv = None
        worker_handle = None
        if cancel_event is not None and cancel_event.is_set():
            handle.abort()
            raise ComputerError("unavailable", "Child worker bootstrap cancelled.")
        return handle
    except BaseException:
        if ctrl_srv is not None:
            ctrl_srv.close()
        if worker_handle is not None:
            with contextlib.suppress(Exception):
                _win.close_handle(worker_handle)
        cleanup_temp_dir(scratch_dir, timeout=0.5)
        raise


__all__ = ["BootstrapHandle", "bootstrap_inert_worker"]
