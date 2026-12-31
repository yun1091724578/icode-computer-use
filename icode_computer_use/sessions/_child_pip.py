# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""Shared non-activating Windows RDP Child Session PiP host with kill-on-close Job Object & cross-process lock."""

from __future__ import annotations

import contextlib
import logging
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from pathlib import Path

from ..helper._win32 import (
    terminate_windows,
    win_assign_to_job,
    win_close_handle,
    win_create_kill_job,
    win_resume_main_thread,
    windows_hidden_kwargs,
    windows_system_exe,
)
from ..lease import DesktopLease, default_private_lease_dir
from ..policy import scrub_child_env
from ..protocol import ComputerError
from . import _isolation_win32 as _win
from .backend import OperationalFallbackError
from .win_pipe import current_session_id

logger = logging.getLogger(__name__)

# Verified from C:\Windows\System32\mstscax.dll TypeLib (Windows 10/11):
_MSRDP_CLIENT9_CLSID = "8b918b82-7985-4c24-89df-c33ad2bbfbcd"
_IMSRDP_EXTENDED_SETTINGS_IID = "302D8188-0052-4807-806A-362B628F9AC5"
_IMSTSCAX_EVENTS_IID = "336D5562-EFA8-482E-8CB3-C5C0FC7A7DB6"
_PIP_LEASE_LOCK = "child-pip.lease.lock"
_CREATE_SUSPENDED = 0x00000004
_CREATE_NEW_PROCESS_GROUP = 0x00000200


def _platform() -> str:
    return sys.platform


def build_pip_powershell_script(width: int = 1280, height: int = 800, connect_timeout_s: float = 30.0) -> str:
    """Return a WinForms STA script hosting a non-activating ``MsRdpClient9`` Child Session PiP window.

    Uses ``ShowWithoutActivation => true`` + ``WS_EX_NOACTIVATE``, strictly enforces disabled device,
    clipboard, and audio redirections, and writes explicitly flushed lifecycle events via ``[Console]::Out``.
    """
    safe_w = max(640, min(3840, int(width)))
    safe_h = max(480, min(2160, int(height)))
    safe_timeout_ms = max(500, min(120000, int(float(connect_timeout_s) * 1000)))
    return rf"""
$ErrorActionPreference = "Stop"
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
$hostCode = @'
using System;
using System.Runtime.InteropServices;
using System.Windows.Forms;

[ComImport, Guid("{_IMSRDP_EXTENDED_SETTINGS_IID}"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
public interface IMsRdpExtendedSettings {{
    void put_Property([MarshalAs(UnmanagedType.BStr)] string bstrPropertyName, [In] ref object pValue);
    void get_Property([MarshalAs(UnmanagedType.BStr)] string bstrPropertyName, [Out] out object pValue);
}}

[ComImport, Guid("{_IMSTSCAX_EVENTS_IID}"), InterfaceType(ComInterfaceType.InterfaceIsIDispatch)]
public interface IMsTscAxEvents {{
    [DispId(1)] void OnConnecting();
    [DispId(2)] void OnConnected();
    [DispId(3)] void OnLoginComplete();
    [DispId(4)] void OnDisconnected(int discReason);
}}

[ClassInterface(ClassInterfaceType.None)]
public class ChildRdpEventSink : IMsTscAxEvents {{
    public Action OnConnectedAction;
    public Action OnLoginCompleteAction;
    public Action<int> OnDisconnectedAction;
    public void OnConnecting() {{}}
    public void OnConnected() {{ if (OnConnectedAction != null) OnConnectedAction(); }}
    public void OnLoginComplete() {{ if (OnLoginCompleteAction != null) OnLoginCompleteAction(); }}
    public void OnDisconnected(int discReason) {{ if (OnDisconnectedAction != null) OnDisconnectedAction(discReason); }}
}}

public class ChildRdpHost : AxHost {{
    private AxHost.ConnectionPointCookie _cookie;
    private readonly ChildRdpEventSink _sink = new ChildRdpEventSink();
    public ChildRdpHost() : base("{_MSRDP_CLIENT9_CLSID}") {{}}
    public dynamic Rdp {{ get {{ return this.GetOcx(); }} }}
    public ChildRdpEventSink Sink {{ get {{ return _sink; }} }}

    protected override void CreateSink() {{
        _cookie = new AxHost.ConnectionPointCookie(this.GetOcx(), _sink, typeof(IMsTscAxEvents));
    }}
    protected override void DetachSink() {{
        if (_cookie != null) {{ _cookie.Disconnect(); _cookie = null; }}
    }}

    public bool EnableChildSessionProperty() {{
        IMsRdpExtendedSettings ext = (IMsRdpExtendedSettings)this.GetOcx();
        object val = true;
        ext.put_Property("ConnectToChildSession", ref val);
        object verify;
        ext.get_Property("ConnectToChildSession", out verify);
        return verify is bool && (bool)verify;
    }}
}}

public class NonActivatingPipForm : Form {{
    private const int WS_EX_NOACTIVATE = 0x08000000;
    protected override bool ShowWithoutActivation {{ get {{ return true; }} }}
    protected override CreateParams CreateParams {{
        get {{
            CreateParams cp = base.CreateParams;
            cp.ExStyle |= WS_EX_NOACTIVATE;
            return cp;
        }}
    }}
}}
'@
Add-Type -TypeDefinition $hostCode -ReferencedAssemblies System.Windows.Forms,Microsoft.CSharp
function Emit-Event([string]$line) {{
    [Console]::Out.WriteLine($line)
    [Console]::Out.Flush()
}}
$script:exitCode = 0
$script:loggedIn = $false
$form = New-Object NonActivatingPipForm
$form.Text = "iCode Computer-Use Child Session PiP (Isolated)"
$form.Size = New-Object System.Drawing.Size({safe_w}, {safe_h})
$form.StartPosition = [System.Windows.Forms.FormStartPosition]::Manual
$form.Location = New-Object System.Drawing.Point(24, 24)
$rdpHost = New-Object ChildRdpHost
$rdpHost.Dock = [System.Windows.Forms.DockStyle]::Fill
$timeoutTimer = New-Object System.Windows.Forms.Timer
$timeoutTimer.Interval = {safe_timeout_ms}
$timeoutTimer.Add_Tick({{
    $timeoutTimer.Stop()
    if (-not $script:loggedIn) {{
        [Console]::Error.WriteLine("Child Session login timed out.")
        [Console]::Error.Flush()
        Emit-Event "EVENT:OnTimeout"
        $script:exitCode = 3
        $form.Close()
    }}
}})
$rdpHost.Sink.OnConnectedAction = [Action]{{ Emit-Event "EVENT:OnConnected" }}
$rdpHost.Sink.OnLoginCompleteAction = [Action]{{
    $script:loggedIn = $true
    $timeoutTimer.Stop()
    Emit-Event "EVENT:OnLoginComplete"
}}
$rdpHost.Sink.OnDisconnectedAction = [Action[int]]{{
    param($reason)
    $timeoutTimer.Stop()
    Emit-Event ("EVENT:OnDisconnected:" + $reason)
    if (-not $script:loggedIn) {{
        $script:exitCode = 4
    }}
    $form.Close()
}}
([System.ComponentModel.ISupportInitialize]$rdpHost).BeginInit()
$form.Controls.Add($rdpHost)
([System.ComponentModel.ISupportInitialize]$rdpHost).EndInit()
$form.Add_Shown({{
    try {{
        if (-not $rdpHost.EnableChildSessionProperty()) {{
            throw "Failed to enable ConnectToChildSession extended property."
        }}
        $ocx = $rdpHost.Rdp
        $ocx.Server = "localhost"
        $adv = $ocx.AdvancedSettings9
        $adv.EnableCredSspSupport = $true
        $adv.RedirectClipboard = $false
        $adv.RedirectDevices = $false
        $adv.RedirectDrives = $false
        $adv.RedirectPrinters = $false
        $adv.RedirectPorts = $false
        $adv.RedirectSmartCards = $false
        $adv.RedirectPOSDevices = $false
        $adv.RedirectDirectX = $false
        $adv.AudioCaptureRedirectionMode = $false
        $adv.AudioRedirectionMode = 2
        if (
            $adv.EnableCredSspSupport -ne $true -or
            $adv.RedirectClipboard -ne $false -or
            $adv.RedirectDevices -ne $false -or
            $adv.RedirectDrives -ne $false -or
            $adv.RedirectPrinters -ne $false -or
            $adv.RedirectPorts -ne $false -or
            $adv.RedirectSmartCards -ne $false -or
            $adv.RedirectPOSDevices -ne $false -or
            $adv.RedirectDirectX -eq $true -or
            $adv.AudioCaptureRedirectionMode -ne $false -or
            [int]$adv.AudioRedirectionMode -ne 2
        ) {{
            throw "Failed to verify mandatory Child Session PiP redirection restrictions."
        }}
        $ocx.DesktopWidth = {safe_w}
        $ocx.DesktopHeight = {safe_h}
        $timeoutTimer.Start()
        $ocx.Connect()
    }} catch {{
        [Console]::Error.WriteLine("PiP launch error: " + $_.Exception.Message)
        [Console]::Error.Flush()
        Emit-Event ("EVENT:OnError:" + $_.Exception.Message)
        $script:exitCode = 2
        $form.Close()
    }}
}})
[System.Windows.Forms.Application]::Run($form)
Emit-Event "EVENT:OnClosed"
exit $script:exitCode
"""


class ChildPipHost:
    """Host-owned non-activating PiP window bound to a Windows kill-on-close Job Object & cross-process lease."""

    def __init__(
        self,
        *,
        lease_dir: Path | None = None,
        width: int = 1280,
        height: int = 800,
        on_disconnect: Callable[[], None] | None = None,
    ) -> None:
        self._lease_dir = lease_dir if lease_dir is not None else default_private_lease_dir()
        self._width = width
        self._height = height
        self._on_disconnect = on_disconnect
        self._lock = threading.Lock()
        self._lease: DesktopLease | None = None
        self._proc: subprocess.Popen[bytes] | None = None
        self._job: int | None = None
        self._child_sid: int | None = None
        self._login_event = threading.Event()
        self._closed_event = threading.Event()
        self._disconnect_notified = False
        self._last_error: str = ""

    @property
    def child_session_id(self) -> int | None:
        with self._lock:
            return self._child_sid

    @property
    def is_process_alive(self) -> bool:
        """Fast local check (no WTS syscall) that the PiP process and session ID are still active."""
        with self._lock:
            proc = self._proc
            sid = self._child_sid
            closed = self._closed_event.is_set()
        return proc is not None and sid is not None and not closed and proc.poll() is None

    @property
    def is_alive(self) -> bool:
        with self._lock:
            proc = self._proc
            sid = self._child_sid
            closed = self._closed_event.is_set()
        if proc is None or sid is None or closed:
            return False
        if proc.poll() is not None:
            return False
        return _win.query_session_connect_state(sid) == _win.WTS_ACTIVE

    def start_sync(self, *, timeout_s: float = 20.0, cancel_event: threading.Event | None = None) -> int:
        """Start the owned PiP window, confirm ``OnLoginComplete`` and active ``child_sid``."""
        if _platform() != "win32":
            raise ComputerError("unavailable", "Windows RDP Child Session PiP requires Windows.")
        if cancel_event is not None and cancel_event.is_set():
            raise ComputerError("unavailable", "Child Session PiP startup cancelled.")

        host_sid = current_session_id()
        lease = DesktopLease(self._lease_dir, resource_id="child:pip", lock_name=_PIP_LEASE_LOCK)
        lease.acquire(f"pip-host:{host_sid}")
        try:
            # Refuse to hijack an already-active external Child Session not owned by this runtime.
            _enabled, existing_sid = _win.query_wts_child_sessions()
            if (
                existing_sid is not None
                and existing_sid != host_sid
                and _win.query_session_connect_state(existing_sid) == _win.WTS_ACTIVE
            ):
                raise OperationalFallbackError(
                    "unavailable",
                    f"An active Windows Child Session (session {existing_sid}) already exists outside this runtime.",
                )

            ps_exe = windows_system_exe("System32", "WindowsPowerShell", "v1.0", "powershell.exe")
            effective_timeout = max(0.05, float(timeout_s))
            script = build_pip_powershell_script(self._width, self._height, connect_timeout_s=effective_timeout)
            hidden = windows_hidden_kwargs()
            creationflags = _CREATE_SUSPENDED | _CREATE_NEW_PROCESS_GROUP | int(hidden.get("creationflags", 0))
            try:
                proc = subprocess.Popen(
                    [ps_exe, "-NoProfile", "-STA", "-Command", script],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    env=scrub_child_env(keep_cua=False),
                    creationflags=creationflags,
                    startupinfo=hidden.get("startupinfo"),
                )
            except PermissionError:
                raise
            except OSError as exc:
                raise OperationalFallbackError("unavailable", f"Failed to launch Child Session PiP: {exc}") from exc

            job: int | None = None
            try:
                job = win_create_kill_job()
                if job is None:
                    raise OperationalFallbackError(
                        "unavailable", f"Failed to create Windows Job Object for Child Session PiP (pid={proc.pid})."
                    )
                if not win_assign_to_job(job, proc.pid):
                    raise OperationalFallbackError(
                        "unavailable", f"Failed to assign Child Session PiP (pid={proc.pid}) to Windows Job Object."
                    )
                if not win_resume_main_thread(proc.pid):
                    raise OperationalFallbackError(
                        "unavailable", f"Failed to resume suspended Child Session PiP main thread (pid={proc.pid})."
                    )
            except BaseException:
                with contextlib.suppress(Exception):
                    terminate_windows(proc.pid, job)
                with contextlib.suppress(OSError):
                    proc.kill()
                with contextlib.suppress(OSError, subprocess.SubprocessError):
                    proc.wait(timeout=2.0)
                for pipe in (proc.stdout, proc.stderr):
                    if pipe is not None:
                        with contextlib.suppress(OSError, ValueError):
                            pipe.close()
                if job is not None:
                    with contextlib.suppress(Exception):
                        win_close_handle(job)
                raise

            with self._lock:
                self._lease = lease
                self._proc = proc
                self._job = job
            lease = None  # Ownership transferred to self.

            threading.Thread(target=self._read_stdout, args=(proc,), name="cua-pip-stdout", daemon=True).start()
            threading.Thread(target=self._drain_stderr, args=(proc,), name="cua-pip-stderr", daemon=True).start()

            deadline = time.monotonic() + effective_timeout
            while not self._login_event.is_set() and not self._closed_event.is_set():
                if cancel_event is not None and cancel_event.is_set():
                    raise ComputerError("unavailable", "Child Session PiP startup cancelled.")
                if time.monotonic() >= deadline:
                    raise OperationalFallbackError(
                        "timeout", f"Child Session PiP did not complete login within {effective_timeout:g}s."
                    )
                if proc.poll() is not None:
                    break
                time.sleep(0.05)

            if not self._login_event.is_set():
                detail = self._last_error or f"PiP exited before login (rc={proc.poll()})"
                raise OperationalFallbackError("unavailable", f"Child Session PiP failed to connect: {detail}")

            # Confirm WTS reports a distinct, active Child Session ID while the PiP host is still live.
            child_sid: int | None = None
            while time.monotonic() < deadline:
                if cancel_event is not None and cancel_event.is_set():
                    raise ComputerError("unavailable", "Child Session PiP startup cancelled.")
                if self._closed_event.is_set() or proc.poll() is not None:
                    break
                _, queried = _win.query_wts_child_sessions()
                if self._closed_event.is_set() or proc.poll() is not None:
                    break
                if (
                    queried is not None
                    and queried != host_sid
                    and _win.query_session_connect_state(queried) == _win.WTS_ACTIVE
                ):
                    child_sid = queried
                    break
                time.sleep(0.05)

            if child_sid is None or self._closed_event.is_set() or proc.poll() is not None:
                raise OperationalFallbackError(
                    "unavailable",
                    "Child Session PiP disconnected or failed to confirm an active distinct child session ID.",
                )
            with self._lock:
                if self._closed_event.is_set() or proc.poll() is not None:
                    raise OperationalFallbackError(
                        "unavailable",
                        "Child Session PiP disconnected before session activation completed.",
                    )
                self._child_sid = child_sid
            return child_sid
        except BaseException:
            if lease is not None:
                lease.release()
            self.close_sync()
            raise

    def _read_stdout(self, proc: subprocess.Popen[bytes]) -> None:
        stream = proc.stdout
        if stream is None:
            self._closed_event.set()
            return
        try:
            for raw in stream:
                line = raw.decode("utf-8", errors="replace").strip()
                if line == "EVENT:OnLoginComplete":
                    self._login_event.set()
                elif line.startswith("EVENT:OnError:"):
                    self._last_error = line.removeprefix("EVENT:OnError:").strip()
                elif line.startswith("EVENT:OnDisconnected:"):
                    reason = line.removeprefix("EVENT:OnDisconnected:").strip()
                    if not self._last_error:
                        self._last_error = f"disconnected (reason={reason})"
                    self._closed_event.set()
                elif line in {"EVENT:OnTimeout", "EVENT:OnClosed"}:
                    self._closed_event.set()
        except OSError, ValueError:
            pass
        finally:
            self._closed_event.set()
            notify = False
            with self._lock:
                if self._login_event.is_set() and not self._disconnect_notified and self._on_disconnect is not None:
                    self._disconnect_notified = True
                    notify = True
            if notify and self._on_disconnect is not None:
                with contextlib.suppress(Exception):
                    self._on_disconnect()

    def _drain_stderr(self, proc: subprocess.Popen[bytes]) -> None:
        stream = proc.stderr
        if stream is None:
            return
        try:
            chunks = stream.read(8192)
            if chunks and not self._last_error:
                self._last_error = chunks.decode("utf-8", errors="replace").strip()
        except OSError, ValueError:
            pass

    def close_sync(self) -> None:
        with self._lock:
            proc, self._proc = self._proc, None
            job, self._job = self._job, None
            lease, self._lease = self._lease, None
            self._child_sid = None
            self._closed_event.set()
        if proc is not None:
            if proc.poll() is None:
                with contextlib.suppress(Exception):
                    terminate_windows(proc.pid, job)
            with contextlib.suppress(OSError, subprocess.SubprocessError):
                proc.wait(timeout=2.0)
            for pipe in (proc.stdout, proc.stderr):
                if pipe is not None:
                    with contextlib.suppress(OSError, ValueError):
                        pipe.close()
        if job is not None:
            with contextlib.suppress(Exception):
                win_close_handle(job)
        if lease is not None:
            lease.release()


__all__ = ["ChildPipHost", "build_pip_powershell_script"]
