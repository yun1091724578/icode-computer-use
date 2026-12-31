# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""Minimal Windows RDP Child Session PoC harness (diagnose, enable, PiP launcher, worker, parallel verify)."""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import ctypes
import json
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, cast

_REPO_ROOT = str(Path(__file__).resolve().parents[1])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from icode_computer_use.helper import create_helper_driver
from icode_computer_use.lease import DEFAULT_LOCAL_RESOURCE_ID, default_private_lease_dir
from icode_computer_use.policy import ComputerConfig, Owner
from icode_computer_use.protocol import WaitRequest
from icode_computer_use.runtime import ComputerRegistry
from icode_computer_use.sessions.bridge import create_pipe_bridge_driver
from icode_computer_use.sessions.isolation import probe_isolation_status
from icode_computer_use.sessions.win_pipe import (
    current_session_id,
    generate_auth_token,
    read_private_token,
    write_private_token,
)
from icode_computer_use.sessions.worker import SessionWorker

# Verified from C:\Windows\System32\mstscax.dll TypeLib (Windows 10/11):
_MSRDP_CLIENT9_CLSID = "8b918b82-7985-4c24-89df-c33ad2bbfbcd"
_IMSRDP_EXTENDED_SETTINGS_IID = "302D8188-0052-4807-806A-362B628F9AC5"
_IMSTSCAX_EVENTS_IID = "336D5562-EFA8-482E-8CB3-C5C0FC7A7DB6"


def _wtsapi32() -> Any:
    return cast(Any, ctypes).WinDLL("wtsapi32", use_last_error=True)


_NO_CHILD_SESSION = 0xFFFFFFFF


def _child_session_id() -> tuple[bool, int | None, int]:
    """Query the current session's active Child Session ID via ``WTSGetChildSessionId``."""
    if sys.platform != "win32":
        return False, None, 0
    wts = _wtsapi32()
    sid = ctypes.c_uint32(0)
    ok = bool(wts.WTSGetChildSessionId(ctypes.byref(sid)))
    if not ok:
        return False, None, ctypes.get_last_error()
    val = int(sid.value)
    if val == _NO_CHILD_SESSION:
        return False, None, 0
    return True, val, 0


def _diagnose() -> dict[str, Any]:
    status = probe_isolation_status()
    if sys.platform != "win32":
        return {"platform": sys.platform, "supported": False, "reason": status.reason}
    import winreg

    def _reg(path: str, name: str) -> Any:
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path) as k:
                return winreg.QueryValueEx(k, name)[0]
        except OSError as exc:
            return f"missing(winerr={exc.winerror})"

    return {
        "edition": status.edition,
        "supported": status.supported,
        "build": _reg(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "CurrentBuild"),
        "current_session_id": current_session_id(),
        "active_child_session_id": status.child_session_id,
        "mstscax_present": status.mstscax_present,
        "termservice_state": status.service_state,
        "termservice_start_type": status.service_start_type,
        "fDenyTSConnections": _reg(r"SYSTEM\CurrentControlSet\Control\Terminal Server", "fDenyTSConnections"),
        "fEnableChildSessions": _reg(r"SYSTEM\CurrentControlSet\Control\Terminal Server", "fEnableChildSessions"),
        "wts_child_sessions_enabled": status.child_enabled,
        "elevated": status.elevated,
        "prerequisites_ready": status.prerequisites_ready,
        "reason": status.reason,
    }


def _enable_child_sessions() -> int:
    if sys.platform != "win32":
        print("Child Sessions are only supported on Windows.", file=sys.stderr)
        return 2
    wts = _wtsapi32()
    if not wts.WTSEnableChildSessions(True):
        err = ctypes.get_last_error()
        print(
            f"WTSEnableChildSessions(True) failed (winerr={err}). "
            "Run this command from an elevated Administrator PowerShell.",
            file=sys.stderr,
        )
        return 1
    print("Child Sessions enabled successfully. Ensure TermService is running before launching PiP.")
    return 0


def _launch_pip(width: int, height: int, connect_timeout_s: int) -> int:
    """Launch a WinForms PiP host using ``MsRdpClient9NotSafeForScripting`` + ``IMsRdpExtendedSettings``."""
    if sys.platform != "win32":
        print("PiP launcher is only supported on Windows.", file=sys.stderr)
        return 2
    safe_w = max(640, min(3840, int(width)))
    safe_h = max(480, min(2160, int(height)))
    safe_timeout_ms = max(5000, min(120000, int(connect_timeout_s) * 1000))

    ps_script = rf"""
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
'@
Add-Type -TypeDefinition $hostCode -ReferencedAssemblies System.Windows.Forms,Microsoft.CSharp
$script:exitCode = 0
$script:loggedIn = $false
$form = New-Object System.Windows.Forms.Form
$form.Text = "iCode Computer-Use Child Session PiP (Isolated)"
$form.Size = New-Object System.Drawing.Size({safe_w}, {safe_h})
$rdpHost = New-Object ChildRdpHost
$rdpHost.Dock = [System.Windows.Forms.DockStyle]::Fill
$timeoutTimer = New-Object System.Windows.Forms.Timer
$timeoutTimer.Interval = {safe_timeout_ms}
$timeoutTimer.Add_Tick({{
    $timeoutTimer.Stop()
    if (-not $script:loggedIn) {{
        [Console]::Error.WriteLine("Child Session login timed out.")
        $script:exitCode = 3
        $form.Close()
    }}
}})
$rdpHost.Sink.OnConnectedAction = [Action]{{ Write-Output "EVENT:OnConnected" }}
$rdpHost.Sink.OnLoginCompleteAction = [Action]{{
    $script:loggedIn = $true
    $timeoutTimer.Stop()
    Write-Output "EVENT:OnLoginComplete"
}}
$rdpHost.Sink.OnDisconnectedAction = [Action[int]]{{
    param($reason)
    $timeoutTimer.Stop()
    Write-Output ("EVENT:OnDisconnected:" + $reason)
    if (-not $script:loggedIn) {{
        $script:exitCode = 4
        $form.Close()
    }}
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
        $ocx.AdvancedSettings9.EnableCredSspSupport = $true
        $ocx.AdvancedSettings9.RedirectClipboard = $false
        $ocx.AdvancedSettings9.RedirectDrives = $false
        $ocx.AdvancedSettings9.RedirectPrinters = $false
        $ocx.AdvancedSettings9.RedirectPorts = $false
        $ocx.AdvancedSettings9.RedirectSmartCards = $false
        $ocx.DesktopWidth = {safe_w}
        $ocx.DesktopHeight = {safe_h}
        $timeoutTimer.Start()
        $ocx.Connect()
    }} catch {{
        [Console]::Error.WriteLine("PiP launch error: " + $_.Exception.Message)
        $script:exitCode = 2
        $form.Close()
    }}
}})
[System.Windows.Forms.Application]::Run($form)
exit $script:exitCode
"""
    proc = subprocess.run(["powershell.exe", "-NoProfile", "-STA", "-Command", ps_script], check=False)
    return int(proc.returncode)


async def _verify_parallel(pipe_id: str, token_file: Path, resource_id: str) -> int:
    """Verify real concurrent execution across main session + Child Session with non-zero failure exit."""
    if sys.platform != "win32":
        print("Parallel verification requires Windows.", file=sys.stderr)
        return 2

    class _Point(ctypes.Structure):
        _fields_ = [("x", ctypes.c_long), ("y", ctypes.c_long)]

    u32 = cast(Any, ctypes).WinDLL("user32", use_last_error=True)

    def _cursor() -> tuple[bool, tuple[int, int] | None]:
        pt = _Point()
        if not u32.GetCursorPos(ctypes.byref(pt)):
            return False, None
        return True, (int(pt.x), int(pt.y))

    host_sid = current_session_id()
    child_ok, child_sid, child_err = _child_session_id()
    distinct_session = bool(
        child_ok and child_sid is not None and child_sid != _NO_CHILD_SESSION and child_sid != host_sid
    )
    if not distinct_session:
        print(
            json.dumps(
                {
                    "status": "failed",
                    "resource_id": resource_id,
                    "host_session_id": host_sid,
                    "child_session_id": child_sid,
                    "child_session_query_error": child_err,
                    "distinct_child_session": False,
                    "pipe_server_session_verified": False,
                },
                indent=2,
            )
        )
        return 1
    fg_before = int(u32.GetForegroundWindow())
    cur_ok_before, cursor_before = _cursor()

    cfg = ComputerConfig.from_env()

    def _factory(owner: Owner, c: ComputerConfig) -> Any:
        if owner.key[2] == "child-verify":
            return create_pipe_bridge_driver(
                owner,
                c,
                pipe_id=pipe_id,
                token_file=token_file,
                expected_server_session_id=child_sid,
            )
        return create_helper_driver(owner, c)

    def _resolver(owner: Owner, _c: ComputerConfig) -> str:
        return resource_id if owner.key[2] == "child-verify" else DEFAULT_LOCAL_RESOURCE_ID

    reg = ComputerRegistry(factory=_factory, config=cfg, resource_resolver=_resolver)
    local_owner = Owner(("poc", "session", ""), "session", 0.0)
    child_owner = Owner(("poc", "sub_agent", "child-verify"), "invocation", 0.0)
    local_entered = asyncio.Event()
    child_entered = asyncio.Event()
    wait_delay_ms = 250
    min_each_ms = 200.0
    max_parallel_total_ms = 390.0  # Strictly < 2 * min_each_ms (400ms): mathematically impossible if serialized.
    try:
        wait_starts: list[float] = []
        wait_ends: list[float] = []

        async def _probe_local(drv: Any) -> tuple[Any, float]:
            local_entered.set()
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(child_entered.wait(), timeout=5.0)
            t0 = time.monotonic()
            wait_starts.append(t0)
            await drv.wait(WaitRequest(until="delay", timeout_ms=wait_delay_ms))
            t1 = time.monotonic()
            wait_ends.append(t1)
            apps = await drv.list_apps()
            return apps, (t1 - t0) * 1000.0

        async def _probe_child(drv: Any) -> tuple[Any, float]:
            child_entered.set()
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(local_entered.wait(), timeout=5.0)
            t0 = time.monotonic()
            wait_starts.append(t0)
            await drv.wait(WaitRequest(until="delay", timeout_ms=wait_delay_ms))
            t1 = time.monotonic()
            wait_ends.append(t1)
            apps = await drv.list_apps()
            return apps, (t1 - t0) * 1000.0

        (local_apps, local_wait_ms), (child_apps, child_wait_ms) = await asyncio.gather(
            reg.run(local_owner, _probe_local),
            reg.run(child_owner, _probe_child),
        )
        total_wall_ms = (max(wait_ends) - min(wait_starts)) * 1000.0 if wait_starts and wait_ends else 0.0
        fg_after = int(u32.GetForegroundWindow())
        cur_ok_after, cursor_after = _cursor()

        overlapped = (
            local_wait_ms >= min_each_ms and child_wait_ms >= min_each_ms and total_wall_ms < max_parallel_total_ms
        )
        cursor_known = cur_ok_before and cur_ok_after
        cursor_unchanged = cursor_known and cursor_before == cursor_after
        fg_unchanged = fg_before != 0 and fg_before == fg_after
        pipe_server_session_verified = True  # Bridge enforces GetNamedPipeServerSessionId == child_sid pre-auth.
        passed = distinct_session and pipe_server_session_verified and overlapped and cursor_unchanged and fg_unchanged

        report = {
            "status": "passed" if passed else ("inconclusive" if not cursor_known else "failed"),
            "resource_id": resource_id,
            "host_session_id": host_sid,
            "child_session_id": child_sid,
            "child_session_query_error": child_err,
            "distinct_child_session": distinct_session,
            "pipe_server_session_verified": pipe_server_session_verified,
            "local_wait_ms": round(local_wait_ms, 1),
            "child_wait_ms": round(child_wait_ms, 1),
            "total_wall_ms": round(total_wall_ms, 1),
            "parallel_overlap_confirmed": overlapped,
            "local_windows_count": len(local_apps.windows),
            "child_windows_count": len(child_apps.windows),
            "main_cursor_before": cursor_before,
            "main_cursor_after": cursor_after,
            "main_cursor_unchanged": cursor_unchanged,
            "main_fg_unchanged": fg_unchanged,
        }
        print(json.dumps(report, indent=2))
        return 0 if passed else 1
    finally:
        await reg.close(local_owner.key)
        await reg.close(child_owner.key)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Windows RDP Child Session PoC harness for icode-computer-use.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("diagnose", help="Inspect Windows edition, TermService, and Child Sessions readiness.")
    sub.add_parser("enable", help="Enable Child Sessions (requires Administrator shell).")

    pip_cmd = sub.add_parser("launch-pip", help="Open a PiP window connected to the local RDP Child Session.")
    pip_cmd.add_argument("--width", type=int, default=1280)
    pip_cmd.add_argument("--height", type=int, default=800)
    pip_cmd.add_argument("--connect-timeout", type=int, default=30)

    init_cmd = sub.add_parser("init-token", help="Generate an owner-only handshake token file for worker & bridge.")
    init_cmd.add_argument("--token-file", type=Path, default=default_private_lease_dir() / "child-poc.token")

    worker_cmd = sub.add_parser("run-worker", help="Run SessionWorker inside the target Child Session.")
    worker_cmd.add_argument("--pipe", required=True)
    worker_cmd.add_argument("--token-file", required=True, type=Path)
    worker_cmd.add_argument("--resource-id", default="child:01")
    worker_cmd.add_argument("--expected-client-session", type=int, default=None)
    worker_cmd.add_argument("--accept-timeout", type=float, default=60.0)

    verify_cmd = sub.add_parser("verify-parallel", help="Run ComputerRegistry concurrently on local + Child Session.")
    verify_cmd.add_argument("--pipe", required=True)
    verify_cmd.add_argument("--token-file", required=True, type=Path)
    verify_cmd.add_argument("--resource-id", default="child:01")

    args = parser.parse_args(argv)
    if args.cmd == "diagnose":
        print(json.dumps(_diagnose(), indent=2))
        return 0
    if args.cmd == "enable":
        return _enable_child_sessions()
    if args.cmd == "launch-pip":
        return _launch_pip(args.width, args.height, args.connect_timeout)
    if args.cmd == "init-token":
        token = generate_auth_token()
        write_private_token(args.token_file, token)
        print(f"Wrote owner-only token to {args.token_file}")
        return 0
    if args.cmd == "run-worker":
        token = read_private_token(args.token_file)
        worker = SessionWorker(
            args.pipe,
            token,
            expected_client_session_id=args.expected_client_session,
            resource_id=args.resource_id,
            worker_lease_dir=default_private_lease_dir(),
        )
        print(f"Worker listening on pipe={args.pipe} in session_id={current_session_id()}...", flush=True)
        stats = worker.serve_once(accept_timeout_s=args.accept_timeout)
        print(
            json.dumps(
                {
                    "peer_pid": stats.peer_pid,
                    "peer_session_id": stats.peer_session_id,
                    "reqs": stats.forwarded_requests,
                    "resps": stats.forwarded_responses,
                    "shutdown_confirmed": stats.shutdown_confirmed,
                    "helper_exited": stats.helper_exited,
                    "tree_terminated": stats.tree_terminated,
                }
            )
        )
        return 0 if stats.helper_exited else 1
    if args.cmd == "verify-parallel":
        return asyncio.run(_verify_parallel(args.pipe, args.token_file, args.resource_id))
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
