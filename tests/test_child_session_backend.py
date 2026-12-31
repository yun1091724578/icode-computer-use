# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""Stage 3 tests: ChildSessionBackend, inert pre-lease bootstrap, remote cleanup, PiP lifecycle, and auto-fallback."""

from __future__ import annotations

import asyncio
import json
import secrets
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

import pytest
from fake_driver import FakeDriver

from icode_computer_use.lease import DEFAULT_LOCAL_RESOURCE_ID, DesktopLease
from icode_computer_use.policy import ComputerConfig, Owner
from icode_computer_use.protocol import ComputerError, NormalizedStep
from icode_computer_use.runtime import ComputerRegistry, _default_driver_factory
from icode_computer_use.sessions import _child_launcher as launcher
from icode_computer_use.sessions import _child_pip as pip_mod
from icode_computer_use.sessions import bridge as bridge_mod
from icode_computer_use.sessions import child_backend as cb
from icode_computer_use.sessions import isolation as iso
from icode_computer_use.sessions import worker as worker_mod
from icode_computer_use.sessions.backend import OperationalFallbackError
from icode_computer_use.sessions.win_pipe import current_session_id

_MINI_HELPER_SCRIPT = """
import json, sys
for raw in sys.stdin:
    req = json.loads(raw)
    rid = req.get("id", 0)
    method = req.get("method", "")
    if method == "hello":
        resp = {
            "id": rid,
            "ok": True,
            "result": {
                "version": "0.1.0",
                "protocol_version": 2,
                "capabilities": ["isolated_probe"],
                "state": {"platform": "windows", "windows": [], "elements": []},
            },
        }
    elif method == "list_apps":
        resp = {
            "id": rid,
            "ok": True,
            "result": {"state": {"platform": "windows", "windows": [], "elements": []}, "windows": []},
        }
    elif method == "act":
        resp = {
            "id": rid,
            "ok": True,
            "result": {
                "state": {"platform": "windows", "windows": [], "elements": []},
                "steps": [{"index": 1, "op": "wait", "status": "ok", "target": "", "detail": "", "error_code": ""}],
                "stop_reason": "",
                "warning": "",
                "total_steps": 1,
            },
        }
    elif method == "release_held_inputs":
        resp = {"id": rid, "ok": True, "result": {"released": True}}
    elif method == "cancel":
        resp = {"id": rid, "ok": True, "result": {"cancelled": True}}
    elif method == "shutdown":
        resp = {"id": rid, "ok": True, "result": {"shutdown": True}}
        sys.stdout.write(json.dumps(resp) + "\\n")
        sys.stdout.flush()
        break
    else:
        resp = {"id": rid, "ok": False, "error": {"code": "bad_request", "message": "unknown"}}
    sys.stdout.write(json.dumps(resp) + "\\n")
    sys.stdout.flush()
"""


def _ready_status(*, interactive: bool | None = True, ready: bool = True) -> iso.IsolationStatus:
    return iso.IsolationStatus(
        platform="win32",
        supported=True,
        edition="Professional",
        mstscax_present=True,
        service_state="running" if ready else "stopped",
        service_start_type="manual",
        child_enabled=ready,
        child_session_id=None,
        elevated=False,
        interactive_session=interactive,
        prerequisites_ready=ready,
        reason="ready" if ready else "TermService stopped",
    )


class _FakePipHost:
    def __init__(
        self,
        *,
        child_sid: int = 2,
        on_disconnect: Any = None,
        fail_exc: BaseException | None = None,
        start_delay_s: float = 0.0,
    ) -> None:
        self._sid = child_sid
        self._on_disconnect = on_disconnect
        self._fail_exc = fail_exc
        self._start_delay_s = start_delay_s
        self.started = 0
        self.closed = 0
        self._alive = False

    @property
    def child_session_id(self) -> int | None:
        return self._sid if self._alive else None

    @property
    def is_alive(self) -> bool:
        return self._alive

    def start_sync(self, *, timeout_s: float = 20.0, cancel_event: threading.Event | None = None) -> int:
        del timeout_s
        self.started += 1
        try:
            if self._start_delay_s > 0:
                deadline = time.monotonic() + self._start_delay_s
                while time.monotonic() < deadline:
                    if cancel_event is not None and cancel_event.is_set():
                        raise ComputerError("unavailable", "cancelled")
                    time.sleep(0.01)
            if self._fail_exc is not None:
                raise self._fail_exc
            self._alive = True
            return self._sid
        except BaseException:
            self.close_sync()
            raise

    def simulate_user_close(self) -> None:
        self._alive = False
        if self._on_disconnect is not None:
            self._on_disconnect()

    def close_sync(self) -> None:
        self.closed += 1
        self._alive = False


class _FakeCtrlConn:
    def __init__(self, *, exit_event_msg: dict[str, Any] | None = None, auto_exit_on_stop: bool = False) -> None:
        self.closed = False
        self.sent: list[bytes] = []
        self._exit_msg = exit_event_msg
        self._auto_exit_on_stop = auto_exit_on_stop
        self._stop_seen = threading.Event()
        self._release_exit = threading.Event()

    def write_all(self, data: bytes, *, timeout_ms: int | None = None) -> None:
        del timeout_ms
        if self.closed:
            raise OSError("closed")
        self.sent.append(data)
        if b'"stop"' in data or b'"abort"' in data:
            self._stop_seen.set()
            if self._auto_exit_on_stop:
                self.emit_exit(
                    {
                        "event": "worker_exited",
                        "helper_exited": True,
                        "shutdown_confirmed": True,
                        "tree_terminated": False,
                    }
                )

    def flush_outbound(self, *, timeout_s: float = 2.0) -> None:
        del timeout_s

    def read_line(self, *, max_bytes: int, timeout_ms: int | None = None) -> bytes | None:
        del max_bytes
        if self.closed:
            return None
        wait_s = 0.05 if timeout_ms is None else max(0.01, timeout_ms / 1000.0)
        if not self._release_exit.wait(timeout=wait_s):
            raise TimeoutError("ctrl read timeout")
        if self._exit_msg is None:
            return None
        msg = self._exit_msg
        self._exit_msg = None
        return (json.dumps(msg) + "\n").encode("utf-8")

    def emit_exit(self, msg: dict[str, Any]) -> None:
        self._exit_msg = msg
        self._release_exit.set()

    def close(self) -> None:
        self.closed = True
        self._release_exit.set()


class _FakeHandle:
    def __init__(
        self,
        tmp_path: Path,
        *,
        child_sid: int = 2,
        auth_error: BaseException | None = None,
        auto_exit_on_stop: bool = False,
    ) -> None:
        self.ctrl_conn: Any = _FakeCtrlConn(auto_exit_on_stop=auto_exit_on_stop)
        self.worker_pid = 999999
        self.worker_session_id = child_sid
        self.data_pipe_id = f"data-{secrets.token_hex(4)}"
        self.scratch_dir = tmp_path / f"scratch-{secrets.token_hex(4)}"
        self.scratch_dir.mkdir(parents=True, exist_ok=True)
        self.token_file = self.scratch_dir / "bridge.token"
        self.token_file.write_text("x" * 64 + "\n", encoding="ascii")
        self._auth_error = auth_error
        self.authorized = 0
        self.aborted = 0

    def authorize_start(self, *, timeout_s: float = 10.0) -> None:
        del timeout_s
        if self._auth_error is not None:
            self.abort()
            raise self._auth_error
        self.authorized += 1

    def abort(self) -> None:
        self.aborted += 1
        self.ctrl_conn.close()


def test_pip_script_is_non_activating_flushed_and_disables_redirections() -> None:
    script = pip_mod.build_pip_powershell_script(1024, 768, 15)
    assert "NonActivatingPipForm" in script
    assert "ShowWithoutActivation" in script
    assert "WS_EX_NOACTIVATE" in script
    assert "[Console]::Out.WriteLine" in script
    assert "[Console]::Out.Flush()" in script
    assert "Write-Output" not in script
    for prop in (
        "RedirectClipboard = $false",
        "RedirectDevices = $false",
        "RedirectDrives = $false",
        "RedirectPrinters = $false",
        "RedirectPorts = $false",
        "RedirectSmartCards = $false",
        "RedirectPOSDevices = $false",
        "RedirectDirectX = $false",
        "AudioCaptureRedirectionMode = $false",
        "AudioRedirectionMode = 2",
    ):
        assert prop in script
    assert "} catch {}" not in script


def test_pip_host_refuses_to_hijack_external_active_child_session(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(pip_mod, "_platform", lambda: "win32")
    monkeypatch.setattr(pip_mod, "current_session_id", lambda: 1)
    monkeypatch.setattr(pip_mod._win, "query_wts_child_sessions", lambda: (True, 2))
    monkeypatch.setattr(pip_mod._win, "query_session_connect_state", lambda _sid: pip_mod._win.WTS_ACTIVE)
    host = pip_mod.ChildPipHost(lease_dir=tmp_path / "leases")
    with pytest.raises(ComputerError) as exc:
        host.start_sync(timeout_s=5.0)
    assert exc.value.code == "unavailable"
    assert "outside this runtime" in exc.value.message


def test_bridge_and_worker_cli_run_from_unrelated_working_directory(tmp_path: Path) -> None:
    """P0 #3: Both bridge and worker bootstrap argv vectors work from an unrelated CWD (managed plugin / wheel)."""
    tok = tmp_path / "tok.txt"
    tok.write_text("a" * 64 + "\n", encoding="ascii")
    unrelated_cwd = tmp_path / "unrelated dir 中文"
    unrelated_cwd.mkdir()

    # 1. Bridge CLI --help runs cleanly from unrelated CWD with spaces & Unicode, with stripped PYTHONPATH.
    env = {k: v for k, v in dict(__import__("os").environ).items() if k.upper() != "PYTHONPATH"}
    bridge_argv = bridge_mod.bridge_helper_argv("p-test", tok)
    # Replace --pipe ... with --help to exercise exact bootstrap import path.
    help_argv = [*bridge_argv[:5], "--help"]
    res_b = subprocess.run(help_argv, cwd=str(unrelated_cwd), env=env, capture_output=True, text=True, check=False)
    assert res_b.returncode == 0, f"bridge import failed from unrelated cwd: {res_b.stderr}"
    assert "--expected-server-session" in res_b.stdout

    # 2. Worker CLI --help runs cleanly via the exact Task Scheduler static bootstrap snippet from unrelated CWD.
    worker_argv = [
        sys.executable,
        "-u",
        "-c",
        launcher._WORKER_BOOTSTRAP_CODE,
        launcher._worker_package_root(),
        "--help",
    ]
    res_w = subprocess.run(worker_argv, cwd=str(unrelated_cwd), env=env, capture_output=True, text=True, check=False)
    assert res_w.returncode == 0, f"worker import failed from unrelated cwd: {res_w.stderr}"
    assert "--bootstrap" in res_w.stdout


async def test_isolation_config_matrix_and_no_probe_short_circuits(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    probed = 0

    def _probe() -> iso.IsolationStatus:
        nonlocal probed
        probed += 1
        return _ready_status(ready=False)

    backend = cb.ChildSessionBackend(bridge_factory=lambda *a, **k: FakeDriver(), probe_fn=_probe)
    owner = Owner(("s1", "session", ""), "session", 0.0)

    # 1. local short-circuits with ZERO probes.
    t_local = await backend.prepare_target(owner, ComputerConfig(isolation="local", lease_dir=str(tmp_path)))
    assert t_local.identity.resource_id == DEFAULT_LOCAL_RESOURCE_ID
    assert probed == 0

    # 2. Invalid ICODE_CUA_ISOLATION fails closed with unavailable (never breaks ComputerConfig.from_env()).
    cfg_bad = ComputerConfig.from_env({"ICODE_CUA_ISOLATION": "chld"})
    assert cfg_bad.isolation == "chld"
    with pytest.raises(ComputerError) as bad_exc:
        await backend.prepare_target(owner, cfg_bad)
    assert bad_exc.value.code == "unavailable"
    assert probed == 0

    # 3. Non-Windows explicit "child" MUST fail closed (never return local); "auto" skips probe.
    monkeypatch.setattr(cb, "_platform", lambda: "linux")
    with pytest.raises(ComputerError) as nonwin_exc:
        await backend.prepare_target(owner, ComputerConfig(isolation="child"))
    assert nonwin_exc.value.code == "unavailable"
    t_nonwin = await backend.prepare_target(owner, ComputerConfig(isolation="auto"))
    assert t_nonwin.identity.resource_id == DEFAULT_LOCAL_RESOURCE_ID
    assert probed == 0

    # 4. Windows CI in "auto" mode short-circuits with ZERO probes.
    monkeypatch.setattr(cb, "_platform", lambda: "win32")
    monkeypatch.setenv("CI", "true")
    t_ci = await backend.prepare_target(owner, ComputerConfig(isolation="auto"))
    assert t_ci.identity.resource_id == DEFAULT_LOCAL_RESOURCE_ID
    assert probed == 0


async def test_auto_fallback_latch_explicit_close_reset_and_strict_non_fallback_boundaries(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(cb, "_platform", lambda: "win32")
    monkeypatch.delenv("CI", raising=False)
    monkeypatch.setattr("icode_computer_use.sessions._isolation_win32.is_process_alive", lambda _pid: True)
    monkeypatch.setattr("icode_computer_use.sessions._isolation_win32.terminate_single_pid", lambda _pid: True)

    pips: list[_FakePipHost] = []
    fail_mode: list[BaseException | None] = [OperationalFallbackError("unavailable", "PiP CredSSP failed")]

    def _pip_factory(_dir: Path, on_disc: Any) -> Any:
        p = _FakePipHost(child_sid=2, on_disconnect=on_disc, fail_exc=fail_mode[0])
        pips.append(p)
        return p

    handles: list[_FakeHandle] = []

    def _bootstrap_fn(**_kw: Any) -> Any:
        h = _FakeHandle(tmp_path, child_sid=2)
        handles.append(h)
        return h

    backend = cb.ChildSessionBackend(
        bridge_factory=lambda *a, **k: FakeDriver(),
        probe_fn=lambda: _ready_status(ready=True, interactive=True),
        pip_factory=_pip_factory,
        bootstrap_fn=_bootstrap_fn,
    )
    owner = Owner(("s-fb", "session", ""), "session", 0.0)
    cfg_auto = ComputerConfig(isolation="auto", lease_dir=str(tmp_path / "leases"), session_idle_seconds=0.0)
    cfg_child = ComputerConfig(isolation="child", lease_dir=str(tmp_path / "leases"), session_idle_seconds=0.0)

    # 1. Explicit child fails closed (never falls back).
    with pytest.raises(ComputerError) as child_err:
        await backend.prepare_target(owner, cfg_child)
    assert child_err.value.code == "unavailable"
    assert len(pips) == 1 and not handles

    # 2. Auto falls back to local:default and latches fallback per owner (second call does NOT re-launch PiP!).
    t1 = await backend.prepare_target(owner, cfg_auto)
    assert t1.identity.resource_id == DEFAULT_LOCAL_RESOURCE_ID
    assert "CredSSP" in t1.fallback_reason
    assert len(pips) == 2

    t2 = await backend.prepare_target(owner, cfg_auto)
    assert t2.identity.resource_id == DEFAULT_LOCAL_RESOURCE_ID
    assert len(pips) == 2  # Latched — zero repeated PiP attempts!

    # 3. Explicit close clears fallback latch -> next attempt succeeds cleanly on child:session:2!
    fail_mode[0] = None
    backend.on_explicit_close(owner.key)
    t3 = await backend.prepare_target(owner, cfg_auto)
    assert t3.identity.resource_id == "child:session:2"
    assert len(pips) == 3 and len(handles) == 1
    t3.abort()
    assert handles[0].aborted == 1
    assert pips[-1].closed == 1

    # 4. Security/auth error (permission_denied) NEVER silently falls back in auto mode!
    fail_mode[0] = ComputerError("permission_denied", "SID mismatch")
    backend.on_explicit_close(owner.key)
    with pytest.raises(ComputerError) as sec_err:
        await backend.prepare_target(owner, cfg_auto)
    assert sec_err.value.code == "permission_denied"
    assert backend.fallback_reason(owner.key) == ""


async def test_cancellation_during_prepare_closes_late_pip_without_leaking_refs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(cb, "_platform", lambda: "win32")
    monkeypatch.delenv("CI", raising=False)

    created_pips: list[_FakePipHost] = []

    def _pip_factory(_dir: Path, on_disc: Any) -> Any:
        p = _FakePipHost(child_sid=2, on_disconnect=on_disc, start_delay_s=0.4)
        created_pips.append(p)
        return p

    backend = cb.ChildSessionBackend(
        bridge_factory=lambda *a, **k: FakeDriver(),
        probe_fn=lambda: _ready_status(ready=True, interactive=True),
        pip_factory=_pip_factory,
        bootstrap_fn=lambda **_kw: _FakeHandle(tmp_path),
    )
    owner = Owner(("s-cancel", "session", ""), "session", 0.0)
    cfg = ComputerConfig(isolation="auto", lease_dir=str(tmp_path / "leases"), start_timeout=5.0)

    task = asyncio.create_task(backend.prepare_target(owner, cfg))
    await asyncio.sleep(0.05)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    await asyncio.sleep(0.1)
    assert backend._pip is None and backend._pip_refs == 0
    assert created_pips and created_pips[0].closed == 1


async def test_child_session_driver_tracks_remote_worker_lifetime_and_pip_disconnect(tmp_path: Path) -> None:
    """P0 #2: ChildSessionDriver stays open while remote worker/helper exit is unconfirmed & stops on PiP close."""
    bridge = FakeDriver()
    ctrl = _FakeCtrlConn()
    pid_alive_state = [True]
    kills: list[int] = []
    pip_released = 0

    def _release_pip() -> None:
        nonlocal pip_released
        pip_released += 1

    drv = cb.ChildSessionDriver(
        bridge,
        ctrl_conn=ctrl,  # type: ignore[arg-type]
        worker_pid=4242,
        scratch_dir=tmp_path / "sc",
        close_timeout=1.0,
        release_pip=_release_pip,
        is_pid_alive=lambda _pid: pid_alive_state[0],
        kill_pid=lambda pid: kills.append(pid) or True,
    )
    disconnected = asyncio.Event()
    await drv.start(on_disconnect=disconnected.set)
    assert drv.is_open and drv.is_connected

    # Local bridge closes, but remote worker has NOT confirmed exit -> is_open MUST remain True!
    await bridge.close()
    assert not bridge.is_open
    assert drv.is_open is True
    assert drv.peek_shutdown().forced is True

    # Manual PiP closure immediately sets is_connected=False, sends stop, and fires on_disconnect!
    drv.notify_pip_disconnected()
    assert not drv.is_connected
    await asyncio.wait_for(disconnected.wait(), timeout=2.0)
    assert any(b'"stop"' in frame for frame in ctrl.sent)

    # terminate_sync leaves is_open=True if remote worker cannot be confirmed exited!
    drv.terminate_sync()
    assert drv.is_open is True
    assert kills == [4242]

    # Once remote worker confirms exit, is_open becomes False and finalize_exit releases PiP!
    pid_alive_state[0] = False
    ctrl.emit_exit(
        {"event": "worker_exited", "helper_exited": True, "shutdown_confirmed": True, "tree_terminated": False}
    )
    await asyncio.sleep(0.1)
    assert drv.is_open is False
    drv.finalize_exit()
    assert pip_released == 1


async def test_admission_race_aborts_inert_worker_and_idle_reclaim_preserves_pip(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(cb, "_platform", lambda: "win32")
    monkeypatch.delenv("CI", raising=False)
    monkeypatch.setattr("icode_computer_use.sessions._isolation_win32.is_process_alive", lambda _pid: True)
    monkeypatch.setattr("icode_computer_use.sessions._isolation_win32.terminate_single_pid", lambda _pid: True)

    pips: list[_FakePipHost] = []
    handles: list[_FakeHandle] = []

    def _pip_factory(_dir: Path, on_disc: Any) -> Any:
        p = _FakePipHost(child_sid=2, on_disconnect=on_disc)
        pips.append(p)
        return p

    def _bootstrap_fn(**_kw: Any) -> Any:
        h = _FakeHandle(tmp_path, child_sid=2, auto_exit_on_stop=True)
        handles.append(h)
        return h

    def _bridge_factory(_o: Owner, _c: ComputerConfig, **_kw: Any) -> FakeDriver:
        return FakeDriver()

    backend = cb.ChildSessionBackend(
        bridge_factory=_bridge_factory,
        probe_fn=lambda: _ready_status(ready=True, interactive=True),
        pip_factory=_pip_factory,
        bootstrap_fn=_bootstrap_fn,
    )
    # Use default driver factory so ComputerRegistry exercises the production backend prepare_target path!
    cfg = ComputerConfig(
        isolation="auto", lease_dir=str(tmp_path / "leases"), session_idle_seconds=0.0, close_timeout=2.0
    )
    reg = ComputerRegistry(factory=_default_driver_factory, config=cfg, session_backend=backend)
    owner_a = Owner(("sA", "session", ""), "session", 0.0)
    owner_b = Owner(("sB", "sub_agent", "inv-b"), "invocation", 0.0)

    try:
        # Owner A acquires child:session:2.
        await reg.run(owner_a, lambda d: d.list_apps())
        assert len(pips) == 1 and pips[0].is_alive and backend._pip_refs == 1
        assert handles[0].authorized == 1

        # Steady-state reuse of Owner A does NOT probe or spawn a second worker!
        await reg.run(owner_a, lambda d: d.list_apps())
        assert len(handles) == 1

        # While Owner A is actively holding child:session:2, Owner B fails with lease_busy,
        # aborts its inert worker WITHOUT authorizing it, and keeps Owner A's PiP alive!
        entered_a = asyncio.Event()
        release_a = asyncio.Event()

        async def _hold_a(drv: Any) -> Any:
            entered_a.set()
            await release_a.wait()
            return await drv.list_apps()

        task_a = asyncio.create_task(reg.run(owner_a, _hold_a))
        await entered_a.wait()
        with pytest.raises(ComputerError) as busy_exc:
            await reg.run(owner_b, lambda d: d.list_apps())
        assert busy_exc.value.code == "lease_busy"
        assert len(handles) == 2 and handles[1].authorized == 0 and handles[1].aborted == 1
        assert pips[0].is_alive and pips[0].closed == 0 and backend._pip_refs == 1

        release_a.set()
        await task_a

        # Now Owner A is IDLE (READY): Owner B reclaims Owner A without destroying PiP underneath Owner B!
        await reg.run(owner_b, lambda d: d.list_apps())
        assert len(pips) == 1 and pips[0].is_alive and pips[0].closed == 0
        assert handles[2].authorized == 1 and backend._pip_refs == 1

        # Closing Owner B releases the final PiP ref and closes PiP cleanly.
        await reg.close(owner_b.key)
        assert pips[0].closed == 1 and backend._pip_refs == 0
    finally:
        for h in handles:
            h.ctrl_conn.emit_exit(
                {"event": "worker_exited", "helper_exited": True, "shutdown_confirmed": True, "tree_terminated": False}
            )
        reg.terminate_all_sync()


@pytest.mark.skipif(sys.platform != "win32", reason="Win32 Named Pipe inert bootstrap is Windows-only")
async def test_real_win32_inert_bootstrap_abort_and_start_end_to_end(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Real subprocess worker.py --bootstrap + Win32 Named Pipes:
    1. Inert worker holds ZERO desktop leases before START, unlinks bootstrap.json immediately, and exits on ABORT.
    2. Full START -> data_pipe_ready -> bridge -> worker -> helper -> list_apps -> graceful close -> worker_exited!
    """
    helper_script = tmp_path / "mini_helper.py"
    helper_script.write_text(_MINI_HELPER_SCRIPT, encoding="utf-8")
    # Build a tiny .cmd wrapper? No — pass helper_argv or helper_path? Worker uses resolve_helper_argv(None, helper_path),
    # so write a tiny Windows .cmd? No, resolve_helper_argv requires a file — wrap with a real helper or monkeypatch
    # Task Scheduler launcher to launch the worker subprocess directly in current_session_id()!
    host_sid = current_session_id()
    spawned_workers: list[subprocess.Popen[bytes]] = []
    unrelated_cwd = tmp_path / "unrelated cwd"
    unrelated_cwd.mkdir()

    def _local_task_launcher(
        *,
        task_name: str,
        exe_path: str,
        arguments: str,
        working_dir: str,
        target_session_id: int,
        timeout_s: float = 10.0,
    ) -> None:
        del task_name, working_dir, timeout_s
        assert target_session_id == host_sid
        # Launch the EXACT Task Scheduler command line from an unrelated CWD with PYTHONPATH stripped!
        env = {k: v for k, v in dict(__import__("os").environ).items() if k.upper() != "PYTHONPATH"}
        # GitHub-hosted Windows runners execute as elevated Administrator (UAC disabled), where plain Popen
        # inherits elevation instead of dropping privilege like Task Scheduler TASK_RUNLEVEL_LUA does in production.
        # On elevated CI hosts only, shim the elevation probe inside the test child without weakening worker.py.
        from icode_computer_use.sessions import _isolation_win32 as iso_w32

        if iso_w32.query_token_elevated() is True:
            shimmed = arguments.replace(
                "runpy.run_module('icode_computer_use.sessions.worker'",
                "import icode_computer_use.sessions._isolation_win32 as _w; "
                "_w.query_token_elevated = lambda: False; "
                "runpy.run_module('icode_computer_use.sessions.worker'",
            )
            proc = subprocess.Popen(f'"{exe_path}" {shimmed}', cwd=str(unrelated_cwd), env=env)
        else:
            proc = subprocess.Popen(f'"{exe_path}" {arguments}', cwd=str(unrelated_cwd), env=env)
        spawned_workers.append(proc)

    monkeypatch.setattr(launcher, "_launch_via_task_scheduler", _local_task_launcher)
    monkeypatch.setattr(launcher, "_worker_python_executable", lambda: sys.executable)

    # 1. Inert bootstrap + ABORT: verify zero desktop lease held while inert & bootstrap.json immediately unlinked!
    lease_dir = tmp_path / "leases"
    cfg_abort = ComputerConfig(lease_dir=str(lease_dir), session_idle_seconds=0.0)
    handle1 = launcher.bootstrap_inert_worker(
        child_session_id=host_sid,
        resource_id="child:session:inert",
        config=cfg_abort,
        timeout_s=10.0,
    )
    try:
        assert handle1.worker_session_id == host_sid
        assert handle1.worker_pid > 0
        assert not (handle1.scratch_dir / "bootstrap.json").exists()
        # Worker is INERT: must NOT hold worker DesktopLease yet!
        probe_lease = DesktopLease(
            lease_dir,
            resource_id="child:session:inert",
            lock_name=worker_mod.worker_lease_filename("child:session:inert"),
        )
        probe_lease.acquire("probe-inert")
        probe_lease.release()
    finally:
        handle1.abort()
    assert spawned_workers[0].wait(timeout=5.0) == 0

    # 2. Real START -> data_pipe_ready -> real bridge subprocess -> real worker -> real bundled helper (or fake)!
    # Create a tiny Windows .bat? No — helper.process validates .exe on Windows or runs bundled bin/win-amd64/icode-cua-helper.exe!
    bundled_helper = Path(__file__).resolve().parents[1] / "bin" / "win-amd64" / "icode-cua-helper.exe"
    assert bundled_helper.is_file()
    cfg_real = ComputerConfig(
        lease_dir=str(lease_dir),
        helper_path=str(bundled_helper),
        isolation="auto",
        session_idle_seconds=0.0,
    )
    pip_holder = _FakePipHost(child_sid=host_sid)
    backend = cb.ChildSessionBackend(
        bridge_factory=bridge_mod.create_pipe_bridge_driver,
        probe_fn=lambda: _ready_status(ready=True, interactive=True),
        pip_factory=lambda _d, _cb: pip_holder,
        bootstrap_fn=launcher.bootstrap_inert_worker,
    )
    local_helper_calls = 0

    def _forbidden_local_helper(*_a: Any, **_k: Any) -> Any:
        nonlocal local_helper_calls
        local_helper_calls += 1
        raise AssertionError("Real Win32 Child Session E2E must not fall back to local helper")

    monkeypatch.setattr("icode_computer_use.helper.create_helper_driver", _forbidden_local_helper)
    monkeypatch.delenv("CI", raising=False)
    reg = ComputerRegistry(factory=_default_driver_factory, config=cfg_real, session_backend=backend)
    owner = Owner(("s-real", "session", ""), "session", 0.0)
    try:
        apps = await reg.run(owner, lambda d: d.list_apps())
        assert apps.state.platform == "windows"
        assert local_helper_calls == 0
        assert backend.fallback_reason(owner.key) == ""
        slot = reg._slots.get(owner.key)
        assert slot is not None and slot.current is not None
        assert slot.current.resource_id == f"child:session:{host_sid}"
        outcome = await reg.run(owner, lambda d: d.act([NormalizedStep("wait", timeout_ms=50)]))
        assert outcome.batch_complete
        await reg.close(owner.key)
        assert pip_holder.closed == 1
        assert spawned_workers[-1].wait(timeout=8.0) == 0
    finally:
        reg.terminate_all_sync()
        for p_proc in spawned_workers:
            if p_proc.poll() is None:
                p_proc.kill()


def test_standalone_worker_wait_for_survivor_exit_keeps_process_alive_until_helper_dies(tmp_path: Path) -> None:
    """P0 #2: Standalone worker CLI joins non-daemon survivor reaper before exiting so worker lease stays held."""
    from types import SimpleNamespace

    released = threading.Event()
    alive_flag = [True]

    class _SlowHelper:
        @property
        def alive(self) -> bool:
            return alive_flag[0]

    w = worker_mod.SessionWorker("p", "t" * 64)
    w._survivor_reaper = worker_mod.SessionWorker._arm_survivor_lease_reaper(
        _SlowHelper(),  # type: ignore[arg-type]
        SimpleNamespace(release=released.set),  # type: ignore[arg-type]
        daemon=False,
    )
    done = threading.Event()

    def _join() -> None:
        w.wait_for_survivor_exit()
        done.set()

    t = threading.Thread(target=_join, daemon=True)
    t.start()
    time.sleep(0.1)
    assert not done.is_set() and not released.is_set()
    alive_flag[0] = False
    assert done.wait(timeout=2.0) and released.is_set() and w.stats.helper_exited is True
