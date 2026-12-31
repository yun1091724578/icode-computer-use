# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""Adversarial regression suite for Stage 3 Child Session hardening (Round 1 P0/P1/P2 fixes)."""

from __future__ import annotations

import ast
import asyncio
import contextlib
import io
import json
import secrets
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Self

import pytest
from fake_driver import FakeDriver

from icode_computer_use.helper import _win32 as helper_win32
from icode_computer_use.lease import DEFAULT_LOCAL_RESOURCE_ID
from icode_computer_use.policy import ComputerConfig, Owner
from icode_computer_use.protocol import ComputerError
from icode_computer_use.runtime import ComputerRegistry, _default_driver_factory
from icode_computer_use.sessions import _child_launcher as launcher
from icode_computer_use.sessions import _child_pip as pip_mod
from icode_computer_use.sessions import _isolation_win32 as iso_win32
from icode_computer_use.sessions import child_backend as cb
from icode_computer_use.sessions import isolation as iso
from icode_computer_use.sessions import worker as worker_mod
from icode_computer_use.sessions.backend import OperationalFallbackError


def _ready_status() -> iso.IsolationStatus:
    return iso.IsolationStatus(
        platform="win32",
        supported=True,
        edition="Professional",
        mstscax_present=True,
        service_state="running",
        service_start_type="manual",
        child_enabled=True,
        child_session_id=None,
        elevated=False,
        interactive_session=True,
        prerequisites_ready=True,
        reason="ready",
    )


class _PipStub:
    def __init__(
        self,
        *,
        child_sid: int = 2,
        on_disconnect: Any = None,
        start_delay_s: float = 0.0,
        start_gate: threading.Event | None = None,
        started_ev: threading.Event | None = None,
        fail_exc: BaseException | None = None,
        close_delay_s: float = 0.0,
    ) -> None:
        self._sid = child_sid
        self._on_disconnect = on_disconnect
        self._start_delay_s = start_delay_s
        self._start_gate = start_gate
        self._started_ev = started_ev
        self._fail_exc = fail_exc
        self._close_delay_s = close_delay_s
        self._alive = False
        self.closed = 0

    @property
    def child_session_id(self) -> int | None:
        return self._sid if self._alive else None

    @property
    def is_alive(self) -> bool:
        return self._alive

    def start_sync(self, *, timeout_s: float = 20.0, cancel_event: threading.Event | None = None) -> int:
        del timeout_s
        if self._started_ev is not None:
            self._started_ev.set()
        if self._start_gate is not None:
            self._start_gate.wait(timeout=5.0)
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

    def simulate_disconnect(self) -> None:
        self._alive = False
        if self._on_disconnect is not None:
            self._on_disconnect()

    def close_sync(self) -> None:
        if self._close_delay_s > 0:
            time.sleep(self._close_delay_s)
        self.closed += 1
        self._alive = False


class _CtrlStub:
    def __init__(self, *, auto_exit_on_stop: bool = False) -> None:
        self.closed = False
        self.sent: list[bytes] = []
        self._auto_exit_on_stop = auto_exit_on_stop
        self._queue: list[bytes | None] = []
        self._ev = threading.Event()

    def push(self, item: bytes | None) -> None:
        self._queue.append(item)
        self._ev.set()

    def emit_exit(self, *, helper_exited: bool = True, shutdown_confirmed: bool = True) -> None:
        payload = {
            "event": "worker_exited",
            "helper_exited": helper_exited,
            "shutdown_confirmed": shutdown_confirmed,
            "tree_terminated": False,
        }
        self.push((json.dumps(payload) + "\n").encode("utf-8"))

    def write_all(self, data: bytes, *, timeout_ms: int | None = None) -> None:
        del timeout_ms
        if self.closed:
            raise OSError("closed")
        self.sent.append(data)
        if self._auto_exit_on_stop and (b'"stop"' in data or b'"abort"' in data):
            self.emit_exit()

    def flush_outbound(self, *, timeout_s: float = 2.0) -> None:
        del timeout_s

    def read_line(self, *, max_bytes: int, timeout_ms: int | None = None) -> bytes | None:
        del max_bytes
        if self.closed and not self._queue:
            return None
        wait_s = 0.05 if timeout_ms is None else max(0.01, timeout_ms / 1000.0)
        if not self._queue:
            self._ev.clear()
            if not self._ev.wait(timeout=wait_s):
                raise TimeoutError("timeout")
        if not self._queue:
            return None
        return self._queue.pop(0)

    def close(self) -> None:
        self.closed = True
        self._ev.set()


class _HandleStub:
    def __init__(
        self,
        tmp_path: Path,
        *,
        child_sid: int = 2,
        auth_delay_s: float = 0.0,
        auto_exit_on_stop: bool = False,
        worker_handle: int | None = None,
    ) -> None:
        self.ctrl_conn: Any = _CtrlStub(auto_exit_on_stop=auto_exit_on_stop)
        self.worker_pid = 888888
        self.worker_session_id = child_sid
        self.data_pipe_id = f"data-{secrets.token_hex(4)}"
        self.scratch_dir = tmp_path / f"sc-{secrets.token_hex(4)}"
        self.scratch_dir.mkdir(parents=True, exist_ok=True)
        self.token_file = self.scratch_dir / "bridge.token"
        self.token_file.write_text("x" * 64 + "\n", encoding="ascii")
        self.worker_handle = worker_handle
        self._auth_delay_s = auth_delay_s
        self.authorized = 0
        self.aborted = 0

    def take_worker_handle(self) -> int | None:
        h, self.worker_handle = self.worker_handle, None
        return h

    def authorize_start(self, *, timeout_s: float = 10.0) -> None:
        del timeout_s
        if self._auth_delay_s > 0:
            time.sleep(self._auth_delay_s)
        self.authorized += 1

    def abort(self) -> None:
        self.aborted += 1
        self.ctrl_conn.close()


# ---------------------------------------------------------------------------
# P0-01: Worker authorization failures MUST NEVER silently redirect to local
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("scenario", "allow_elevated"),
    [
        ("wrong_session", False),
        ("wrong_user_sid", False),
        ("elevated_true", False),
        ("elevated_true", True),
        ("elevated_none", False),
        ("elevated_none", True),
        ("standalone_permission_error", False),
        ("consumed_bootstrap_no_connect", False),
    ],
)
async def test_p0_01_worker_auth_rejections_fail_closed_with_zero_local_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, scenario: str, allow_elevated: bool
) -> None:
    """Every authorization/security failure under isolation='auto' MUST fail closed with ZERO local factory calls."""
    monkeypatch.setattr(cb, "_platform", lambda: "win32")
    monkeypatch.setattr(launcher, "_platform", lambda: "win32")
    monkeypatch.setattr(worker_mod, "_platform", lambda: "win32")
    monkeypatch.delenv("CI", raising=False)

    local_calls = 0

    def _forbidden_local(*_a: Any, **_k: Any) -> Any:
        nonlocal local_calls
        local_calls += 1
        return FakeDriver()

    monkeypatch.setattr("icode_computer_use.helper.create_helper_driver", _forbidden_local)

    # Wire in-memory paired control pipe for real bootstrap_inert_worker <-> run_worker_bootstrap!
    class _MemPipeEnd:
        def __init__(self) -> None:
            self.closed = False
            self._peer: _MemPipeEnd | None = None
            self._buf: list[bytes] = []
            self._ev = threading.Event()

        def connect_peer(self, other: _MemPipeEnd) -> None:
            self._peer = other

        def server_session_id(self) -> int:
            return 1

        def write_all(self, data: bytes, *, timeout_ms: int | None = None) -> None:
            del timeout_ms
            if self.closed or self._peer is None or self._peer.closed:
                raise OSError("broken pipe")
            self._peer._buf.append(data)
            self._peer._ev.set()

        def flush_outbound(self, *, timeout_s: float = 2.0) -> None:
            del timeout_s

        def read_line(self, *, max_bytes: int, timeout_ms: int | None = None) -> bytes | None:
            del max_bytes
            wait_s = 0.5 if timeout_ms is None else max(0.02, timeout_ms / 1000.0)
            deadline = time.monotonic() + wait_s
            while not self._buf:
                if self.closed or (self._peer is not None and self._peer.closed):
                    return None
                rem = deadline - time.monotonic()
                if rem <= 0:
                    raise TimeoutError("read timeout")
                self._ev.clear()
                self._ev.wait(timeout=min(0.05, rem))
            return self._buf.pop(0)

        def close(self) -> None:
            self.closed = True
            self._ev.set()
            if self._peer is not None:
                self._peer._ev.set()

    pipe_registry: dict[str, tuple[_MemPipeEnd, threading.Event]] = {}

    def _create_srv(pipe_id: str) -> Any:
        srv = _MemPipeEnd()
        accepted = threading.Event()
        pipe_registry[pipe_id] = (srv, accepted)
        return srv

    def _accept_client(srv: Any, *, timeout_s: float = 5.0) -> None:
        for s, accepted in pipe_registry.values():
            if s is srv:
                if not accepted.wait(timeout=min(0.25, timeout_s)):
                    # Match production win_pipe.accept_pipe_client() exception contract!
                    raise ComputerError("timeout", "Timed out waiting for named pipe client.")
                return
        raise ComputerError("timeout", "unknown pipe")

    def _connect_client(pipe_id: str) -> Any:
        srv, accepted = pipe_registry[pipe_id]
        cli = _MemPipeEnd()
        srv.connect_peer(cli)
        cli.connect_peer(srv)
        accepted.set()
        return cli

    def _client_handshake(conn: Any, token: str) -> None:
        conn.write_all((token + "\n").encode("ascii"))

    def _server_handshake(conn: Any, token: str, *, expected_session_id: int | None = None, timeout_ms: int = 5000):
        line = conn.read_line(max_bytes=1024, timeout_ms=timeout_ms)
        if line is None or line.decode("ascii").strip() != token:
            raise ComputerError("permission_denied", "bad token")
        if scenario == "wrong_session" and expected_session_id == 2:
            raise ComputerError("permission_denied", "kernel client session mismatch")
        return 7777, (expected_session_id or 2)

    monkeypatch.setattr(launcher, "current_session_id", lambda: 1)
    monkeypatch.setattr(launcher, "current_user_sid", lambda: "S-1-5-21-OWNER")
    monkeypatch.setattr(launcher, "create_server_pipe", _create_srv)
    monkeypatch.setattr(launcher, "accept_pipe_client", _accept_client)
    monkeypatch.setattr(launcher, "server_verify_handshake", _server_handshake)
    monkeypatch.setattr(launcher, "_open_worker_handle", lambda _pid: 12345)
    monkeypatch.setattr(launcher._win, "close_handle", lambda _h: None)
    monkeypatch.setattr(worker_mod, "connect_pipe_client", _connect_client)
    monkeypatch.setattr(worker_mod, "client_send_handshake", _client_handshake)
    monkeypatch.setattr(worker_mod, "current_session_id", lambda: 9 if scenario == "wrong_session" else 2)
    monkeypatch.setattr(
        worker_mod,
        "current_user_sid",
        lambda: "S-1-5-21-OTHER" if scenario == "wrong_user_sid" else "S-1-5-21-OWNER",
    )
    elev_val: bool | None = True if scenario == "elevated_true" else (None if scenario == "elevated_none" else False)
    monkeypatch.setattr(worker_mod._win, "query_token_elevated", lambda: elev_val)

    def _sim_scheduler(*, arguments: str, **_kw: Any) -> None:
        if scenario == "standalone_permission_error":
            raise PermissionError("Access is denied")
        # Extract --bootstrap <path> from the real Task Scheduler argv string!
        parts = subprocess.list2cmdline([])  # keep subprocess imported
        del parts
        marker = "--bootstrap "
        idx = arguments.index(marker) + len(marker)
        boot_path = Path(arguments[idx:].strip().strip('"'))
        if scenario == "consumed_bootstrap_no_connect":
            # Simulate a worker that reads & unlinks bootstrap.json and exits 1 without connecting!
            worker_mod._read_and_unlink_bootstrap(boot_path)
            return
        threading.Thread(target=worker_mod.run_worker_bootstrap, args=(boot_path,), daemon=True).start()

    monkeypatch.setattr(launcher, "_launch_via_task_scheduler", _sim_scheduler)

    pips: list[_PipStub] = []
    backend = cb.ChildSessionBackend(
        bridge_factory=lambda *a, **k: FakeDriver(),
        probe_fn=_ready_status,
        pip_factory=lambda _d, cb_fn: (p := _PipStub(child_sid=2, on_disconnect=cb_fn), pips.append(p), p)[2],
        bootstrap_fn=launcher.bootstrap_inert_worker,
    )
    cfg = ComputerConfig(
        isolation="auto",
        allow_elevated=allow_elevated,
        lease_dir=str(tmp_path / "leases"),
        start_timeout=4.0,
        session_idle_seconds=0.0,
    )
    reg = ComputerRegistry(factory=_default_driver_factory, config=cfg, session_backend=backend)
    owner = Owner((f"s-{scenario}", "session", ""), "session", 0.0)
    try:
        with pytest.raises(ComputerError) as exc:
            await reg.run(owner, lambda d: d.list_apps())
        assert exc.value.code == "permission_denied", f"{scenario}: got {exc.value!r}"
        assert local_calls == 0, f"{scenario}: unexpectedly invoked local fallback factory!"
        assert backend.fallback_reason(owner.key) == ""
        assert pips and pips[0].closed == 1
    finally:
        reg.terminate_all_sync()


# ---------------------------------------------------------------------------
# P0-02: Control-pipe EOF vs confirmed remote exit + worker stop on EOF/error
# ---------------------------------------------------------------------------


async def test_p0_02_ctrl_eof_preserves_lease_reaches_takeover_gate_and_stops_worker(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(cb, "_platform", lambda: "win32")
    monkeypatch.delenv("CI", raising=False)

    worker_alive = [True]
    kill_calls: list[int] = []
    ctrl = _CtrlStub()
    bridge = FakeDriver()
    pip_released = 0

    def _release_pip() -> None:
        nonlocal pip_released
        pip_released += 1

    drv = cb.ChildSessionDriver(
        bridge,
        ctrl_conn=ctrl,  # type: ignore[arg-type]
        worker_pid=5151,
        worker_handle=9001,
        scratch_dir=tmp_path / "sc-p02",
        close_timeout=0.5,
        release_pip=_release_pip,
        is_handle_alive=lambda _h: worker_alive[0],
        terminate_handle=lambda h: kill_calls.append(h) or True,
        close_handle=lambda _h: None,
    )
    created = 0

    def _factory(_o: Owner, _c: ComputerConfig) -> Any:
        nonlocal created
        created += 1
        return drv if created == 1 else FakeDriver()

    cfg = ComputerConfig(lease_dir=str(tmp_path / "leases"), close_timeout=1.5, session_idle_seconds=0.0)
    reg = ComputerRegistry(factory=_factory, config=cfg)
    owner_a = Owner(("sA-p02", "session", ""), "session", 0.0)
    owner_b = Owner(("sB-p02", "session", ""), "session", 0.0)

    try:
        await reg.run(owner_a, lambda d: d.list_apps())
        # Inject unexpected control-pipe EOF while worker process remains alive!
        ctrl.push(None)
        await asyncio.sleep(0.05)

        # Background/non-caller-visible close MUST NOT falsely confirm exit while worker handle reports alive!
        with pytest.raises(ComputerError) as close_err:
            await reg.close(owner_a.key, caller_visible=False)
        assert close_err.value.code == "unavailable"
        assert "lease remains reserved" in close_err.value.message
        assert kill_calls == [9001]  # Terminate WAS attempted despite earlier EOF!
        assert drv.is_open is True
        assert len(reg._quota) == 1
        assert pip_released == 0
        domain = reg._domains.get(DEFAULT_LOCAL_RESOURCE_ID)
        assert domain.lease is not None and domain.lease.held is True

        # Now worker finally exits (without authenticated worker_exited frame!) -> watcher finishes & sets TakeoverGate!
        worker_alive[0] = False
        await asyncio.sleep(0.2)
        assert drv.is_open is False
        assert len(reg._quota) == 0
        assert pip_released == 1

        # Unresolved cleanup MUST reach TakeoverGate and block the next owner!
        with pytest.raises(ComputerError) as gate_err:
            await reg.run(owner_b, lambda d: d.list_apps())
        assert gate_err.value.code == "blocked"
    finally:
        worker_alive[0] = False
        reg.terminate_all_sync()


@pytest.mark.parametrize("mode", ["eof", "oserror"])
def test_p0_02_worker_ctrl_listener_calls_stop_on_eof_and_oserror(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    """Worker control listener MUST immediately call worker.stop() on EOF or OSError."""
    stop_called = threading.Event()
    boot_path = tmp_path / f"boot-{mode}.json"
    boot_path.write_text(
        json.dumps(
            {
                "version": 1,
                "ctrl_pipe_id": f"ctrl-{mode}",
                "ctrl_token": "a" * 64,
                "data_pipe_id": f"data-{mode}",
                "data_token": "b" * 64,
                "expected_client_session_id": 1,
                "expected_child_session_id": 2,
                "expected_user_sid": "S-1-5-21-TEST",
                "resource_id": "child:session:2",
                "worker_lease_dir": str(tmp_path),
                "expires_at": time.time() + 60.0,
                "config": {},
            }
        ),
        encoding="utf-8",
    )

    class _FakeWorker:
        def __init__(self, *_a: Any, **_k: Any) -> None:
            self.ready_event = threading.Event()
            self.stats = worker_mod.WorkerSessionStats(helper_exited=True)

        def serve_once(self, *, accept_timeout_s: float = 15.0) -> Any:
            del accept_timeout_s
            self.ready_event.set()
            stop_called.wait(timeout=2.0)
            return self.stats

        def stop(self) -> None:
            stop_called.set()

        def wait_for_survivor_exit(self) -> None:
            return None

    class _DroppingCtrl:
        def __init__(self) -> None:
            self.closed = False
            self._reads = 0

        def server_session_id(self) -> int:
            return 1

        def write_all(self, _data: bytes, *, timeout_ms: int | None = None) -> None:
            del timeout_ms

        def flush_outbound(self, *, timeout_s: float = 2.0) -> None:
            del timeout_s

        def read_line(self, *, max_bytes: int, timeout_ms: int | None = None) -> bytes | None:
            del max_bytes, timeout_ms
            self._reads += 1
            if self._reads == 1:
                return b'{"cmd":"start"}\n'
            if mode == "oserror":
                raise OSError("pipe broken")
            return None

        def close(self) -> None:
            self.closed = True

    monkeypatch.setattr(worker_mod, "current_session_id", lambda: 2)
    monkeypatch.setattr(worker_mod, "current_user_sid", lambda: "S-1-5-21-TEST")
    monkeypatch.setattr(worker_mod._win, "query_token_elevated", lambda: False)
    monkeypatch.setattr(worker_mod, "connect_pipe_client", lambda _p: _DroppingCtrl())
    monkeypatch.setattr(worker_mod, "client_send_handshake", lambda _c, _t: None)
    monkeypatch.setattr(worker_mod, "SessionWorker", _FakeWorker)

    rc = worker_mod.run_worker_bootstrap(boot_path)
    assert rc == 0
    assert stop_called.is_set(), f"worker.stop() was not called on control {mode}"


# ---------------------------------------------------------------------------
# P1-01: Pinned handle termination kills worker + Job helper, spares breakaway app
# ---------------------------------------------------------------------------


@pytest.mark.skipif(sys.platform != "win32", reason="Windows Job Object + breakaway semantics")
def test_p1_01_pinned_handle_termination_spares_detached_breakaway_app(tmp_path: Path) -> None:
    """Worker -> Job -> helper -> CREATE_BREAKAWAY_FROM_JOB -> user app: killing worker kills helper, spares app."""
    repo_root = str(Path(__file__).resolve().parents[1])
    pids_file = tmp_path / "pids.json"
    helper_script = tmp_path / "sim_helper.py"
    helper_script.write_text(
        f"""
import json, os, subprocess, sys, time
from pathlib import Path
CREATE_BREAKAWAY_FROM_JOB = 0x01000000
detached = subprocess.Popen(
    [sys.executable, "-c", "import time; time.sleep(30)"],
    creationflags=CREATE_BREAKAWAY_FROM_JOB,
)
Path({str(pids_file)!r}).write_text(json.dumps({{"helper": os.getpid(), "detached": detached.pid}}), encoding="utf-8")
time.sleep(30)
""",
        encoding="utf-8",
    )
    worker_script = tmp_path / "sim_worker.py"
    worker_script.write_text(
        f"""
import subprocess, sys, time
sys.path.insert(0, {repo_root!r})
from icode_computer_use.helper._win32 import win_assign_to_job, win_create_kill_job, win_resume_main_thread

job = win_create_kill_job()
assert job is not None
CREATE_SUSPENDED = 0x00000004
helper = subprocess.Popen([sys.executable, {str(helper_script)!r}], creationflags=CREATE_SUSPENDED)
try:
    assert win_assign_to_job(job, helper.pid)
    assert win_resume_main_thread(helper.pid)
except BaseException:
    helper.kill()
    helper.wait(timeout=2)
    raise
time.sleep(30)
""",
        encoding="utf-8",
    )
    worker_proc = subprocess.Popen([sys.executable, str(worker_script)])
    worker_handle: int | None = None
    detached_pid: int | None = None
    helper_pid: int | None = None
    try:
        deadline = time.monotonic() + 8.0
        while not pids_file.exists() and time.monotonic() < deadline:
            time.sleep(0.05)
        assert pids_file.exists()
        info = json.loads(pids_file.read_text(encoding="utf-8"))
        helper_pid = int(info["helper"])
        detached_pid = int(info["detached"])

        worker_handle = iso_win32.open_process_handle(worker_proc.pid)
        assert worker_handle is not None
        assert iso_win32.is_handle_alive(worker_handle) is True
        assert iso_win32.terminate_process_handle(worker_handle) is True
        assert worker_proc.wait(timeout=5.0) != 0
        assert iso_win32.is_handle_alive(worker_handle) is False

        # Job-bound helper MUST die automatically when worker's Job handle closes:
        h_deadline = time.monotonic() + 4.0
        while iso_win32.is_process_alive(helper_pid) is not False and time.monotonic() < h_deadline:
            time.sleep(0.05)
        assert iso_win32.is_process_alive(helper_pid) is False

        # Detached breakaway GUI app MUST SURVIVE forced worker shutdown!
        time.sleep(0.2)
        assert iso_win32.is_process_alive(detached_pid) is True
    finally:
        if worker_handle is not None:
            iso_win32.close_handle(worker_handle)
        if worker_proc.poll() is None:
            worker_proc.kill()
        if helper_pid is not None and iso_win32.is_process_alive(helper_pid):
            iso_win32.terminate_single_pid(helper_pid)
        if detached_pid is not None and iso_win32.is_process_alive(detached_pid):
            iso_win32.terminate_single_pid(detached_pid)


# ---------------------------------------------------------------------------
# P1-02: PiP generation ownership, exactly-once retirement, pre-auth revalidation
# ---------------------------------------------------------------------------


async def test_p1_02_pip_generation_retires_once_blocks_stale_auth_and_isolates_callbacks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(cb, "_platform", lambda: "win32")
    monkeypatch.delenv("CI", raising=False)
    monkeypatch.setattr(iso_win32, "is_process_alive", lambda _pid: True)
    monkeypatch.setattr(iso_win32, "terminate_single_pid", lambda _pid: True)

    pips: list[_PipStub] = []
    handles: list[_HandleStub] = []

    def _pip_factory(_d: Path, on_disc: Any) -> Any:
        p = _PipStub(child_sid=2 + len(pips), on_disconnect=on_disc)
        pips.append(p)
        return p

    def _bootstrap_fn(**kw: Any) -> Any:
        h = _HandleStub(tmp_path, child_sid=int(kw["child_session_id"]), auto_exit_on_stop=True)
        handles.append(h)
        return h

    backend = cb.ChildSessionBackend(
        bridge_factory=lambda *a, **k: FakeDriver(),
        probe_fn=_ready_status,
        pip_factory=_pip_factory,
        bootstrap_fn=_bootstrap_fn,
    )
    cfg = ComputerConfig(isolation="child", lease_dir=str(tmp_path / "leases"), session_idle_seconds=0.0)
    owner = Owner(("s-p102", "session", ""), "session", 0.0)

    # 1. Disconnect during bootstrap -> pre-auth revalidation refuses to authorize worker & closes PiP EXACTLY ONCE!
    prepared1 = await backend.prepare_target(owner, cfg)
    assert len(pips) == 1 and pips[0].closed == 0
    pips[0].simulate_disconnect()
    assert pips[0].closed == 1  # Immediately retired on disconnect (releases lease + job)!
    assert prepared1.driver_factory is not None
    with pytest.raises(ComputerError) as auth_exc:
        prepared1.driver_factory(owner, cfg)
    await prepared1.abort_async()
    assert auth_exc.value.code == "unavailable"
    assert handles[0].authorized == 0
    assert handles[0].aborted == 1
    assert pips[0].closed == 1  # Exactly once!

    # 2. Successor PiP generation #2 is unaffected by a delayed callback from generation #1!
    reg = ComputerRegistry(factory=_default_driver_factory, config=cfg, session_backend=backend)
    try:
        await reg.run(owner, lambda d: d.list_apps())
        assert len(pips) == 2 and pips[1].is_alive and pips[1].closed == 0
        # Replay stale disconnect callback from generation #1:
        pips[0].simulate_disconnect()
        await asyncio.sleep(0.05)
        assert pips[1].is_alive and pips[1].closed == 0
        slot = reg._slots[owner.key]
        assert slot.current is not None and slot.current.driver.is_connected is True

        # Manual close of generation #2 retires it once and disconnects active driver!
        pips[1].simulate_disconnect()
        assert pips[1].closed == 1
        await asyncio.sleep(0.1)
        await reg.close(owner.key)
        assert pips[1].closed == 1  # Still exactly once after driver finalization!
    finally:
        reg.terminate_all_sync()


def test_p1_02_pip_start_sync_rejects_immediate_post_login_disconnect(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Login immediately followed by disconnect/exit MUST fail even if WTS transiently returns WTS_ACTIVE."""
    monkeypatch.setattr(pip_mod, "_platform", lambda: "win32")
    monkeypatch.setattr(pip_mod, "current_session_id", lambda: 1)
    monkeypatch.setattr(pip_mod, "win_create_kill_job", lambda: 500)
    monkeypatch.setattr(pip_mod, "win_assign_to_job", lambda _j, _p: True)
    monkeypatch.setattr(pip_mod, "win_resume_main_thread", lambda _p: True)
    monkeypatch.setattr(pip_mod, "win_close_handle", lambda _j: None)
    monkeypatch.setattr(pip_mod, "terminate_windows", lambda _p, _j: None)

    wts_calls = [0]

    def _wts() -> tuple[bool | None, int | None]:
        wts_calls[0] += 1
        return (True, None) if wts_calls[0] == 1 else (True, 2)

    monkeypatch.setattr(pip_mod._win, "query_wts_child_sessions", _wts)
    monkeypatch.setattr(pip_mod._win, "query_session_connect_state", lambda _sid: pip_mod._win.WTS_ACTIVE)

    class _ImmediateExitProc:
        def __init__(self, *_a: Any, **_k: Any) -> None:
            self.pid = 3333
            self.stdout = io.BytesIO(b"EVENT:OnLoginComplete\nEVENT:OnDisconnected:1\nEVENT:OnClosed\n")
            self.stderr = None

        def poll(self) -> int | None:
            return 0

        def wait(self, timeout: float | None = None) -> int:
            del timeout
            return 0

        def kill(self) -> None:
            return None

    monkeypatch.setattr(pip_mod.subprocess, "Popen", _ImmediateExitProc)
    host = pip_mod.ChildPipHost(lease_dir=tmp_path / "leases")
    with pytest.raises(OperationalFallbackError) as exc:
        host.start_sync(timeout_s=2.0)
    assert exc.value.code == "unavailable"
    assert host.child_session_id is None


# ---------------------------------------------------------------------------
# P1-03: Cancellation at exact completion-to-delivery boundaries
# ---------------------------------------------------------------------------


async def test_p1_03_cancellation_at_completion_to_delivery_boundaries_never_leaks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(cb, "_platform", lambda: "win32")
    monkeypatch.delenv("CI", raising=False)

    # Boundary 1: _ensure_pip_sync completes, outer prepare_target is cancelled BEFORE await delivers result!
    pips1: list[_PipStub] = []
    boot_calls1 = 0
    real_to_thread = asyncio.to_thread

    async def _cancel_after_pip(fn: Any, *args: Any, **kwargs: Any) -> Any:
        res = await real_to_thread(fn, *args, **kwargs)
        if isinstance(res, cb._PipGeneration):
            outer_task1.cancel()
        return res

    backend1 = cb.ChildSessionBackend(
        bridge_factory=lambda *a, **k: FakeDriver(),
        probe_fn=_ready_status,
        pip_factory=lambda _d, cb_fn: (p := _PipStub(child_sid=2, on_disconnect=cb_fn), pips1.append(p), p)[2],
        bootstrap_fn=lambda **_kw: (_ for _ in ()).throw(AssertionError("should not reach bootstrap")),
    )
    cfg = ComputerConfig(isolation="auto", lease_dir=str(tmp_path / "l1"), start_timeout=5.0)
    owner = Owner(("s-c1", "session", ""), "session", 0.0)
    monkeypatch.setattr(cb.asyncio, "to_thread", _cancel_after_pip)
    outer_task1 = asyncio.create_task(backend1.prepare_target(owner, cfg))
    with pytest.raises(asyncio.CancelledError):
        await outer_task1
    assert boot_calls1 == 0
    assert len(pips1) == 1 and pips1[0].closed == 1
    assert backend1._pip is None and backend1._pip_refs == 0

    # Boundary 2: _bootstrap_fn completes, outer prepare_target is cancelled BEFORE await delivers handle!
    pips2: list[_PipStub] = []
    handles2: list[_HandleStub] = []

    async def _cancel_after_boot(fn: Any, *args: Any, **kwargs: Any) -> Any:
        res = await real_to_thread(fn, *args, **kwargs)
        if isinstance(res, _HandleStub):
            outer_task2.cancel()
        return res

    backend2 = cb.ChildSessionBackend(
        bridge_factory=lambda *a, **k: FakeDriver(),
        probe_fn=_ready_status,
        pip_factory=lambda _d, cb_fn: (p := _PipStub(child_sid=2, on_disconnect=cb_fn), pips2.append(p), p)[2],
        bootstrap_fn=lambda **_kw: (h := _HandleStub(tmp_path), handles2.append(h), h)[2],
    )
    monkeypatch.setattr(cb.asyncio, "to_thread", _cancel_after_boot)
    outer_task2 = asyncio.create_task(backend2.prepare_target(owner, cfg))
    with pytest.raises(asyncio.CancelledError):
        await outer_task2
    assert len(handles2) == 1 and handles2[0].aborted == 1
    assert len(pips2) == 1 and pips2[0].closed == 1
    assert backend2._pip is None and backend2._pip_refs == 0


# ---------------------------------------------------------------------------
# P1-04: Invalidated prep never evicts idle owner A & never restores fallback
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("invalidation", ["explicit_close", "reconfigure"])
async def test_p1_04_invalidated_prep_does_not_evict_idle_owner_a(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, invalidation: str
) -> None:
    monkeypatch.setattr(cb, "_platform", lambda: "win32")
    monkeypatch.delenv("CI", raising=False)
    monkeypatch.setattr(iso_win32, "is_process_alive", lambda _pid: True)
    monkeypatch.setattr(iso_win32, "terminate_single_pid", lambda _pid: True)

    gate = threading.Event()
    b_in_bootstrap = threading.Event()
    handles: list[_HandleStub] = []
    pips: list[_PipStub] = []

    def _boot(**kw: Any) -> Any:
        idx = len(handles)
        if idx == 1:
            b_in_bootstrap.set()
            gate.wait(timeout=5.0)
        h = _HandleStub(tmp_path, child_sid=int(kw["child_session_id"]), auto_exit_on_stop=True)
        handles.append(h)
        return h

    backend = cb.ChildSessionBackend(
        bridge_factory=lambda *a, **k: FakeDriver(),
        probe_fn=_ready_status,
        pip_factory=lambda _d, cb_fn: (p := _PipStub(child_sid=2, on_disconnect=cb_fn), pips.append(p), p)[2],
        bootstrap_fn=_boot,
    )
    cfg = ComputerConfig(isolation="auto", lease_dir=str(tmp_path / "leases"), session_idle_seconds=0.0)
    reg = ComputerRegistry(factory=_default_driver_factory, config=cfg, session_backend=backend)
    owner_a = Owner(("sA-p104", "session", ""), "session", 0.0)
    owner_b = Owner(("sB-p104", "sub_agent", "inv-b"), "invocation", 0.0)
    try:
        # Owner A becomes IDLE (READY) on child:session:2.
        await reg.run(owner_a, lambda d: d.list_apps())
        inst_a = reg._slots[owner_a.key].current
        assert inst_a is not None and inst_a.state == "READY"

        task_b = asyncio.create_task(reg.run(owner_b, lambda d: d.list_apps()))
        await asyncio.to_thread(b_in_bootstrap.wait, 3.0)
        assert b_in_bootstrap.is_set()

        if invalidation == "explicit_close":
            await reg.close(owner_b.key)
        else:
            reg.configure(config=ComputerConfig(isolation="auto", lease_dir=str(tmp_path / "leases")))

        gate.set()
        with pytest.raises(ComputerError) as exc_b:
            await task_b
        assert exc_b.value.code == "not_found"
        # Idle Owner A MUST remain READY and un-evicted!
        assert inst_a.state == "READY"
        assert reg._slots[owner_a.key].current is inst_a
        assert handles[1].authorized == 0 and handles[1].aborted == 1
    finally:
        gate.set()
        reg.terminate_all_sync()


async def test_p1_04_late_failure_after_explicit_close_does_not_repopulate_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(cb, "_platform", lambda: "win32")
    monkeypatch.delenv("CI", raising=False)

    entered = threading.Event()
    release = threading.Event()

    def _failing_pip(_d: Path, cb_fn: Any) -> Any:
        return _PipStub(
            child_sid=2,
            on_disconnect=cb_fn,
            started_ev=entered,
            start_gate=release,
            fail_exc=OperationalFallbackError("unavailable", "late PiP fail"),
        )

    backend = cb.ChildSessionBackend(
        bridge_factory=lambda *a, **k: FakeDriver(),
        probe_fn=_ready_status,
        pip_factory=_failing_pip,
    )
    owner = Owner(("s-fbgen", "session", ""), "session", 0.0)
    cfg = ComputerConfig(isolation="auto", lease_dir=str(tmp_path / "leases"), start_timeout=5.0)
    task = asyncio.create_task(backend.prepare_target(owner, cfg))
    await asyncio.to_thread(entered.wait, 3.0)
    backend.on_explicit_close(owner.key)
    release.set()
    await task
    # Explicit close invalidated the preparation generation -> fallback latch MUST remain empty!
    assert backend.fallback_reason(owner.key) == ""


# ---------------------------------------------------------------------------
# P1-05: Off-loop authorize_start() & coordinated startup deadline fallback
# ---------------------------------------------------------------------------


async def test_p1_05_authorize_start_runs_off_loop_without_stalling_timers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(cb, "_platform", lambda: "win32")
    monkeypatch.delenv("CI", raising=False)
    monkeypatch.setattr(iso_win32, "is_process_alive", lambda _pid: True)
    monkeypatch.setattr(iso_win32, "terminate_single_pid", lambda _pid: True)

    backend = cb.ChildSessionBackend(
        bridge_factory=lambda *a, **k: FakeDriver(),
        probe_fn=_ready_status,
        pip_factory=lambda _d, cb_fn: _PipStub(child_sid=2, on_disconnect=cb_fn),
        bootstrap_fn=lambda **_kw: _HandleStub(tmp_path, auth_delay_s=0.18, auto_exit_on_stop=True),
    )
    cfg = ComputerConfig(isolation="auto", lease_dir=str(tmp_path / "leases"), session_idle_seconds=0.0)
    reg = ComputerRegistry(factory=_default_driver_factory, config=cfg, session_backend=backend)
    owner = Owner(("s-p105-loop", "session", ""), "session", 0.0)

    timer_elapsed = 0.0

    async def _probe_timer() -> None:
        nonlocal timer_elapsed
        t0 = time.monotonic()
        await asyncio.sleep(0.015)
        timer_elapsed = time.monotonic() - t0

    try:
        run_task = asyncio.create_task(reg.run(owner, lambda d: d.list_apps()))
        await asyncio.sleep(0.02)
        await _probe_timer()
        await run_task
        assert timer_elapsed < 0.08, f"Event loop stalled during authorize_start(): {timer_elapsed:.3f}s"
    finally:
        reg.terminate_all_sync()


async def test_p1_05_slow_pip_within_start_timeout_triggers_auto_fallback_and_latches(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(cb, "_platform", lambda: "win32")
    monkeypatch.delenv("CI", raising=False)

    local_calls = 0

    def _local_factory(_o: Owner, _c: ComputerConfig) -> FakeDriver:
        nonlocal local_calls
        local_calls += 1
        return FakeDriver()

    monkeypatch.setattr("icode_computer_use.helper.create_helper_driver", _local_factory)
    backend = cb.ChildSessionBackend(
        bridge_factory=lambda *a, **k: FakeDriver(),
        probe_fn=_ready_status,
        pip_factory=lambda _d, cb_fn: _PipStub(child_sid=2, on_disconnect=cb_fn, start_delay_s=1.5),
    )
    cfg = ComputerConfig(
        isolation="auto",
        lease_dir=str(tmp_path / "leases"),
        start_timeout=0.5,
        session_idle_seconds=0.0,
    )
    reg = ComputerRegistry(factory=_default_driver_factory, config=cfg, session_backend=backend)
    owner = Owner(("s-p105-fb", "session", ""), "session", 0.0)
    try:
        res = await reg.run(owner, lambda d: d.list_apps())
        assert res.state.platform
        assert local_calls == 1
        assert "within" in backend.fallback_reason(owner.key).lower()
    finally:
        reg.terminate_all_sync()


# ---------------------------------------------------------------------------
# P1-06: terminate_all_sync finalizes terminated drivers & preserves survivors
# ---------------------------------------------------------------------------


async def test_p1_06_terminate_all_sync_finalizes_terminated_and_preserves_survivors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(cb, "_platform", lambda: "win32")
    monkeypatch.delenv("CI", raising=False)
    monkeypatch.setattr(iso_win32, "is_process_alive", lambda _pid: True)
    monkeypatch.setattr(iso_win32, "terminate_single_pid", lambda _pid: True)

    # 1. Successful terminate_all_sync calls finalize_exit() once (scratch deleted + PiP closed)!
    pips1: list[_PipStub] = []
    handles1: list[_HandleStub] = []
    backend1 = cb.ChildSessionBackend(
        bridge_factory=lambda *a, **k: FakeDriver(),
        probe_fn=_ready_status,
        pip_factory=lambda _d, cb_fn: (p := _PipStub(child_sid=2, on_disconnect=cb_fn), pips1.append(p), p)[2],
        bootstrap_fn=lambda **_kw: (h := _HandleStub(tmp_path, auto_exit_on_stop=True), handles1.append(h), h)[2],
    )
    cfg1 = ComputerConfig(isolation="auto", lease_dir=str(tmp_path / "l1"), session_idle_seconds=0.0)
    reg1 = ComputerRegistry(factory=_default_driver_factory, config=cfg1, session_backend=backend1)
    owner1 = Owner(("s-p106-ok", "session", ""), "session", 0.0)
    await reg1.run(owner1, lambda d: d.list_apps())
    scratch1 = handles1[0].scratch_dir
    assert scratch1.exists()
    reg1.terminate_all_sync()
    assert not scratch1.exists()
    assert pips1[0].closed == 1
    assert backend1._pip is None and backend1._pip_refs == 0

    # 2. Failed termination (survivor remains open) MUST NOT call backend.close_sync()!
    worker_alive = [True]
    pips2: list[_PipStub] = []
    handles2: list[_HandleStub] = []
    monkeypatch.setattr(iso_win32, "is_handle_alive", lambda _h: worker_alive[0])
    monkeypatch.setattr(iso_win32, "terminate_process_handle", lambda _h: False)
    monkeypatch.setattr(iso_win32, "close_handle", lambda _h: None)

    backend2 = cb.ChildSessionBackend(
        bridge_factory=lambda *a, **k: FakeDriver(),
        probe_fn=_ready_status,
        pip_factory=lambda _d, cb_fn: (p := _PipStub(child_sid=2, on_disconnect=cb_fn), pips2.append(p), p)[2],
        bootstrap_fn=lambda **_kw: (h := _HandleStub(tmp_path, worker_handle=777), handles2.append(h), h)[2],
    )
    cfg2 = ComputerConfig(isolation="auto", lease_dir=str(tmp_path / "l2"), session_idle_seconds=0.0)
    reg2 = ComputerRegistry(factory=_default_driver_factory, config=cfg2, session_backend=backend2)
    owner2 = Owner(("s-p106-surv", "session", ""), "session", 0.0)
    try:
        await reg2.run(owner2, lambda d: d.list_apps())
        reg2.terminate_all_sync()
        # Survivor is still alive -> backend MUST preserve PiP ownership!
        assert len(reg2._quota) == 1
        assert pips2[0].closed == 0
        assert backend2._pip is pips2[0] and backend2._pip_refs == 1

        # Once survivor exits and watcher runs on the active loop, finalization releases PiP!
        reg2._bind_loop()
        worker_alive[0] = False
        await asyncio.sleep(0.2)
        assert len(reg2._quota) == 0
        assert pips2[0].closed == 1
        assert backend2._pip is None and backend2._pip_refs == 0
    finally:
        worker_alive[0] = False
        reg2.terminate_all_sync()


# ---------------------------------------------------------------------------
# P1-07: Fail-closed PiP Job containment & mandatory COM redirection rejection
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("fail_stage", ["create_job", "assign_job", "resume_thread"])
def test_p1_07_pip_fails_closed_when_job_containment_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fail_stage: str
) -> None:
    monkeypatch.setattr(pip_mod, "_platform", lambda: "win32")
    monkeypatch.setattr(pip_mod, "current_session_id", lambda: 1)
    monkeypatch.setattr(pip_mod._win, "query_wts_child_sessions", lambda: (True, None))

    killed: list[int] = []
    closed_jobs: list[int] = []
    spawned_flags: list[int] = []

    class _SuspendedProc:
        def __init__(self, *_a: Any, **kw: Any) -> None:
            self.pid = 6161
            self.stdout = None
            self.stderr = None
            spawned_flags.append(int(kw.get("creationflags", 0)))

        def kill(self) -> None:
            killed.append(self.pid)

        def wait(self, timeout: float | None = None) -> int:
            del timeout
            return 1

    monkeypatch.setattr(pip_mod.subprocess, "Popen", _SuspendedProc)
    monkeypatch.setattr(pip_mod, "terminate_windows", lambda pid, _job: killed.append(pid))
    monkeypatch.setattr(pip_mod, "win_close_handle", lambda job: closed_jobs.append(job))
    monkeypatch.setattr(pip_mod, "win_create_kill_job", lambda: None if fail_stage == "create_job" else 4242)
    monkeypatch.setattr(pip_mod, "win_assign_to_job", lambda _j, _p: fail_stage != "assign_job")
    monkeypatch.setattr(pip_mod, "win_resume_main_thread", lambda _p: fail_stage != "resume_thread")

    host = pip_mod.ChildPipHost(lease_dir=tmp_path / "leases")
    with pytest.raises(OperationalFallbackError) as exc:
        host.start_sync(timeout_s=2.0)
    assert exc.value.code == "unavailable"
    assert spawned_flags and (spawned_flags[0] & pip_mod._CREATE_SUSPENDED) != 0
    assert 6161 in killed
    if fail_stage != "create_job":
        assert 4242 in closed_jobs


@pytest.mark.skipif(sys.platform != "win32", reason="PowerShell redirection check runs on Windows")
def test_p1_07_pip_script_fails_on_com_redirection_rejection() -> None:
    """Executing the ACTUAL generated redirection block fails with exit 2 when COM rejects AudioRedirectionMode=2."""
    script = pip_mod.build_pip_powershell_script(800, 600, 5.0)
    assert "$adv.AudioRedirectionMode = 2" in script
    assert "} catch {}" not in script
    # Extract the exact production $adv assignment + verification block verbatim from build_pip_powershell_script!
    start_marker = "$adv.EnableCredSspSupport = $true"
    end_marker = "$ocx.DesktopWidth ="
    block = script[script.index(start_marker) : script.index(end_marker)]
    ps_check = (
        '$ErrorActionPreference = "Stop"\n'
        "Add-Type -TypeDefinition @'\n"
        "public class MockAdv {\n"
        "    public bool EnableCredSspSupport { get; set; }\n"
        "    public bool RedirectClipboard { get; set; }\n"
        "    public bool RedirectDevices { get; set; }\n"
        "    public bool RedirectDrives { get; set; }\n"
        "    public bool RedirectPrinters { get; set; }\n"
        "    public bool RedirectPorts { get; set; }\n"
        "    public bool RedirectSmartCards { get; set; }\n"
        "    public bool RedirectPOSDevices { get; set; }\n"
        "    public object RedirectDirectX { get; set; }\n"
        "    public bool AudioCaptureRedirectionMode { get; set; }\n"
        "    public uint AudioRedirectionMode { get { return 0; } set { /* ignored/rejected */ } }\n"
        "}\n"
        "'@\n"
        "$adv = New-Object MockAdv\n"
        "try {\n" + block + "\n    exit 0\n"
        "} catch {\n"
        '    [Console]::Out.WriteLine("EVENT:OnError:" + $_.Exception.Message)\n'
        "    exit 2\n"
        "}\n"
    )
    ps_exe = helper_win32.windows_system_exe("System32", "WindowsPowerShell", "v1.0", "powershell.exe")
    res = subprocess.run([ps_exe, "-NoProfile", "-Command", ps_check], capture_output=True, text=True, check=False)
    assert res.returncode == 2, f"stdout={res.stdout!r} stderr={res.stderr!r}"
    assert "EVENT:OnError:" in res.stdout


# ---------------------------------------------------------------------------
# P2-01: Dispatch timeout & delete-error trigger compensating task deletion
# ---------------------------------------------------------------------------


def test_p2_01_dispatch_timeout_and_delete_error_trigger_compensating_cleanup(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    deleted: list[str] = []
    monkeypatch.setattr(
        launcher, "_delete_scheduled_task_best_effort", lambda name, **_k: (deleted.append(name), True)[1]
    )

    # 1. TimeoutExpired after registration -> triggers compensating delete and fails closed with ComputerError("timeout").
    def _timeout_run(*_a: Any, **_k: Any) -> Any:
        raise subprocess.TimeoutExpired(cmd=["powershell.exe"], timeout=1.0)

    monkeypatch.setattr(launcher.subprocess, "run", _timeout_run)
    with pytest.raises(ComputerError) as exc:
        launcher._launch_via_task_scheduler(
            task_name="icode-cua-worker-deadbeef",
            exe_path="pythonw.exe",
            arguments="-V",
            working_dir=".",
            target_session_id=2,
            timeout_s=1.0,
        )
    assert exc.value.code == "timeout"
    assert not isinstance(exc.value, OperationalFallbackError)
    assert deleted == ["icode-cua-worker-deadbeef"]

    # 2. TASK_DELETE_ERR in stderr -> retries compensating delete even if RUNEX_OK succeeded!
    deleted.clear()
    monkeypatch.setattr(
        launcher.subprocess,
        "run",
        lambda *_a, **_k: subprocess.CompletedProcess(
            args=[], returncode=0, stdout="RUNEX_OK:{guid}\n", stderr="TASK_DELETE_ERR: transient\n"
        ),
    )
    launcher._launch_via_task_scheduler(
        task_name="icode-cua-worker-cafebabe",
        exe_path="pythonw.exe",
        arguments="-V",
        working_dir=".",
        target_session_id=2,
        timeout_s=1.0,
    )
    assert deleted == ["icode-cua-worker-cafebabe"]


# ---------------------------------------------------------------------------
# Round 2 P1-01..P1-05 & P2-01..P2-05 Regressions
# ---------------------------------------------------------------------------


async def test_r2_p1_01_failed_admission_preserves_surviving_worker_and_lease(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Config change during async driver creation MUST preserve an unkillable worker as CLOSING + lease held."""
    monkeypatch.setattr(cb, "_platform", lambda: "win32")
    monkeypatch.delenv("CI", raising=False)

    worker_alive = [True]
    term_calls: list[int] = []
    closed_handles: list[int] = []
    monkeypatch.setattr(iso_win32, "is_handle_alive", lambda _h: worker_alive[0])
    monkeypatch.setattr(iso_win32, "terminate_process_handle", lambda h: term_calls.append(h) or False)
    monkeypatch.setattr(iso_win32, "close_handle", lambda h: closed_handles.append(h))

    auth_entered = threading.Event()
    auth_release = threading.Event()

    class _GatedHandle(_HandleStub):
        def authorize_start(self, *, timeout_s: float = 10.0) -> None:
            del timeout_s
            auth_entered.set()
            auth_release.wait(timeout=5.0)
            self.authorized += 1

    backend = cb.ChildSessionBackend(
        bridge_factory=lambda *a, **k: FakeDriver(),
        probe_fn=_ready_status,
        pip_factory=lambda _d, cb_fn: _PipStub(child_sid=2, on_disconnect=cb_fn),
        bootstrap_fn=lambda **_kw: _GatedHandle(tmp_path, worker_handle=5555),
    )
    cfg = ComputerConfig(isolation="auto", lease_dir=str(tmp_path / "leases"), close_timeout=0.4, start_timeout=5.0)
    reg = ComputerRegistry(factory=_default_driver_factory, config=cfg, session_backend=backend)
    owner = Owner(("s-r2-p101", "session", ""), "session", 0.0)

    try:
        task = asyncio.create_task(reg.run(owner, lambda d: d.list_apps()))
        await asyncio.to_thread(auth_entered.wait, 3.0)
        assert auth_entered.is_set()
        # Reconfigure registry while authorize_start() is in flight!
        reg.configure(config=ComputerConfig(isolation="auto", lease_dir=str(tmp_path / "leases")))
        auth_release.set()

        with pytest.raises(ComputerError) as exc:
            await task
        assert exc.value.code == "not_found"
        await asyncio.sleep(0.15)
        # Surviving worker MUST remain tracked in CLOSING with lease held and handle STILL open!
        assert len(reg._quota) == 1
        inst = next(iter(reg._quota))
        assert inst.state == "CLOSING"
        assert closed_handles == []
        domain = reg._domains.get("child:session:2")
        assert domain.lease is not None and domain.lease.held is True

        # Wait for initial background close task to finish its first termination attempt.
        if inst.close_task is not None:
            await asyncio.shield(inst.close_task)
        first_attempts = len(term_calls)
        assert first_attempts >= 1

        # Subsequent terminate_all_sync() MUST attempt termination again!
        reg.terminate_all_sync()
        assert len(term_calls) > first_attempts
        assert len(reg._quota) == 1
        assert closed_handles == []
    finally:
        worker_alive[0] = False
        reg.terminate_all_sync()
        assert closed_handles == [5555]


async def test_r2_p1_02_backend_replacement_preserves_survivor_pip_until_exit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Replacing session_backend while a survivor is CLOSING MUST NOT close the survivor's PiP prematurely."""
    monkeypatch.setattr(cb, "_platform", lambda: "win32")
    monkeypatch.delenv("CI", raising=False)

    worker_alive = [True]
    monkeypatch.setattr(iso_win32, "is_handle_alive", lambda _h: worker_alive[0])
    monkeypatch.setattr(iso_win32, "terminate_process_handle", lambda _h: False)
    monkeypatch.setattr(iso_win32, "close_handle", lambda _h: None)

    pips_old: list[_PipStub] = []
    old_backend = cb.ChildSessionBackend(
        bridge_factory=lambda *a, **k: FakeDriver(),
        probe_fn=_ready_status,
        pip_factory=lambda _d, cb_fn: (p := _PipStub(child_sid=2, on_disconnect=cb_fn), pips_old.append(p), p)[2],
        bootstrap_fn=lambda **_kw: _HandleStub(tmp_path, worker_handle=6666),
    )
    new_backend = cb.ChildSessionBackend(
        bridge_factory=lambda *a, **k: FakeDriver(),
        probe_fn=_ready_status,
    )
    cfg = ComputerConfig(isolation="auto", lease_dir=str(tmp_path / "leases"), session_idle_seconds=0.0)
    reg = ComputerRegistry(factory=_default_driver_factory, config=cfg, session_backend=old_backend)
    owner = Owner(("s-r2-p102", "session", ""), "session", 0.0)
    try:
        await reg.run(owner, lambda d: d.list_apps())
        reg.terminate_all_sync()
        assert len(reg._quota) == 1
        assert pips_old[0].closed == 0

        # Replace backend while survivor is still alive -> old PiP MUST stay alive!
        reg.configure(session_backend=new_backend)
        assert pips_old[0].closed == 0

        # Once survivor exits on active loop, finalization closes old PiP exactly once!
        reg._bind_loop()
        worker_alive[0] = False
        await asyncio.sleep(0.2)
        assert len(reg._quota) == 0
        assert pips_old[0].closed == 1
    finally:
        worker_alive[0] = False
        reg.terminate_all_sync()


async def test_r2_p1_03_off_loop_prep_cleanup_and_abort_async_cancellation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Slow PiP close during bootstrap failure / cancel MUST NOT stall event loop; abort_async propagates cancel."""
    monkeypatch.setattr(cb, "_platform", lambda: "win32")
    monkeypatch.delenv("CI", raising=False)

    # 1. Bootstrap failure with 180ms PiP close_sync MUST NOT stall a 15ms event-loop timer!
    pips_fail: list[_PipStub] = []
    backend1 = cb.ChildSessionBackend(
        bridge_factory=lambda *a, **k: FakeDriver(),
        probe_fn=_ready_status,
        pip_factory=lambda _d, cb_fn: (
            p := _PipStub(child_sid=2, on_disconnect=cb_fn, close_delay_s=0.18),
            pips_fail.append(p),
            p,
        )[2],
        bootstrap_fn=lambda **_kw: (_ for _ in ()).throw(OperationalFallbackError("unavailable", "boot boom")),
    )
    owner = Owner(("s-r2-p103", "session", ""), "session", 0.0)
    cfg = ComputerConfig(isolation="auto", lease_dir=str(tmp_path / "l1"), start_timeout=5.0)

    timer_elapsed = 0.0

    async def _probe() -> None:
        nonlocal timer_elapsed
        t0 = time.monotonic()
        await asyncio.sleep(0.015)
        timer_elapsed = time.monotonic() - t0

    prep_task = asyncio.create_task(backend1.prepare_target(owner, cfg))
    await asyncio.sleep(0.02)
    await _probe()
    res = await prep_task
    assert res.identity.resource_id == DEFAULT_LOCAL_RESOURCE_ID
    assert pips_fail[0].closed == 1
    assert timer_elapsed < 0.08, f"Bootstrap-failure cleanup stalled event loop: {timer_elapsed:.3f}s"

    # 2. PreparedTarget.abort_async() propagates caller CancelledError & subsequent await waits for completion!
    from icode_computer_use.sessions.backend import DesktopIdentity, PreparedTarget

    abort_started = threading.Event()
    abort_finished = threading.Event()

    def _slow_abort() -> None:
        abort_started.set()
        time.sleep(0.18)
        abort_finished.set()

    target = PreparedTarget(DesktopIdentity("child:session:2", "child", "w"), on_abort=_slow_abort)
    t_abort = asyncio.create_task(target.abort_async())
    await asyncio.to_thread(abort_started.wait, 2.0)
    t_abort.cancel()
    with pytest.raises(asyncio.CancelledError):
        await t_abort
    assert not abort_finished.is_set()
    # Second await MUST wait for the running off-loop abort thread instead of returning early!
    await target.abort_async()
    assert abort_finished.is_set()


async def test_r2_p1_04_shared_startup_deadline_bounds_bridge_start(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Remaining budget from start_timeout MUST bound driver.start() instead of resetting to a full timeout."""
    monkeypatch.setattr(cb, "_platform", lambda: "win32")
    monkeypatch.delenv("CI", raising=False)
    monkeypatch.setattr(iso_win32, "is_process_alive", lambda _pid: True)
    monkeypatch.setattr(iso_win32, "terminate_single_pid", lambda _pid: True)

    class _SlowBridge(FakeDriver):
        async def start(self, *, on_disconnect: Any = None) -> None:
            await asyncio.sleep(0.25)
            await super().start(on_disconnect=on_disconnect)

    backend = cb.ChildSessionBackend(
        bridge_factory=lambda *a, **k: _SlowBridge(),
        probe_fn=_ready_status,
        pip_factory=lambda _d, cb_fn: _PipStub(child_sid=2, on_disconnect=cb_fn, start_delay_s=0.12),
        bootstrap_fn=lambda **_kw: _HandleStub(tmp_path, auth_delay_s=0.08, auto_exit_on_stop=True),
    )
    cfg = ComputerConfig(
        isolation="child",
        lease_dir=str(tmp_path / "leases"),
        start_timeout=0.32,
        session_idle_seconds=0.0,
    )
    reg = ComputerRegistry(factory=_default_driver_factory, config=cfg, session_backend=backend)
    owner = Owner(("s-r2-p104", "session", ""), "session", 0.0)
    t0 = time.monotonic()
    try:
        with pytest.raises(ComputerError) as exc:
            await reg.run(owner, lambda d: d.list_apps())
        elapsed = time.monotonic() - t0
        assert exc.value.code == "timeout"
        assert elapsed < 0.55, f"Startup exceeded shared deadline budget: {elapsed:.3f}s"
    finally:
        reg.terminate_all_sync()


def test_r2_p1_05_tests_never_mutate_global_sys_platform_and_nonwin_path_is_safe() -> None:
    """Ensure global sys.platform is never mutated via monkeypatch so Linux CI never touches msvcrt/STARTUPINFO."""
    real_plat = sys.platform
    assert cb._platform() == real_plat
    assert pip_mod._platform() == real_plat
    assert launcher._platform() == real_plat
    assert worker_mod._platform() == real_plat
    for test_file in ("test_child_session_backend.py", "test_child_session_hardening.py"):
        tree = ast.parse((Path(__file__).parent / test_file).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == "setattr"
                and len(node.args) >= 2
                and isinstance(node.args[1], ast.Constant)
                and node.args[1].value == "platform"
            ):
                target = node.args[0]
                is_sys = (isinstance(target, ast.Name) and target.id == "sys") or (
                    isinstance(target, ast.Attribute) and target.attr == "sys"
                )
                assert not is_sys, f"{test_file} must not monkeypatch global sys.platform"


async def test_r2_p2_01_disconnect_during_driver_handoff_closes_worker_handle(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """PiP disconnect right before driver registration MUST NOT leak the pinned worker_handle."""
    monkeypatch.setattr(cb, "_platform", lambda: "win32")
    monkeypatch.delenv("CI", raising=False)

    closed_handles: list[int] = []
    monkeypatch.setattr(iso_win32, "is_handle_alive", lambda _h: False)
    monkeypatch.setattr(iso_win32, "close_handle", lambda h: closed_handles.append(h))

    pips: list[_PipStub] = []
    handles: list[_HandleStub] = []

    def _disconnecting_bridge(*_a: Any, **_k: Any) -> FakeDriver:
        # Simulate PiP disappearing right as bridge_factory finishes, before handoff lock!
        pips[0].simulate_disconnect()
        return FakeDriver()

    class _ClosingHandle(_HandleStub):
        def abort(self) -> None:
            super().abort()
            if self.worker_handle is not None:
                h, self.worker_handle = self.worker_handle, None
                iso_win32.close_handle(h)

    backend = cb.ChildSessionBackend(
        bridge_factory=_disconnecting_bridge,
        probe_fn=_ready_status,
        pip_factory=lambda _d, cb_fn: (p := _PipStub(child_sid=2, on_disconnect=cb_fn), pips.append(p), p)[2],
        bootstrap_fn=lambda **_kw: (h := _ClosingHandle(tmp_path, worker_handle=7771), handles.append(h), h)[2],
    )
    owner = Owner(("s-r2-p201", "session", ""), "session", 0.0)
    cfg = ComputerConfig(isolation="child", lease_dir=str(tmp_path / "leases"))
    reg = ComputerRegistry(factory=_default_driver_factory, config=cfg, session_backend=backend)
    try:
        with pytest.raises(ComputerError) as exc:
            await reg.run(owner, lambda d: d.list_apps())
        assert exc.value.code == "unavailable"
        assert handles[0].aborted == 1
        assert closed_handles == [7771]
    finally:
        reg.terminate_all_sync()


def test_r2_p2_02_prep_lock_works_across_consecutive_asyncio_run_loops(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Reusing one ChildSessionBackend across consecutive asyncio.run() loops MUST NOT fail on bound Lock."""
    monkeypatch.setattr(cb, "_platform", lambda: "win32")
    monkeypatch.delenv("CI", raising=False)

    backend = cb.ChildSessionBackend(
        bridge_factory=lambda *a, **k: FakeDriver(),
        probe_fn=_ready_status,
        pip_factory=lambda _d, cb_fn: _PipStub(child_sid=2, on_disconnect=cb_fn, start_delay_s=0.02),
        bootstrap_fn=lambda **_kw: _HandleStub(tmp_path),
    )
    cfg = ComputerConfig(isolation="auto", lease_dir=str(tmp_path / "leases"))
    o1 = Owner(("s-loop1", "session", ""), "session", 0.0)
    o2 = Owner(("s-loop2", "session", ""), "session", 0.0)

    async def _run_pair() -> None:
        t1, t2 = await asyncio.gather(backend.prepare_target(o1, cfg), backend.prepare_target(o2, cfg))
        await t1.abort_async()
        await t2.abort_async()

    asyncio.run(_run_pair())
    asyncio.run(_run_pair())
    backend.close_sync()


async def test_r2_p2_03_internal_type_error_is_never_retried(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Internal TypeError inside prepare_target or bootstrap_fn MUST NOT trigger duplicate invocations."""
    monkeypatch.setattr(cb, "_platform", lambda: "win32")
    monkeypatch.delenv("CI", raising=False)

    boot_calls = 0

    def _bad_boot(*, child_session_id: int, resource_id: str, config: Any, timeout_s: float, cancel_event: Any) -> Any:
        del child_session_id, resource_id, config, timeout_s, cancel_event
        nonlocal boot_calls
        boot_calls += 1
        raise TypeError("internal bug inside bootstrap")

    backend = cb.ChildSessionBackend(
        bridge_factory=lambda *a, **k: FakeDriver(),
        probe_fn=_ready_status,
        pip_factory=lambda _d, cb_fn: _PipStub(child_sid=2, on_disconnect=cb_fn),
        bootstrap_fn=_bad_boot,
    )
    owner = Owner(("s-r2-p203", "session", ""), "session", 0.0)
    cfg = ComputerConfig(isolation="auto", lease_dir=str(tmp_path / "leases"))
    with pytest.raises(ComputerError):
        await backend.prepare_target(owner, cfg)
    assert boot_calls == 1


async def test_r2_p2_04_disconnect_callback_fires_at_most_once(tmp_path: Path) -> None:
    """Simultaneous PiP, bridge, and control-channel disconnects MUST invoke on_disconnect at most once."""
    bridge = FakeDriver()
    ctrl = _CtrlStub()
    callbacks = 0

    def _on_disc() -> None:
        nonlocal callbacks
        callbacks += 1

    drv = cb.ChildSessionDriver(
        bridge,
        ctrl_conn=ctrl,  # type: ignore[arg-type]
        worker_pid=1234,
        worker_handle=8888,
        scratch_dir=tmp_path / "sc-p204",
        close_timeout=1.0,
        release_pip=lambda: None,
        is_handle_alive=lambda _h: True,
        terminate_handle=lambda _h: True,
        close_handle=lambda _h: None,
    )
    await drv.start(on_disconnect=_on_disc)
    drv.notify_pip_disconnected()
    assert bridge._on_disconnect is not None
    bridge._on_disconnect()
    ctrl.push(None)
    await asyncio.sleep(0.1)
    assert callbacks == 1
    drv.finalize_exit()


async def test_r2_p2_05_fallback_owners_map_stays_bounded(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Non-caller-visible invocation fallbacks MUST remain bounded to <= 512 FIFO entries."""
    monkeypatch.setattr(cb, "_platform", lambda: "win32")
    monkeypatch.delenv("CI", raising=False)

    backend = cb.ChildSessionBackend(
        bridge_factory=lambda *a, **k: FakeDriver(),
        probe_fn=_ready_status,
        pip_factory=lambda _d, cb_fn: _PipStub(
            child_sid=2, on_disconnect=cb_fn, fail_exc=OperationalFallbackError("unavailable", "down")
        ),
    )
    cfg = ComputerConfig(isolation="auto", lease_dir=str(tmp_path / "leases"))
    for i in range(525):
        owner = Owner((f"s-{i}", "sub_agent", f"inv-{i}"), "invocation", 0.0)
        await backend.prepare_target(owner, cfg)
    assert len(backend._fallback_owners) <= 512
    assert backend.fallback_reason(("s-0", "sub_agent", "inv-0")) == ""
    assert backend.fallback_reason(("s-524", "sub_agent", "inv-524")) == "down"


# ---------------------------------------------------------------------------
# Round 3 P0-01, P1-01..P1-05, P2-01..P2-03 Regressions
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("mode", "expected_code"),
    [
        ("scheduler_access_denied_code5", "permission_denied"),
        ("scheduler_access_denied_hr", "permission_denied"),
        ("bootstrap_ready_timeout", "timeout"),
        ("outer_bootstrap_timeout", "timeout"),
    ],
)
async def test_r3_p0_01_ambiguous_bootstrap_and_scheduler_access_denied_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str, expected_code: str
) -> None:
    """Scheduler access denied, bootstrap_ready timeout, and outer bootstrap timeout MUST NOT fall back to local."""
    monkeypatch.setattr(cb, "_platform", lambda: "win32")
    monkeypatch.setattr(launcher, "_platform", lambda: "win32")
    monkeypatch.delenv("CI", raising=False)

    local_calls = 0

    def _forbidden_local(*_a: Any, **_k: Any) -> Any:
        nonlocal local_calls
        local_calls += 1
        return FakeDriver()

    monkeypatch.setattr("icode_computer_use.helper.create_helper_driver", _forbidden_local)
    monkeypatch.setattr(launcher, "current_session_id", lambda: 1)
    monkeypatch.setattr(launcher, "current_user_sid", lambda: "S-1-5-21-OWNER")
    monkeypatch.setattr(launcher, "_open_worker_handle", lambda _pid: 12345)
    monkeypatch.setattr(launcher._win, "close_handle", lambda _h: None)

    class _StubServerPipe:
        closed = False

        def read_line(self, *, max_bytes: int, timeout_ms: int | None = None) -> bytes | None:
            del max_bytes, timeout_ms
            raise TimeoutError("waiting for bootstrap_ready")

        def close(self) -> None:
            self.closed = True

    if mode == "scheduler_access_denied_code5":
        monkeypatch.setattr(launcher, "create_server_pipe", lambda _pid: _StubServerPipe())
        monkeypatch.setattr(
            launcher.subprocess,
            "run",
            lambda *_a, **_k: subprocess.CompletedProcess(
                args=[], returncode=5, stdout="", stderr="TASK_ACCESS_DENIED: Access is denied."
            ),
        )
        boot_fn: Any = launcher.bootstrap_inert_worker
    elif mode == "scheduler_access_denied_hr":
        monkeypatch.setattr(launcher, "create_server_pipe", lambda _pid: _StubServerPipe())
        monkeypatch.setattr(
            launcher.subprocess,
            "run",
            lambda *_a, **_k: subprocess.CompletedProcess(
                args=[], returncode=1, stdout="", stderr="Exception HRESULT: 0x80070005 (E_ACCESSDENIED)"
            ),
        )
        boot_fn = launcher.bootstrap_inert_worker
    elif mode == "bootstrap_ready_timeout":
        monkeypatch.setattr(launcher, "create_server_pipe", lambda _pid: _StubServerPipe())
        monkeypatch.setattr(launcher, "_launch_via_task_scheduler", lambda **_k: None)
        monkeypatch.setattr(launcher, "accept_pipe_client", lambda _srv, **_k: None)
        monkeypatch.setattr(launcher, "server_verify_handshake", lambda *_a, **_k: (4321, 2))
        boot_fn = launcher.bootstrap_inert_worker
    else:
        # Outer bootstrap wait_for expires while bootstrap_fn hangs -> MUST fail closed (NOT OperationalFallbackError)!
        def _slow_boot(**_k: Any) -> Any:
            time.sleep(1.5)
            return _HandleStub(tmp_path)

        boot_fn = _slow_boot

    backend = cb.ChildSessionBackend(
        bridge_factory=lambda *a, **k: FakeDriver(),
        probe_fn=_ready_status,
        pip_factory=lambda _d, cb_fn: _PipStub(child_sid=2, on_disconnect=cb_fn),
        bootstrap_fn=boot_fn,
    )
    cfg = ComputerConfig(isolation="auto", lease_dir=str(tmp_path / "leases"), start_timeout=0.4)
    reg = ComputerRegistry(factory=_default_driver_factory, config=cfg, session_backend=backend)
    owner = Owner((f"s-r3-p001-{mode}", "session", ""), "session", 0.0)
    try:
        with pytest.raises(ComputerError) as exc:
            await reg.run(owner, lambda d: d.list_apps())
        assert exc.value.code == expected_code
        assert local_calls == 0
        assert backend.fallback_reason(owner.key) == ""
    finally:
        reg.terminate_all_sync()


@pytest.mark.skipif(sys.platform != "win32", reason="Real Win32 Named Pipe accept_pipe_client timeout contract")
async def test_r3_p0_01_real_win32_pipe_accept_timeout_after_consumed_bootstrap_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Real Win32 create_server_pipe + accept_pipe_client timeout with unlinked bootstrap.json fails closed."""
    monkeypatch.delenv("CI", raising=False)
    local_calls = 0

    def _forbidden_local(*_a: Any, **_k: Any) -> Any:
        nonlocal local_calls
        local_calls += 1
        return FakeDriver()

    monkeypatch.setattr("icode_computer_use.helper.create_helper_driver", _forbidden_local)

    def _consume_bootstrap_and_never_connect(*, arguments: str, **_k: Any) -> None:
        marker = "--bootstrap "
        idx = arguments.index(marker) + len(marker)
        boot_path = Path(arguments[idx:].strip().strip('"'))
        worker_mod._read_and_unlink_bootstrap(boot_path)

    monkeypatch.setattr(launcher, "_launch_via_task_scheduler", _consume_bootstrap_and_never_connect)
    backend = cb.ChildSessionBackend(
        bridge_factory=lambda *a, **k: FakeDriver(),
        probe_fn=_ready_status,
        pip_factory=lambda _d, cb_fn: _PipStub(child_sid=2, on_disconnect=cb_fn),
        bootstrap_fn=launcher.bootstrap_inert_worker,
    )
    cfg = ComputerConfig(isolation="auto", lease_dir=str(tmp_path / "leases"), start_timeout=0.7)
    reg = ComputerRegistry(factory=_default_driver_factory, config=cfg, session_backend=backend)
    owner = Owner(("s-r3-real-pipe-to", "session", ""), "session", 0.0)
    try:
        with pytest.raises(ComputerError) as exc:
            await reg.run(owner, lambda d: d.list_apps())
        assert exc.value.code in {"permission_denied", "timeout"}
        assert local_calls == 0
        assert backend.fallback_reason(owner.key) == ""
    finally:
        reg.terminate_all_sync()


@pytest.mark.parametrize("trigger", ["caller_cancel", "startup_timeout", "backend_replacement", "terminate_all_sync"])
async def test_r3_p1_01_worker_ownership_protected_during_authorize_start(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, trigger: str
) -> None:
    """Worker activation during authorize_start() MUST stay registry-owned across cancel, timeout, swap, and kill."""
    monkeypatch.setattr(cb, "_platform", lambda: "win32")
    monkeypatch.delenv("CI", raising=False)

    worker_alive = [True]
    term_calls: list[int] = []
    closed_handles: list[int] = []
    monkeypatch.setattr(iso_win32, "is_handle_alive", lambda _h: worker_alive[0])
    monkeypatch.setattr(iso_win32, "terminate_process_handle", lambda h: term_calls.append(h) or False)
    monkeypatch.setattr(iso_win32, "close_handle", lambda h: closed_handles.append(h))

    auth_entered = threading.Event()
    auth_release = threading.Event()
    pips: list[_PipStub] = []

    class _BlockedAuthHandle(_HandleStub):
        def authorize_start(self, *, timeout_s: float = 10.0, abort_on_error: bool = True) -> None:
            del timeout_s, abort_on_error
            auth_entered.set()
            auth_release.wait(timeout=5.0)
            self.authorized += 1

    old_backend = cb.ChildSessionBackend(
        bridge_factory=lambda *a, **k: FakeDriver(),
        probe_fn=_ready_status,
        pip_factory=lambda _d, cb_fn: (p := _PipStub(child_sid=2, on_disconnect=cb_fn), pips.append(p), p)[2],
        bootstrap_fn=lambda **_kw: _BlockedAuthHandle(tmp_path, worker_handle=4444),
    )
    start_to = 0.28 if trigger == "startup_timeout" else 5.0
    cfg = ComputerConfig(
        isolation="auto", lease_dir=str(tmp_path / "leases"), close_timeout=0.3, start_timeout=start_to
    )
    reg = ComputerRegistry(factory=_default_driver_factory, config=cfg, session_backend=old_backend)
    owner = Owner((f"s-r3-p101-{trigger}", "session", ""), "session", 0.0)

    try:
        run_task = asyncio.create_task(reg.run(owner, lambda d: d.list_apps()))
        await asyncio.to_thread(auth_entered.wait, 3.0)
        assert auth_entered.is_set()

        if trigger == "caller_cancel":
            run_task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await run_task
        elif trigger == "startup_timeout":
            with pytest.raises(ComputerError) as exc:
                await run_task
            assert exc.value.code == "timeout"
        elif trigger == "backend_replacement":
            new_backend = cb.ChildSessionBackend(bridge_factory=lambda *a, **k: FakeDriver(), probe_fn=_ready_status)
            reg.configure(session_backend=new_backend)
            assert pips[0].closed == 0  # Old PiP MUST NOT be closed while authorization is in flight!
            auth_release.set()
            with pytest.raises(ComputerError) as exc:
                await run_task
            assert exc.value.code in {"not_found", "unavailable"}
        else:  # terminate_all_sync
            reg.terminate_all_sync()
            assert len(reg._quota) == 1
            assert len(term_calls) >= 1
            assert closed_handles == []
            assert pips[0].closed == 0
            auth_release.set()
            with pytest.raises((ComputerError, asyncio.CancelledError)):
                await run_task

        auth_release.set()
        await asyncio.sleep(0.1)
        # In ALL four triggers, survivor MUST stay tracked with lease held, handle open, and PiP alive!
        assert len(reg._quota) == 1
        inst = next(iter(reg._quota))
        assert inst.state == "CLOSING"
        assert closed_handles == []
        assert pips[0].closed == 0
        domain = reg._domains.get("child:session:2")
        assert domain.lease is not None and domain.lease.held is True

        # Subsequent terminate_all_sync() MUST retry termination on the tracked survivor!
        if inst.close_task is not None:
            with pytest.raises(BaseException) if False else __import__("contextlib").suppress(BaseException):
                await asyncio.shield(inst.close_task)
        before_retry = len(term_calls)
        reg.terminate_all_sync()
        assert len(term_calls) > before_retry
        assert closed_handles == []
    finally:
        auth_release.set()
        worker_alive[0] = False
        reg.terminate_all_sync()
        assert closed_handles == [4444]
        assert pips[0].closed == 1


def test_r3_p1_02_finalized_driver_never_reverts_to_pid_termination(tmp_path: Path) -> None:
    """Once a handle-backed driver is finalized, late terminate_sync() MUST be a no-op and never call kill_pid()."""
    handle_terms: list[int] = []
    handle_closes: list[int] = []
    pid_kills: list[int] = []
    alive = [True]

    drv = cb.ChildSessionDriver(
        FakeDriver(),
        ctrl_conn=_CtrlStub(),  # type: ignore[arg-type]
        worker_pid=54321,
        worker_handle=12345,
        scratch_dir=tmp_path / "sc-r3-p102",
        close_timeout=0.5,
        release_pip=lambda: None,
        is_handle_alive=lambda _h: alive[0],
        terminate_handle=lambda h: (handle_terms.append(h), alive.__setitem__(0, False), True)[2],
        close_handle=lambda h: handle_closes.append(h),
        is_pid_alive=lambda _pid: True,  # Simulated PID reuse by unrelated live process!
        kill_pid=lambda pid: pid_kills.append(pid) or True,
    )
    drv.terminate_sync()
    drv.finalize_exit()
    assert handle_terms == [12345]
    assert handle_closes == [12345]
    assert drv.is_open is False

    # Simulated late/cancelled close invoking terminate_sync() after finalization MUST NOT kill reused PID 54321!
    drv.terminate_sync()
    assert pid_kills == []
    assert handle_terms == [12345]


def test_r3_p1_03_event_loop_shutdown_does_not_orphan_pip_generation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Cancellation + asyncio.run() event-loop shutdown during _ensure_pip_sync MUST still close the PiP."""
    monkeypatch.setattr(cb, "_platform", lambda: "win32")
    monkeypatch.delenv("CI", raising=False)

    entered = threading.Event()
    pips: list[_PipStub] = []

    class _LateReturningPip(_PipStub):
        def start_sync(self, *, timeout_s: float = 20.0, cancel_event: threading.Event | None = None) -> int:
            del timeout_s, cancel_event
            entered.set()
            # Deliberately ignore cancel_event and return AFTER asyncio.run() cancels the task!
            time.sleep(0.15)
            self._alive = True
            return self._sid

    backend = cb.ChildSessionBackend(
        bridge_factory=lambda *a, **k: FakeDriver(),
        probe_fn=_ready_status,
        pip_factory=lambda _d, cb_fn: (p := _LateReturningPip(child_sid=2, on_disconnect=cb_fn), pips.append(p), p)[2],
        bootstrap_fn=lambda **_kw: _HandleStub(tmp_path),
    )
    cfg = ComputerConfig(isolation="auto", lease_dir=str(tmp_path / "leases"), start_timeout=5.0)
    owner = Owner(("s-r3-p103", "session", ""), "session", 0.0)

    async def _run_and_exit_loop() -> None:
        task = asyncio.create_task(backend.prepare_target(owner, cfg))
        await asyncio.to_thread(entered.wait, 2.0)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(_run_and_exit_loop())
    # Event loop is now shut down; worker thread must have cleaned up its own abandoned PiP generation!
    assert len(pips) == 1
    assert pips[0].closed == 1
    assert backend._pip is None and backend._pip_refs == 0


async def test_r3_p1_04_startup_deadline_bounds_idle_reclamation(tmp_path: Path) -> None:
    """ensure_singleton() MUST bound idle reclamation by remaining start_timeout without killing Owner A's close."""
    created_drivers: list[FakeDriver] = []

    def _factory(_o: Owner, _c: ComputerConfig) -> FakeDriver:
        d = FakeDriver(close_delay=0.30 if not created_drivers else 0.0)
        created_drivers.append(d)
        return d

    cfg = ComputerConfig(lease_dir=str(tmp_path / "leases"), start_timeout=0.08, session_idle_seconds=0.0)
    reg = ComputerRegistry(factory=_factory, config=cfg)
    owner_a = Owner(("sA-r3-p104", "session", ""), "session", 0.0)
    owner_b = Owner(("sB-r3-p104", "sub_agent", "inv-b"), "invocation", 0.0)
    try:
        # Owner A becomes idle.
        await reg.run(owner_a, lambda d: d.list_apps())
        assert len(created_drivers) == 1

        # Owner B must time out around 80ms WITHOUT constructing a second driver!
        t0 = time.monotonic()
        with pytest.raises(ComputerError) as exc:
            await reg.run(owner_b, lambda d: d.list_apps())
        elapsed = time.monotonic() - t0
        assert exc.value.code == "timeout"
        assert elapsed < 0.22, f"Idle reclamation ignored start_timeout: {elapsed:.3f}s"
        assert len(created_drivers) == 1

        # Owner A's shielded close task finishes cleanly in the background!
        await asyncio.sleep(0.35)
        assert len(reg._quota) == 0
    finally:
        reg.terminate_all_sync()


async def test_r3_p1_05_readiness_probe_and_failed_admission_finalization_run_off_loop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Slow readiness probe AND slow PiP finalization on failed admission MUST NOT stall event-loop timers."""
    monkeypatch.setattr(cb, "_platform", lambda: "win32")
    monkeypatch.delenv("CI", raising=False)

    # 1. Slow 180ms readiness probe runs off-loop.
    def _slow_probe() -> iso.IsolationStatus:
        time.sleep(0.18)
        return _ready_status()

    backend1 = cb.ChildSessionBackend(
        bridge_factory=lambda *a, **k: FakeDriver(),
        probe_fn=_slow_probe,
        pip_factory=lambda _d, cb_fn: _PipStub(child_sid=2, on_disconnect=cb_fn),
        bootstrap_fn=lambda **_kw: _HandleStub(tmp_path),
    )
    owner = Owner(("s-r3-p105-probe", "session", ""), "session", 0.0)
    cfg = ComputerConfig(isolation="auto", lease_dir=str(tmp_path / "l1"), start_timeout=5.0)
    t_prep = asyncio.create_task(backend1.prepare_target(owner, cfg))
    await asyncio.sleep(0.02)
    t0 = time.monotonic()
    await asyncio.sleep(0.015)
    probe_timer = time.monotonic() - t0
    prepared = await t_prep
    await prepared.abort_async()
    assert probe_timer < 0.08, f"Slow readiness probe stalled event loop: {probe_timer:.3f}s"

    # 2. Failed admission with already-closed driver whose finalize_exit() takes 180ms runs off-loop!
    close_thread_ids: list[int] = []

    class _SlowCloseDriver(FakeDriver):
        def finalize_exit(self) -> None:
            close_thread_ids.append(threading.get_ident())
            time.sleep(0.18)

        async def start(self, *, on_disconnect: Any = None) -> None:
            del on_disconnect
            self._open = False
            raise ComputerError("unavailable", "bridge start failed cleanly")

    main_tid = threading.get_ident()
    reg = ComputerRegistry(
        factory=lambda _o, _c: _SlowCloseDriver(),
        config=ComputerConfig(lease_dir=str(tmp_path / "l2"), start_timeout=5.0),
    )
    owner2 = Owner(("s-r3-p105-fin", "session", ""), "session", 0.0)
    try:
        t_run = asyncio.create_task(reg.run(owner2, lambda d: d.list_apps()))
        await asyncio.sleep(0.02)
        t1 = time.monotonic()
        await asyncio.sleep(0.015)
        fin_timer = time.monotonic() - t1
        with pytest.raises(ComputerError):
            await t_run
        assert fin_timer < 0.08, f"Failed-admission finalization stalled event loop: {fin_timer:.3f}s"
        assert close_thread_ids and close_thread_ids[0] != main_tid
    finally:
        reg.terminate_all_sync()


async def test_r3_p2_01_02_03_disconnect_error_active_prep_invalidation_and_positional_only_kwarg(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify R3 P2-01 (no re-schedule on callback RuntimeError), P2-02 (no LRU eviction), P2-03 (positional-only)."""
    from icode_computer_use.sessions.backend import accepts_kwarg

    # P2-03: Positional-only parameter MUST NOT be classified as keyword-acceptable!
    def _pos_only(owner: Any, config: Any, deadline: Any = None, /) -> None:
        del owner, config, deadline

    def _kw_ok(owner: Any, config: Any, *, deadline: Any = None) -> None:
        del owner, config, deadline

    assert accepts_kwarg(_pos_only, "deadline") is False
    assert accepts_kwarg(_kw_ok, "deadline") is True

    # P2-01: Disconnect callback raising RuntimeError MUST NOT be scheduled a second time!
    calls = 0

    def _raising_cb() -> None:
        nonlocal calls
        calls += 1
        raise RuntimeError("boom in disconnect callback")

    drv = cb.ChildSessionDriver(
        FakeDriver(),
        ctrl_conn=_CtrlStub(),  # type: ignore[arg-type]
        worker_pid=1010,
        worker_handle=2020,
        scratch_dir=tmp_path / "sc-r3-p201",
        close_timeout=0.5,
        release_pip=lambda: None,
        is_handle_alive=lambda _h: False,
        close_handle=lambda _h: None,
    )
    await drv.start(on_disconnect=_raising_cb)
    with pytest.raises(RuntimeError, match="boom in disconnect callback"):
        drv._fire_disconnect_once()
    await asyncio.sleep(0.05)
    assert calls == 1
    drv.finalize_exit()

    # P2-02: 600 unrelated explicit closes MUST NOT evict invalidation of an active preparation!
    monkeypatch.setattr(cb, "_platform", lambda: "win32")
    monkeypatch.delenv("CI", raising=False)
    entered = threading.Event()
    release = threading.Event()
    backend = cb.ChildSessionBackend(
        bridge_factory=lambda *a, **k: FakeDriver(),
        probe_fn=_ready_status,
        pip_factory=lambda _d, cb_fn: _PipStub(
            child_sid=2,
            on_disconnect=cb_fn,
            started_ev=entered,
            start_gate=release,
            fail_exc=OperationalFallbackError("unavailable", "delayed fail"),
        ),
    )
    owner_b = Owner(("sB-r3-p202", "session", ""), "session", 0.0)
    cfg = ComputerConfig(isolation="auto", lease_dir=str(tmp_path / "l-p202"), start_timeout=5.0)
    task = asyncio.create_task(backend.prepare_target(owner_b, cfg))
    await asyncio.to_thread(entered.wait, 3.0)
    backend.on_explicit_close(owner_b.key)
    for i in range(600):
        backend.on_explicit_close((f"unrelated-{i}", "session", ""))
    release.set()
    await task
    assert backend.fallback_reason(owner_b.key) == ""


# ---------------------------------------------------------------------------
# Round 4 P0-01..P0-02 & P1-01..P1-05 Regressions
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("case", "expected_code"),
    [
        ("timeout_after_runex_ok", "timeout"),
        ("timeout_with_access_denied", "permission_denied"),
        ("nonzero_after_runex_ok", "unavailable"),
        ("post_runex_accept_timeout_bootstrap_present", "timeout"),
    ],
)
async def test_r4_p0_01_02_ambiguous_scheduler_and_post_runex_accept_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, case: str, expected_code: str
) -> None:
    """Ambiguous scheduler timeout, nonzero after RUNEX_OK, and post-RUNEX accept timeout NEVER fall back."""
    monkeypatch.setattr(cb, "_platform", lambda: "win32")
    monkeypatch.setattr(launcher, "_platform", lambda: "win32")
    monkeypatch.delenv("CI", raising=False)

    local_calls = 0

    def _forbidden_local(*_a: Any, **_k: Any) -> Any:
        nonlocal local_calls
        local_calls += 1
        return FakeDriver()

    class _PipeStub:
        closed = False

        def close(self) -> None:
            self.closed = True

    monkeypatch.setattr("icode_computer_use.helper.create_helper_driver", _forbidden_local)
    monkeypatch.setattr(launcher, "current_session_id", lambda: 1)
    monkeypatch.setattr(launcher, "current_user_sid", lambda: "S-1-5-21-OWNER")
    monkeypatch.setattr(launcher, "create_server_pipe", lambda _pid: _PipeStub())
    monkeypatch.setattr(launcher, "_delete_scheduled_task_best_effort", lambda _n, **_k: True)

    if case == "timeout_after_runex_ok":

        def _run_to(*_a: Any, **_k: Any) -> Any:
            raise subprocess.TimeoutExpired(cmd=["powershell.exe"], timeout=1.0, output="RUNEX_OK:{guid}\n", stderr="")

        monkeypatch.setattr(launcher.subprocess, "run", _run_to)
    elif case == "timeout_with_access_denied":

        def _run_denied(*_a: Any, **_k: Any) -> Any:
            raise subprocess.TimeoutExpired(
                cmd=["powershell.exe"], timeout=1.0, output="", stderr="TASK_ACCESS_DENIED: Access is denied."
            )

        monkeypatch.setattr(launcher.subprocess, "run", _run_denied)
    elif case == "nonzero_after_runex_ok":
        monkeypatch.setattr(
            launcher.subprocess,
            "run",
            lambda *_a, **_k: subprocess.CompletedProcess(
                args=[], returncode=1, stdout="RUNEX_OK:{guid}\n", stderr="cleanup failed"
            ),
        )
    else:
        # RUNEX_OK succeeded, bootstrap.json STILL exists (e.g. sharing violation), accept times out -> fail closed!
        monkeypatch.setattr(
            launcher.subprocess,
            "run",
            lambda *_a, **_k: subprocess.CompletedProcess(args=[], returncode=0, stdout="RUNEX_OK:{guid}\n", stderr=""),
        )
        monkeypatch.setattr(
            launcher,
            "accept_pipe_client",
            lambda _srv, **_k: (_ for _ in ()).throw(ComputerError("timeout", "accept timed out")),
        )

    backend = cb.ChildSessionBackend(
        bridge_factory=lambda *a, **k: FakeDriver(),
        probe_fn=_ready_status,
        pip_factory=lambda _d, cb_fn: _PipStub(child_sid=2, on_disconnect=cb_fn),
        bootstrap_fn=launcher.bootstrap_inert_worker,
    )
    cfg = ComputerConfig(isolation="auto", lease_dir=str(tmp_path / "leases"), start_timeout=2.0)
    reg = ComputerRegistry(factory=_default_driver_factory, config=cfg, session_backend=backend)
    owner = Owner((f"s-r4-p0-{case}", "session", ""), "session", 0.0)
    try:
        with pytest.raises(ComputerError) as exc:
            await reg.run(owner, lambda d: d.list_apps())
        assert exc.value.code == expected_code
        assert local_calls == 0
        assert backend.fallback_reason(owner.key) == ""
    finally:
        reg.terminate_all_sync()


def test_r4_p0_02_worker_bootstrap_atomic_claim_removes_original_before_read(tmp_path: Path) -> None:
    """_read_and_unlink_bootstrap atomically claims (renames) bootstrap.json before opening/reading."""
    boot = tmp_path / "bootstrap.json"
    boot.write_text(json.dumps({"version": 1, "expires_at": time.time() + 60.0}), encoding="utf-8")
    data = worker_mod._read_and_unlink_bootstrap(boot)
    assert data["version"] == 1
    assert not boot.exists()
    assert not (tmp_path / "bootstrap.json.claimed").exists()


async def test_r4_p1_01_late_authorize_never_restarts_finalized_driver(tmp_path: Path) -> None:
    """If a driver closes/finalizes while authorize_start() is in flight, start() MUST NOT start bridge/monitor."""
    auth_entered = threading.Event()
    auth_release = threading.Event()
    bridge_started = 0

    class _SpyBridge(FakeDriver):
        async def start(self, *, on_disconnect: Any = None) -> None:
            nonlocal bridge_started
            bridge_started += 1
            await super().start(on_disconnect=on_disconnect)

    def _blocking_auth(_timeout: float) -> None:
        auth_entered.set()
        auth_release.wait(timeout=5.0)

    drv = cb.ChildSessionDriver(
        _SpyBridge(),
        ctrl_conn=_CtrlStub(),  # type: ignore[arg-type]
        worker_pid=1111,
        worker_handle=2222,
        scratch_dir=tmp_path / "sc-r4-p101",
        close_timeout=0.5,
        release_pip=lambda: None,
        authorize_start=_blocking_auth,
        is_pip_valid=lambda: True,
        is_handle_alive=lambda _h: False,
        close_handle=lambda _h: None,
    )
    start_task = asyncio.create_task(drv.start())
    await asyncio.to_thread(auth_entered.wait, 2.0)
    # Explicitly close and finalize the driver while authorize_start() is still completing!
    await drv.close()
    drv.finalize_exit()
    auth_release.set()

    with pytest.raises(ComputerError) as exc:
        await start_task
    assert exc.value.code == "not_found"
    assert bridge_started == 0
    assert drv._monitor is None


def test_r4_p1_02_result_claim_publishes_ownership_and_result_atomically() -> None:
    """_ResultClaim must never report claimed without returning the published object."""
    from icode_computer_use.sessions.backend import _NO_RESULT, _ResultClaim

    c1: _ResultClaim[str] = _ResultClaim()
    assert c1.try_publish("payload") is True
    abandoned, val = c1.abandon_or_take()
    assert abandoned is False and val == "payload"
    # Second take must not double-return the payload!
    abandoned2, val2 = c1.abandon_or_take()
    assert abandoned2 is False and val2 is _NO_RESULT

    c2: _ResultClaim[str] = _ResultClaim()
    abandoned3, val3 = c2.abandon_or_take()
    assert abandoned3 is True and val3 is _NO_RESULT
    assert c2.try_publish("late") is False


async def test_r4_p1_03_shared_deadline_bounds_finish_post_lease_and_abort(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Shared startup deadline MUST bound finish(other), recheck post-lease before factory, and bound abort_async."""
    # 1. Slow lease.acquire() exceeding start_timeout MUST NOT invoke factory!
    from icode_computer_use.lease import DesktopLease

    orig_acquire = DesktopLease.acquire
    factory_calls = 0

    def _slow_acquire(self: DesktopLease, owner: str) -> None:
        time.sleep(0.12)
        orig_acquire(self, owner)

    def _counting_factory(_o: Owner, _c: ComputerConfig) -> FakeDriver:
        nonlocal factory_calls
        factory_calls += 1
        return FakeDriver()

    monkeypatch.setattr(DesktopLease, "acquire", _slow_acquire)
    reg1 = ComputerRegistry(
        factory=_counting_factory,
        config=ComputerConfig(lease_dir=str(tmp_path / "l1"), start_timeout=0.05),
    )
    try:
        with pytest.raises(ComputerError) as exc1:
            await reg1.run(Owner(("s-r4-lease", "session", ""), "session", 0.0), lambda d: d.list_apps())
        assert exc1.value.code == "timeout"
        assert factory_calls == 0
    finally:
        monkeypatch.setattr(DesktopLease, "acquire", orig_acquire)
        reg1.terminate_all_sync()

    # 2. Idle reclamation timeout followed by slow 200ms prepared.abort() MUST return near budget while abort finishes!
    monkeypatch.setattr(cb, "_platform", lambda: "win32")
    monkeypatch.delenv("CI", raising=False)
    monkeypatch.setattr(iso_win32, "is_process_alive", lambda _pid: True)
    monkeypatch.setattr(iso_win32, "terminate_single_pid", lambda _pid: True)

    abort_done = threading.Event()

    class _SlowAbortHandle(_HandleStub):
        def abort(self) -> None:
            time.sleep(0.20)
            super().abort()
            abort_done.set()

    pips: list[_PipStub] = []
    backend = cb.ChildSessionBackend(
        bridge_factory=lambda *a, **k: FakeDriver(close_delay=0.25),
        probe_fn=_ready_status,
        pip_factory=lambda _d, cb_fn: (p := _PipStub(child_sid=2, on_disconnect=cb_fn), pips.append(p), p)[2],
        bootstrap_fn=lambda **_kw: _SlowAbortHandle(tmp_path, auto_exit_on_stop=True),
    )
    reg2 = ComputerRegistry(
        factory=_default_driver_factory,
        config=ComputerConfig(isolation="auto", lease_dir=str(tmp_path / "l2"), start_timeout=2.0),
        session_backend=backend,
    )
    owner_a = Owner(("sA-r4-p103", "session", ""), "session", 0.0)
    owner_b = Owner(("sB-r4-p103", "sub_agent", "inv-b"), "invocation", 0.0)
    try:
        await reg2.run(owner_a, lambda d: d.list_apps())
        # Tighten start_timeout on Owner B without bumping config version (mutate base timeout directly for test).
        reg2.config = ComputerConfig(isolation="auto", lease_dir=str(tmp_path / "l2"), start_timeout=0.08)
        t0 = time.monotonic()
        with pytest.raises(ComputerError) as exc2:
            await reg2.run(owner_b, lambda d: d.list_apps())
        elapsed = time.monotonic() - t0
        assert exc2.value.code == "timeout"
        assert elapsed < 0.22, f"Prepared abort stalled past expired deadline: {elapsed:.3f}s"
        # Background abort task still completes cleanly!
        await asyncio.to_thread(abort_done.wait, 2.0)
        assert abort_done.is_set()
    finally:
        reg2.terminate_all_sync()


async def test_r4_p1_04_wts_liveness_checks_run_off_loop_without_holding_state_lock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """120ms WTS is_alive check MUST NEVER run on event loop thread or while holding backend._state_lock."""
    monkeypatch.setattr(cb, "_platform", lambda: "win32")
    monkeypatch.delenv("CI", raising=False)
    monkeypatch.setattr(iso_win32, "is_process_alive", lambda _pid: True)
    monkeypatch.setattr(iso_win32, "terminate_single_pid", lambda _pid: True)

    main_tid = threading.get_ident()
    wts_tids: list[int] = []
    lock_held_during_wts: list[bool] = []
    backend_ref: list[cb.ChildSessionBackend] = []

    class _SlowWtsPip(_PipStub):
        @property
        def is_process_alive(self) -> bool:
            return self._alive

        @property
        def is_alive(self) -> bool:
            wts_tids.append(threading.get_ident())
            if backend_ref:
                acquired = backend_ref[0]._state_lock.acquire(blocking=False)
                lock_held_during_wts.append(not acquired)
                if acquired:
                    backend_ref[0]._state_lock.release()
            time.sleep(0.12)
            return self._alive

    backend = cb.ChildSessionBackend(
        bridge_factory=lambda *a, **k: FakeDriver(),
        probe_fn=_ready_status,
        pip_factory=lambda _d, cb_fn: _SlowWtsPip(child_sid=2, on_disconnect=cb_fn),
        bootstrap_fn=lambda **_kw: _HandleStub(tmp_path, auto_exit_on_stop=True),
    )
    backend_ref.append(backend)
    reg = ComputerRegistry(
        factory=_default_driver_factory,
        config=ComputerConfig(isolation="auto", lease_dir=str(tmp_path / "leases"), start_timeout=5.0),
        session_backend=backend,
    )
    owner = Owner(("s-r4-p104", "session", ""), "session", 0.0)
    try:
        run_task = asyncio.create_task(reg.run(owner, lambda d: d.list_apps()))
        await asyncio.sleep(0.02)
        t0 = time.monotonic()
        await asyncio.sleep(0.015)
        timer_elapsed = time.monotonic() - t0
        await run_task
        assert wts_tids, "expected off-loop WTS checks to execute"
        assert all(tid != main_tid for tid in wts_tids), f"WTS ran on event loop thread: {wts_tids}"
        assert not any(lock_held_during_wts), "WTS ran while holding backend._state_lock"
        assert timer_elapsed < 0.07, f"WTS check stalled event-loop timer: {timer_elapsed:.3f}s"
    finally:
        reg.terminate_all_sync()


async def test_r4_p1_05_concurrent_terminate_all_sync_preserves_ownership_during_finalization(
    tmp_path: Path,
) -> None:
    """While finalize_exit() is blocked in pip close, concurrent terminate_all_sync() MUST retain quota & lease."""
    fin_entered = threading.Event()
    fin_release = threading.Event()

    def _blocking_release_pip() -> None:
        fin_entered.set()
        fin_release.wait(timeout=5.0)

    drv = cb.ChildSessionDriver(
        FakeDriver(),
        ctrl_conn=_CtrlStub(),  # type: ignore[arg-type]
        worker_pid=3030,
        worker_handle=4040,
        scratch_dir=tmp_path / "sc-r4-p105",
        close_timeout=0.15,
        release_pip=_blocking_release_pip,
        is_handle_alive=lambda _h: False,
        close_handle=lambda _h: None,
    )
    reg = ComputerRegistry(
        factory=lambda _o, _c: drv,
        config=ComputerConfig(lease_dir=str(tmp_path / "leases"), close_timeout=0.15),
    )
    owner = Owner(("s-r4-p105", "session", ""), "session", 0.0)
    try:
        await reg.run(owner, lambda d: d.list_apps())
        close_task = asyncio.create_task(reg.close(owner.key))
        await asyncio.to_thread(fin_entered.wait, 2.0)
        assert fin_entered.is_set()
        assert drv.is_open is True  # Finalization is STILL in progress!

        # Concurrent terminate_all_sync() while finalization is blocked MUST preserve quota & lease!
        reg.terminate_all_sync()
        assert len(reg._quota) == 1
        inst = next(iter(reg._quota))
        assert inst.state == "CLOSING"
        domain = reg._domains.get(DEFAULT_LOCAL_RESOURCE_ID)
        assert domain.lease is not None and domain.lease.held is True

        # Unblock finalization -> driver completes finalization and exit watcher releases quota/lease!
        fin_release.set()
        with contextlib.suppress(asyncio.CancelledError, ComputerError):
            await close_task
        reg._bind_loop()
        await asyncio.sleep(0.15)
        assert drv.is_open is False
        assert len(reg._quota) == 0
    finally:
        fin_release.set()
        reg.terminate_all_sync()


# ---------------------------------------------------------------------------
# Round 5 P0-01..P0-02, P1-01..P1-05, P2-01 Regressions
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("returncode", "stdout", "stderr", "expect_fallback"),
    [
        (0, "", "", False),
        (1, "", "property InstanceGuid failed", False),
        (6, "", "TASK_PRE_DISPATCH_ERR: Task Scheduler service is disabled", True),
    ],
)
async def test_r5_p0_01_scheduler_fallback_requires_affirmative_pre_dispatch_marker(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    returncode: int,
    stdout: str,
    stderr: str,
    expect_fallback: bool,
) -> None:
    """Only affirmative TASK_PRE_DISPATCH_ERR (rc=6) may fall back; empty/ambiguous exits MUST fail closed."""
    monkeypatch.setattr(cb, "_platform", lambda: "win32")
    monkeypatch.setattr(launcher, "_platform", lambda: "win32")
    monkeypatch.delenv("CI", raising=False)

    local_calls = 0

    def _local_spy(*_a: Any, **_k: Any) -> Any:
        nonlocal local_calls
        local_calls += 1
        return FakeDriver()

    class _PipeStub:
        closed = False

        def close(self) -> None:
            self.closed = True

    monkeypatch.setattr("icode_computer_use.helper.create_helper_driver", _local_spy)
    monkeypatch.setattr(launcher, "current_session_id", lambda: 1)
    monkeypatch.setattr(launcher, "current_user_sid", lambda: "S-1-5-21-OWNER")
    monkeypatch.setattr(launcher, "create_server_pipe", lambda _pid: _PipeStub())
    monkeypatch.setattr(
        launcher.subprocess,
        "run",
        lambda *_a, **_k: subprocess.CompletedProcess(args=[], returncode=returncode, stdout=stdout, stderr=stderr),
    )
    backend = cb.ChildSessionBackend(
        bridge_factory=lambda *a, **k: FakeDriver(),
        probe_fn=_ready_status,
        pip_factory=lambda _d, cb_fn: _PipStub(child_sid=2, on_disconnect=cb_fn),
        bootstrap_fn=launcher.bootstrap_inert_worker,
    )
    reg = ComputerRegistry(
        factory=_default_driver_factory,
        config=ComputerConfig(isolation="auto", lease_dir=str(tmp_path / "leases"), start_timeout=2.0),
        session_backend=backend,
    )
    owner = Owner((f"s-r5-p001-{returncode}-{expect_fallback}", "session", ""), "session", 0.0)
    try:
        if expect_fallback:
            await reg.run(owner, lambda d: d.list_apps())
            assert local_calls == 1
            assert "TASK_PRE_DISPATCH_ERR" in backend.fallback_reason(owner.key)
        else:
            with pytest.raises(ComputerError) as exc:
                await reg.run(owner, lambda d: d.list_apps())
            assert exc.value.code == "unavailable"
            assert local_calls == 0
            assert backend.fallback_reason(owner.key) == ""
    finally:
        reg.terminate_all_sync()


async def test_r5_p0_02_post_bootstrap_pip_loss_fails_closed_with_zero_local_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """PiP loss AFTER bootstrap succeeded MUST abort inert handle and fail closed without local fallback."""
    monkeypatch.setattr(cb, "_platform", lambda: "win32")
    monkeypatch.delenv("CI", raising=False)

    local_calls = 0

    def _forbidden_local(*_a: Any, **_k: Any) -> Any:
        nonlocal local_calls
        local_calls += 1
        return FakeDriver()

    monkeypatch.setattr("icode_computer_use.helper.create_helper_driver", _forbidden_local)

    checks = [0]
    handles: list[_HandleStub] = []

    class _DroppingAfterBootPip(_PipStub):
        @property
        def is_alive(self) -> bool:
            checks[0] += 1
            # Alive during _ensure_pip_sync + pre-bootstrap check, then drops right after bootstrap!
            return self._alive and checks[0] <= 2

    backend = cb.ChildSessionBackend(
        bridge_factory=lambda *a, **k: FakeDriver(),
        probe_fn=_ready_status,
        pip_factory=lambda _d, cb_fn: _DroppingAfterBootPip(child_sid=2, on_disconnect=cb_fn),
        bootstrap_fn=lambda **_kw: (h := _HandleStub(tmp_path), handles.append(h), h)[2],
    )
    reg = ComputerRegistry(
        factory=_default_driver_factory,
        config=ComputerConfig(isolation="auto", lease_dir=str(tmp_path / "leases"), start_timeout=2.0),
        session_backend=backend,
    )
    owner = Owner(("s-r5-p002", "session", ""), "session", 0.0)
    try:
        with pytest.raises(ComputerError) as exc:
            await reg.run(owner, lambda d: d.list_apps())
        assert exc.value.code == "unavailable"
        assert local_calls == 0
        assert backend.fallback_reason(owner.key) == ""
        assert handles and handles[0].aborted == 1
    finally:
        reg.terminate_all_sync()


async def test_r5_p1_01_bridge_start_mutually_exclusive_with_termination(tmp_path: Path) -> None:
    """Concurrent terminate_sync() + finalize_exit() during bridge.start() MUST NOT leave bridge open."""
    entered = asyncio.Event()
    release = asyncio.Event()

    class _GatedBridge(FakeDriver):
        async def start(self, *, on_disconnect: Any = None) -> None:
            entered.set()
            await release.wait()
            await super().start(on_disconnect=on_disconnect)

    bridge = _GatedBridge()
    drv = cb.ChildSessionDriver(
        bridge,
        ctrl_conn=_CtrlStub(),  # type: ignore[arg-type]
        worker_pid=1234,
        worker_handle=5678,
        scratch_dir=tmp_path / "sc-r5-p101",
        close_timeout=0.5,
        release_pip=lambda: None,
        is_handle_alive=lambda _h: False,
        close_handle=lambda _h: None,
    )
    t_start = asyncio.create_task(drv.start())
    await entered.wait()
    # While bridge.start() is entering, driver is considered open and termination marks closing!
    assert drv.is_open is True
    drv.terminate_sync()
    drv.finalize_exit()
    release.set()
    with pytest.raises(ComputerError) as exc:
        await t_start
    assert exc.value.code == "not_found"
    assert bridge.is_open is False
    assert drv.is_open is False


def test_r5_p1_02_concurrent_finalize_exit_retains_ownership_until_completion(tmp_path: Path) -> None:
    """A second finalize_exit() call while another thread is finalizing MUST wait and keep is_open=True if blocked."""
    entered = threading.Event()
    release = threading.Event()

    def _slow_release_pip() -> None:
        entered.set()
        release.wait(timeout=5.0)

    drv = cb.ChildSessionDriver(
        FakeDriver(),
        ctrl_conn=_CtrlStub(),  # type: ignore[arg-type]
        worker_pid=2020,
        worker_handle=3030,
        scratch_dir=tmp_path / "sc-r5-p102",
        close_timeout=0.12,
        release_pip=_slow_release_pip,
        is_handle_alive=lambda _h: False,
        close_handle=lambda _h: None,
    )
    t1 = threading.Thread(target=drv.finalize_exit, daemon=True)
    t1.start()
    assert entered.wait(timeout=2.0)
    assert drv.is_open is True
    # Second finalize_exit() waits boundedly (~0.12s) and driver STILL reports is_open=True until t1 finishes!
    drv.finalize_exit()
    assert drv.is_open is True
    release.set()
    t1.join(timeout=2.0)
    assert drv.is_open is False


def test_r5_p1_03_expired_deadline_abort_survives_busy_executor_and_loop_shutdown() -> None:
    """abort_async(timeout_s=0.0) MUST complete on an independent thread even with a busy 1-thread executor."""
    import concurrent.futures

    from icode_computer_use.sessions.backend import DesktopIdentity, PreparedTarget

    aborted = threading.Event()
    exec_block = threading.Event()

    def _abort() -> None:
        aborted.set()

    target = PreparedTarget(DesktopIdentity("child:session:2", "child", "w"), on_abort=_abort)

    async def _run() -> None:
        loop = asyncio.get_running_loop()
        loop.set_default_executor(concurrent.futures.ThreadPoolExecutor(max_workers=1))
        # Saturate the sole executor worker thread right before expired-deadline abort_async!
        loop.run_in_executor(None, exec_block.wait, 0.3)
        await target.abort_async(timeout_s=0.0)

    try:
        asyncio.run(_run())
        assert aborted.wait(timeout=2.0), "Independent abort thread did not run despite busy executor + loop shutdown"
    finally:
        exec_block.set()


async def test_r5_p1_04_05_bounded_cleanup_and_off_loop_lease_acquire(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Slow prep teardown, slow failed-driver finalization, and slow lease acquire MUST honor start_timeout."""
    # 1. Slow 350ms PiP close during preparation failure under 100ms budget returns near 100ms while PiP closes in bg!
    monkeypatch.setattr(cb, "_platform", lambda: "win32")
    monkeypatch.delenv("CI", raising=False)
    pips: list[_PipStub] = []
    backend = cb.ChildSessionBackend(
        bridge_factory=lambda *a, **k: FakeDriver(),
        probe_fn=_ready_status,
        pip_factory=lambda _d, cb_fn: (
            p := _PipStub(child_sid=2, on_disconnect=cb_fn, close_delay_s=0.35),
            pips.append(p),
            p,
        )[2],
        bootstrap_fn=lambda **_kw: (_ for _ in ()).throw(ComputerError("permission_denied", "auth fail")),
    )
    reg1 = ComputerRegistry(
        factory=_default_driver_factory,
        config=ComputerConfig(isolation="auto", lease_dir=str(tmp_path / "l1"), start_timeout=0.10),
        session_backend=backend,
    )
    t0 = time.monotonic()
    with pytest.raises(ComputerError) as exc1:
        await reg1.run(Owner(("s-r5-p104-a", "session", ""), "session", 0.0), lambda d: d.list_apps())
    elapsed1 = time.monotonic() - t0
    assert exc1.value.code == "permission_denied"
    assert elapsed1 < 0.25, f"Prep cleanup exceeded deadline: {elapsed1:.3f}s"
    await asyncio.sleep(0.40)
    assert pips and pips[0].closed == 1

    # 2. Slow 350ms failed-driver finalize_exit() under 100ms budget returns near 100ms while holding ownership!
    fin_done = threading.Event()

    class _SlowFinDriver(FakeDriver):
        def finalize_exit(self) -> None:
            time.sleep(0.35)
            fin_done.set()

        async def start(self, *, on_disconnect: Any = None) -> None:
            del on_disconnect
            self._open = False
            raise ComputerError("unavailable", "start boom")

    reg2 = ComputerRegistry(
        factory=lambda _o, _c: _SlowFinDriver(),
        config=ComputerConfig(lease_dir=str(tmp_path / "l2"), start_timeout=0.10),
    )
    t1 = time.monotonic()
    with pytest.raises(ComputerError) as exc2:
        await reg2.run(Owner(("s-r5-p104-b", "session", ""), "session", 0.0), lambda d: d.list_apps())
    elapsed2 = time.monotonic() - t1
    assert exc2.value.code == "unavailable"
    assert elapsed2 < 0.25, f"Failed-driver finalization exceeded deadline: {elapsed2:.3f}s"
    assert len(reg2._quota) == 1  # Ownership retained until background finalization finishes!
    await asyncio.to_thread(fin_done.wait, 2.0)
    await asyncio.sleep(0.05)
    assert len(reg2._quota) == 0

    # 3. Slow 300ms DesktopLease.acquire() under 100ms budget runs off-loop, lets 15ms timers tick, and releases orphan!
    from icode_computer_use.lease import DesktopLease

    orig_acquire = DesktopLease.acquire
    released_after_orphan = threading.Event()
    orig_release = DesktopLease.release

    def _slow_acquire(self: DesktopLease, owner_s: str) -> None:
        time.sleep(0.30)
        orig_acquire(self, owner_s)

    def _spy_release(self: DesktopLease) -> None:
        was_held = self.held
        orig_release(self)
        if was_held:
            released_after_orphan.set()

    factory_calls = 0

    def _factory(_o: Owner, _c: ComputerConfig) -> FakeDriver:
        nonlocal factory_calls
        factory_calls += 1
        return FakeDriver()

    monkeypatch.setattr(DesktopLease, "acquire", _slow_acquire)
    monkeypatch.setattr(DesktopLease, "release", _spy_release)
    reg3 = ComputerRegistry(
        factory=_factory,
        config=ComputerConfig(lease_dir=str(tmp_path / "l3"), start_timeout=0.10),
    )
    try:
        ticks = 0

        async def _ticker() -> None:
            nonlocal ticks
            for _ in range(4):
                await asyncio.sleep(0.015)
                ticks += 1

        t_start = time.monotonic()
        run_task = asyncio.create_task(
            reg3.run(Owner(("s-r5-p105", "session", ""), "session", 0.0), lambda d: d.list_apps())
        )
        tick_task = asyncio.create_task(_ticker())
        with pytest.raises(ComputerError) as exc3:
            await run_task
        elapsed3 = time.monotonic() - t_start
        await tick_task
        assert exc3.value.code == "timeout"
        assert elapsed3 < 0.22, f"Slow lease.acquire() exceeded deadline: {elapsed3:.3f}s"
        assert ticks == 4
        assert factory_calls == 0
        # Orphaned late lease acquisition MUST be released automatically once the 300ms thread finishes!
        assert await asyncio.to_thread(released_after_orphan.wait, 1.5)
    finally:
        monkeypatch.setattr(DesktopLease, "acquire", orig_acquire)
        monkeypatch.setattr(DesktopLease, "release", orig_release)
        reg3.terminate_all_sync()


def test_r5_p2_01_relative_paths_resolved_to_absolute_in_bootstrap_payload() -> None:
    """Relative helper_path and lease_dir MUST be resolved to absolute paths before worker serialization."""
    cfg = ComputerConfig(helper_path="relative/helper.exe", lease_dir="relative/leases")
    payload = launcher._serialize_worker_config(cfg)
    assert Path(payload["helper_path"]).is_absolute()
    assert Path(payload["lease_dir"]).is_absolute()


# ---------------------------------------------------------------------------
# Round 6 P0-01..P0-02, P1-01..P1-05, P2-01..P2-03 Regressions
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("exc_factory", "expected_code", "expect_fallback"),
    [
        (lambda: OSError("broken pipe after spawn"), "unavailable", False),
        (lambda: PermissionError("denied"), "permission_denied", False),
        (lambda: FileNotFoundError("powershell.exe missing"), None, True),
    ],
)
async def test_r6_p0_01_runex_dispatch_marker_and_post_spawn_oserror_fail_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    exc_factory: Any,
    expected_code: str | None,
    expect_fallback: bool,
) -> None:
    """$dispatched must be set BEFORE RunEx, and only FileNotFoundError (never post-spawn OSError) may fall back."""
    # 1. Verify _TASK_LAUNCH_PS marks $dispatched = $true strictly BEFORE invoking $task.RunEx(...)!
    ps = launcher._TASK_LAUNCH_PS
    idx_disp = ps.index("$dispatched = $true")
    idx_runex = ps.index("$task.RunEx(")
    assert idx_disp < idx_runex, "$dispatched must be set BEFORE invoking RunEx"

    # 2. Verify subprocess exception classification under isolation='auto'.
    monkeypatch.setattr(cb, "_platform", lambda: "win32")
    monkeypatch.setattr(launcher, "_platform", lambda: "win32")
    monkeypatch.delenv("CI", raising=False)

    local_calls = 0

    def _local_spy(*_a: Any, **_k: Any) -> Any:
        nonlocal local_calls
        local_calls += 1
        return FakeDriver()

    class _PipeStub:
        closed = False

        def close(self) -> None:
            self.closed = True

    monkeypatch.setattr("icode_computer_use.helper.create_helper_driver", _local_spy)
    monkeypatch.setattr(launcher, "current_session_id", lambda: 1)
    monkeypatch.setattr(launcher, "current_user_sid", lambda: "S-1-5-21-OWNER")
    monkeypatch.setattr(launcher, "create_server_pipe", lambda _pid: _PipeStub())

    def _raise_run(*_a: Any, **_k: Any) -> Any:
        raise exc_factory()

    monkeypatch.setattr(launcher.subprocess, "run", _raise_run)
    backend = cb.ChildSessionBackend(
        bridge_factory=lambda *a, **k: FakeDriver(),
        probe_fn=_ready_status,
        pip_factory=lambda _d, cb_fn: _PipStub(child_sid=2, on_disconnect=cb_fn),
        bootstrap_fn=launcher.bootstrap_inert_worker,
    )
    reg = ComputerRegistry(
        factory=_default_driver_factory,
        config=ComputerConfig(isolation="auto", lease_dir=str(tmp_path / "leases"), start_timeout=2.0),
        session_backend=backend,
    )
    owner = Owner((f"s-r6-p001-{expected_code}-{expect_fallback}", "session", ""), "session", 0.0)
    try:
        if expect_fallback:
            await reg.run(owner, lambda d: d.list_apps())
            assert local_calls == 1
            assert backend.fallback_reason(owner.key) != ""
        else:
            with pytest.raises(ComputerError) as exc:
                await reg.run(owner, lambda d: d.list_apps())
            assert exc.value.code == expected_code
            assert local_calls == 0
            assert backend.fallback_reason(owner.key) == ""
    finally:
        reg.terminate_all_sync()


@pytest.mark.parametrize("isolation_mode", ["auto", "child"])
async def test_r6_p0_02_service_access_denied_fails_closed_in_auto_and_child(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, isolation_mode: str
) -> None:
    """TermService service_state='access_denied' MUST fail closed with permission_denied in both auto and child."""
    monkeypatch.setattr(cb, "_platform", lambda: "win32")
    monkeypatch.delenv("CI", raising=False)

    local_calls = 0

    def _forbidden_local(*_a: Any, **_k: Any) -> Any:
        nonlocal local_calls
        local_calls += 1
        return FakeDriver()

    monkeypatch.setattr("icode_computer_use.helper.create_helper_driver", _forbidden_local)

    def _denied_probe() -> iso.IsolationStatus:
        return iso.IsolationStatus(
            platform="win32",
            supported=True,
            edition="Professional",
            mstscax_present=True,
            service_state="access_denied",
            service_start_type="unknown",
            child_enabled=True,
            child_session_id=None,
            elevated=False,
            interactive_session=True,
            prerequisites_ready=False,
            reason="TermService is access_denied (start=unknown); run icode-cua-setup --enable-isolation.",
        )

    backend = cb.ChildSessionBackend(
        bridge_factory=lambda *a, **k: FakeDriver(),
        probe_fn=_denied_probe,
    )
    reg = ComputerRegistry(
        factory=_default_driver_factory,
        config=ComputerConfig(isolation=isolation_mode, lease_dir=str(tmp_path / "leases"), start_timeout=2.0),
        session_backend=backend,
    )
    owner = Owner((f"s-r6-p002-{isolation_mode}", "session", ""), "session", 0.0)
    try:
        with pytest.raises(ComputerError) as exc:
            await reg.run(owner, lambda d: d.list_apps())
        assert exc.value.code == "permission_denied"
        assert local_calls == 0
        assert backend.fallback_reason(owner.key) == ""
    finally:
        reg.terminate_all_sync()


async def test_r6_p1_01_finalize_defers_while_bridge_starting_under_cancel_and_busy_executor(
    tmp_path: Path,
) -> None:
    """finalize_exit() during bridge.start() MUST NOT hide live bridge or release PiP; teardown survives cancel."""
    import concurrent.futures

    entered = asyncio.Event()
    release = asyncio.Event()
    pip_releases = 0
    exec_block = threading.Event()

    class _GatedBridge(FakeDriver):
        async def start(self, *, on_disconnect: Any = None) -> None:
            self._open = True
            entered.set()
            # Bridge remains open until terminate_sync() runs in independent late teardown!
            await release.wait()
            await super().start(on_disconnect=on_disconnect)

    def _release_pip() -> None:
        nonlocal pip_releases
        pip_releases += 1

    bridge = _GatedBridge()
    drv = cb.ChildSessionDriver(
        bridge,
        ctrl_conn=_CtrlStub(),  # type: ignore[arg-type]
        worker_pid=1234,
        worker_handle=5678,
        scratch_dir=tmp_path / "sc-r6-p101",
        close_timeout=0.12,
        release_pip=_release_pip,
        is_handle_alive=lambda _h: False,
        close_handle=lambda _h: None,
    )
    loop = asyncio.get_running_loop()
    prev_exec = getattr(loop, "_default_executor", None)
    pool = concurrent.futures.ThreadPoolExecutor(max_workers=1)
    loop.set_default_executor(pool)
    try:
        t_start = asyncio.create_task(drv.start())
        await entered.wait()
        assert bridge.is_open is True
        assert drv.is_open is True

        # Saturate the single-worker default executor!
        loop.run_in_executor(None, exec_block.wait, 2.0)

        # Run finalize_exit() on an external thread while bridge.start() is still active!
        t_fin = threading.Thread(target=drv.finalize_exit, daemon=True)
        t_fin.start()
        t_fin.join(timeout=2.0)
        assert not t_fin.is_alive()
        # Terminal finalization MUST have deferred: bridge is still open, driver is STILL open, PiP NOT released!
        assert bridge.is_open is True
        assert drv.is_open is True
        assert pip_releases == 0

        # Now cancel t_start while default executor is STILL 100% saturated -> independent late teardown runs!
        t_start.cancel()
        with pytest.raises(asyncio.CancelledError):
            await t_start
        assert bridge.is_open is False
        assert drv.is_open is False
        assert pip_releases == 0

        # Subsequent finalize_exit() now completes cleanly and releases PiP exactly once!
        drv.finalize_exit()
        assert pip_releases == 1
        assert drv.is_open is False
    finally:
        exec_block.set()
        release.set()
        if prev_exec is not None:
            loop.set_default_executor(prev_exec)
        else:
            loop.set_default_executor(concurrent.futures.ThreadPoolExecutor())
        pool.shutdown(wait=False)


async def test_r6_p1_02_async_close_retains_ownership_when_finalize_exit_remains_open(tmp_path: Path) -> None:
    """Async reg.close() MUST NOT commit CLOSED or release quota/lease while concurrent finalize_exit() keeps is_open=True."""
    entered = threading.Event()
    release = threading.Event()
    alive = [True]

    def _blocking_pip_release() -> None:
        entered.set()
        release.wait(timeout=5.0)

    drv = cb.ChildSessionDriver(
        FakeDriver(),
        ctrl_conn=_CtrlStub(auto_exit_on_stop=True),  # type: ignore[arg-type]
        worker_pid=4545,
        worker_handle=5454,
        scratch_dir=tmp_path / "sc-r6-p102",
        close_timeout=0.10,
        release_pip=_blocking_pip_release,
        is_handle_alive=lambda _h: alive[0],
        close_handle=lambda _h: None,
    )
    reg = ComputerRegistry(
        factory=lambda _o, _c: drv,
        config=ComputerConfig(lease_dir=str(tmp_path / "leases"), close_timeout=0.10),
    )
    owner = Owner(("s-r6-p102", "session", ""), "session", 0.0)
    t_bg: threading.Thread | None = None
    try:
        await reg.run(owner, lambda d: d.list_apps())
        # Bridge & remote worker exit, then a concurrent finalize_exit() blocks inside release_pip (> close_timeout).
        await drv._bridge.close()
        alive[0] = False
        t_bg = threading.Thread(target=drv.finalize_exit, daemon=True)
        t_bg.start()
        assert await asyncio.to_thread(entered.wait, 2.0)

        # Async reg.close() MUST see drv.is_open == True, fail with unavailable, and preserve quota + lease!
        with pytest.raises(ComputerError) as exc:
            await reg.close(owner.key)
        assert exc.value.code == "unavailable"
        assert drv.is_open is True
        assert len(reg._quota) == 1
        inst = next(iter(reg._quota))
        assert inst.state == "CLOSING"
        domain = reg._domains.get(DEFAULT_LOCAL_RESOURCE_ID)
        assert domain.lease is not None and domain.lease.held is True

        # Unblock finalization -> exit watcher commits CLOSED and releases quota + lease!
        release.set()
        t_bg.join(timeout=2.0)
        await asyncio.sleep(0.18)
        assert drv.is_open is False
        assert inst.state == "CLOSED"
        assert len(reg._quota) == 0
    finally:
        alive[0] = False
        release.set()
        if t_bg is not None:
            t_bg.join(timeout=2.0)
        reg.terminate_all_sync()


async def test_r6_p1_03_liveness_loss_retires_generation_and_disconnects_bound_drivers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """When _ensure_pip_sync detects a dead referenced PiP, existing bound drivers MUST disconnect and stop."""
    monkeypatch.setattr(cb, "_platform", lambda: "win32")
    monkeypatch.delenv("CI", raising=False)
    # Workers remain alive until they receive {"cmd":"stop"} and emit worker_exited.
    monkeypatch.setattr(iso_win32, "is_process_alive", lambda _pid: True)
    monkeypatch.setattr(iso_win32, "terminate_single_pid", lambda _pid: True)

    class _CountingBridge(FakeDriver):
        def __init__(self) -> None:
            super().__init__()
            self.list_count = 0

        async def list_apps(self) -> Any:
            self.list_count += 1
            return await super().list_apps()

    pips: list[_PipStub] = []
    handles: list[_HandleStub] = []
    bridges: list[_CountingBridge] = []

    def _make_pip(_d: Path, cb_fn: Any) -> _PipStub:
        # Both generations share child_sid=2 (exact session-id reuse scenario).
        p = _PipStub(child_sid=2, on_disconnect=cb_fn)
        pips.append(p)
        return p

    def _make_handle(**_kw: Any) -> _HandleStub:
        h = _HandleStub(tmp_path, child_sid=_kw["child_session_id"], auto_exit_on_stop=True)
        handles.append(h)
        return h

    def _make_bridge(*_a: Any, **_k: Any) -> _CountingBridge:
        b = _CountingBridge()
        bridges.append(b)
        return b

    backend = cb.ChildSessionBackend(
        bridge_factory=_make_bridge,
        probe_fn=_ready_status,
        pip_factory=_make_pip,
        bootstrap_fn=_make_handle,
    )
    reg = ComputerRegistry(
        factory=_default_driver_factory,
        config=ComputerConfig(isolation="auto", lease_dir=str(tmp_path / "leases"), session_idle_seconds=0.0),
        session_backend=backend,
    )
    owner_a = Owner(("s-r6-p103-a", "session", ""), "session", 0.0)
    owner_b = Owner(("s-r6-p103-b", "session", ""), "session", 0.0)
    try:
        await reg.run(owner_a, lambda d: d.list_apps())
        assert len(pips) == 1 and len(bridges) == 1
        assert bridges[0].list_count == 1
        inst_a = reg._slots[owner_a.key].current
        assert inst_a is not None
        drv_a = inst_a.driver
        assert drv_a.is_connected is True

        # Silently kill PiP gen 1 WITHOUT invoking on_disconnect callback!
        pips[0]._alive = False

        # Owner B triggers _ensure_pip_sync -> detects dead gen 1, retires it, closes host, and disconnects drv_a!
        with contextlib.suppress(ComputerError):
            await reg.run(owner_b, lambda d: d.list_apps())
        await asyncio.sleep(0.08)

        assert pips[0].closed == 1
        assert drv_a.is_connected is False
        assert any(b'"stop"' in msg for msg in handles[0].ctrl_conn.sent)
        # Owner A's stale driver MUST NOT serve any further operations!
        await reg.run(owner_a, lambda d: d.list_apps())
        assert bridges[0].list_count == 1
    finally:
        reg.terminate_all_sync()


async def test_r6_p1_04_shared_deadline_bounds_orphan_cleanup_and_same_owner_closing_retry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Shared startup deadline MUST bound both await_owned_thread orphan cleanup and same-owner closing retry."""
    from icode_computer_use.sessions import backend as backend_mod
    from icode_computer_use.sessions.backend import _ResultClaim, await_owned_thread

    # 1. Slow 350ms orphan cleanup after ownership publication under 100ms deadline returns near 100ms!
    orphan_started = threading.Event()
    orphan_done = threading.Event()
    orig_publish = _ResultClaim.try_publish
    task_ref: list[asyncio.Task[str]] = []
    loop = asyncio.get_running_loop()

    def _cancel_after_publish(self: _ResultClaim[Any], res: Any) -> bool:
        ok = orig_publish(self, res)
        if ok and task_ref:
            loop.call_soon_threadsafe(task_ref[0].cancel)
            # Hold thread return briefly so cancellation hits await_owned_thread while res is published!
            time.sleep(0.04)
        return ok

    def _slow_orphan(_val: str) -> None:
        orphan_started.set()
        time.sleep(0.35)
        orphan_done.set()

    monkeypatch.setattr(backend_mod._ResultClaim, "try_publish", _cancel_after_publish)
    cancel_ev = threading.Event()
    t0 = time.monotonic()
    dl = t0 + 0.10
    task = asyncio.create_task(
        await_owned_thread(lambda: "published-value", on_orphan=_slow_orphan, cancel_event=cancel_ev, deadline=dl)
    )
    task_ref.append(task)
    with pytest.raises(asyncio.CancelledError):
        await task
    elapsed1 = time.monotonic() - t0
    monkeypatch.setattr(backend_mod._ResultClaim, "try_publish", orig_publish)
    assert orphan_started.wait(timeout=1.0)
    assert elapsed1 < 0.22, f"Orphan cleanup ignored deadline: {elapsed1:.3f}s"
    assert await asyncio.to_thread(orphan_done.wait, 1.5)

    # 2. Same-owner retry while previous instance is taking 350ms to close MUST obey 80ms start_timeout!
    close_release = threading.Event()

    class _SlowCloseDriver(FakeDriver):
        async def close(self) -> None:
            await asyncio.to_thread(close_release.wait, 0.35)
            await super().close()

    reg = ComputerRegistry(
        factory=lambda _o, _c: _SlowCloseDriver(),
        config=ComputerConfig(lease_dir=str(tmp_path / "leases"), start_timeout=0.08, close_timeout=1.0),
    )
    owner = Owner(("s-r6-p104", "session", ""), "session", 0.0)
    try:
        await reg.run(owner, lambda d: d.list_apps())
        inst = reg._slots[owner.key].current
        assert inst is not None
        # Trigger background close (instance enters CLOSING and takes 350ms).
        reg._begin_close(reg._slots[owner.key], inst)
        t1 = time.monotonic()
        with pytest.raises(ComputerError) as exc:
            await reg.run(owner, lambda d: d.list_apps())
        elapsed2 = time.monotonic() - t1
        assert exc.value.code == "timeout"
        assert elapsed2 < 0.20, f"Same-owner closing retry ignored start_timeout: {elapsed2:.3f}s"
    finally:
        close_release.set()
        reg.terminate_all_sync()


async def test_r6_p1_05_off_loop_lease_rollback_preserves_event_loop_and_exclusive_ownership(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Slow kernel lease.release() on admission rollback MUST run off-loop, honor deadline, and keep acquiring=True."""
    from icode_computer_use.lease import DesktopLease

    orig_acquire = DesktopLease.acquire
    orig_release = DesktopLease.release
    acq_entered = threading.Event()
    acq_release = threading.Event()
    rel_started = threading.Event()
    rel_finished = threading.Event()

    def _gated_acquire(self: DesktopLease, owner_s: str) -> None:
        acq_entered.set()
        acq_release.wait(timeout=5.0)
        orig_acquire(self, owner_s)

    def _slow_release(self: DesktopLease) -> None:
        if self.held:
            rel_started.set()
            time.sleep(0.22)
        orig_release(self)
        rel_finished.set()

    monkeypatch.setattr(DesktopLease, "acquire", _gated_acquire)
    monkeypatch.setattr(DesktopLease, "release", _slow_release)

    reg = ComputerRegistry(
        factory=lambda _o, _c: FakeDriver(),
        config=ComputerConfig(lease_dir=str(tmp_path / "leases"), start_timeout=0.08),
    )
    owner_a = Owner(("s-r6-p105-a", "session", ""), "session", 0.0)
    owner_b = Owner(("s-r6-p105-b", "session", ""), "session", 0.0)
    try:
        t0 = time.monotonic()
        run_a = asyncio.create_task(reg.run(owner_a, lambda d: d.list_apps()))
        assert await asyncio.to_thread(acq_entered.wait, 2.0)

        # Explicit close invalidates owner A's slot epoch while lease.acquire() is in flight!
        await reg.close(owner_a.key)
        acq_release.set()

        # Schedule an 85ms timer concurrently to verify the event loop is NOT blocked by 220ms release()!
        t_timer = time.monotonic()
        timer_task = asyncio.create_task(asyncio.sleep(0.085))

        with pytest.raises(ComputerError) as exc_a:
            await run_a
        elapsed_a = time.monotonic() - t0
        assert exc_a.value.code == "not_found"
        assert elapsed_a < 0.19, f"Rollback stalled past startup budget: {elapsed_a:.3f}s"

        # While 220ms rollback release() is still running, domain.acquiring MUST remain True and block owner B!
        assert await asyncio.to_thread(rel_started.wait, 1.0)
        assert not rel_finished.is_set()
        with pytest.raises(ComputerError) as exc_b:
            await reg.run(owner_b, lambda d: d.list_apps())
        assert exc_b.value.code == "lease_busy"

        await timer_task
        timer_elapsed = time.monotonic() - t_timer
        assert timer_elapsed < 0.16, f"Slow rollback blocked event loop timer: {timer_elapsed:.3f}s"

        # Once background release finishes, owner B can acquire cleanly!
        assert await asyncio.to_thread(rel_finished.wait, 1.5)
        monkeypatch.setattr(DesktopLease, "acquire", orig_acquire)
        monkeypatch.setattr(DesktopLease, "release", orig_release)
        await reg.run(owner_b, lambda d: d.list_apps())
    finally:
        acq_release.set()
        monkeypatch.setattr(DesktopLease, "acquire", orig_acquire)
        monkeypatch.setattr(DesktopLease, "release", orig_release)
        reg.terminate_all_sync()


async def test_r6_p2_01_abort_exception_still_releases_pip_reference(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An exception inside handle.abort() MUST NOT skip releasing the PiP generation reference."""
    monkeypatch.setattr(cb, "_platform", lambda: "win32")
    monkeypatch.delenv("CI", raising=False)

    class _BoomAbortHandle(_HandleStub):
        def abort(self) -> None:
            self.aborted += 1
            raise RuntimeError("injected process-query failure")

    # 1. PreparedTarget.abort() path (_abort in _build_prepared_target)
    pips1: list[_PipStub] = []
    backend1 = cb.ChildSessionBackend(
        bridge_factory=lambda *a, **k: FakeDriver(),
        probe_fn=_ready_status,
        pip_factory=lambda _d, cb_fn: (p := _PipStub(child_sid=2, on_disconnect=cb_fn), pips1.append(p), p)[2],
        bootstrap_fn=lambda **_kw: _BoomAbortHandle(tmp_path),
    )
    cfg = ComputerConfig(isolation="auto", lease_dir=str(tmp_path / "l1"))
    target = await backend1.prepare_target(Owner(("s-r6-p201-a", "session", ""), "session", 0.0), cfg)
    assert backend1._pip_refs == 1
    await target.abort_async()
    assert backend1._pip_refs == 0
    assert pips1[0].closed == 1

    # 2. _prepare_isolated post-bootstrap failure cleanup path (_cleanup_prep)
    pips2: list[_PipStub] = []
    checks = [0]

    class _DropAfterBootPip(_PipStub):
        @property
        def is_alive(self) -> bool:
            checks[0] += 1
            return self._alive and checks[0] <= 2

    backend2 = cb.ChildSessionBackend(
        bridge_factory=lambda *a, **k: FakeDriver(),
        probe_fn=_ready_status,
        pip_factory=lambda _d, cb_fn: (p := _DropAfterBootPip(child_sid=2, on_disconnect=cb_fn), pips2.append(p), p)[2],
        bootstrap_fn=lambda **_kw: _BoomAbortHandle(tmp_path),
    )
    with pytest.raises(ComputerError) as exc:
        await backend2.prepare_target(Owner(("s-r6-p201-b", "session", ""), "session", 0.0), cfg)
    assert exc.value.code == "unavailable"
    assert backend2._pip_refs == 0
    assert pips2[0].closed == 1


async def test_r6_p2_02_late_run_off_loop_claimed_error_never_leaks_unretrieved_future() -> None:
    """Timed-out run_off_loop_claimed() whose worker later raises MUST NOT emit unhandled Future exceptions."""
    import gc

    from icode_computer_use.sessions.backend import run_off_loop_claimed

    loop = asyncio.get_running_loop()
    loop_errors: list[dict[str, Any]] = []
    prev_handler = loop.get_exception_handler()
    loop.set_exception_handler(lambda _l, ctx: loop_errors.append(ctx))
    worker_done = threading.Event()
    abandoned_called = threading.Event()

    def _late_fail() -> str:
        try:
            time.sleep(0.08)
            raise ComputerError("lease_busy", "late contention")
        finally:
            worker_done.set()

    try:
        with pytest.raises(TimeoutError):
            await run_off_loop_claimed(
                _late_fail,
                on_orphan=lambda _x: None,
                on_abandoned_error=abandoned_called.set,
                timeout_s=0.02,
            )
        assert await asyncio.to_thread(worker_done.wait, 1.5)
        assert await asyncio.to_thread(abandoned_called.wait, 1.5)
        await asyncio.sleep(0.03)
        gc.collect()
        assert loop_errors == [], f"Unexpected unretrieved Future exceptions: {loop_errors}"
    finally:
        loop.set_exception_handler(prev_handler)


async def test_r6_p2_03_pre_bridge_worker_rejection_does_not_arm_takeover_gate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Worker rejecting startup with lease_busy BEFORE bridge.start() MUST NOT arm TakeoverGate."""
    monkeypatch.setattr(cb, "_platform", lambda: "win32")
    monkeypatch.delenv("CI", raising=False)
    monkeypatch.setattr(iso_win32, "is_handle_alive", lambda _h: False)
    monkeypatch.setattr(iso_win32, "close_handle", lambda _h: None)

    attempt = [0]

    class _RejectOnceHandle(_HandleStub):
        def authorize_start(self, *, timeout_s: float = 10.0, abort_on_error: bool = True) -> None:
            del timeout_s, abort_on_error
            attempt[0] += 1
            if attempt[0] == 1:
                raise ComputerError("lease_busy", "Child worker rejected startup: busy")
            self.authorized += 1

    backend = cb.ChildSessionBackend(
        bridge_factory=lambda *a, **k: FakeDriver(),
        probe_fn=_ready_status,
        pip_factory=lambda _d, cb_fn: _PipStub(child_sid=2, on_disconnect=cb_fn),
        bootstrap_fn=lambda **_kw: _RejectOnceHandle(tmp_path, worker_handle=7070, auto_exit_on_stop=True),
    )
    reg = ComputerRegistry(
        factory=_default_driver_factory,
        config=ComputerConfig(isolation="auto", lease_dir=str(tmp_path / "leases"), session_idle_seconds=0.0),
        session_backend=backend,
    )
    owner_a = Owner(("s-r6-p203-a", "session", ""), "session", 0.0)
    owner_b = Owner(("s-r6-p203-b", "session", ""), "session", 0.0)
    try:
        with pytest.raises(ComputerError) as exc1:
            await reg.run(owner_a, lambda d: d.list_apps())
        assert exc1.value.code == "lease_busy"
        await asyncio.sleep(0.08)

        # TakeoverGate MUST NOT have been armed: next owner admission MUST succeed (not fail with 'blocked')!
        await reg.run(owner_b, lambda d: d.list_apps())
        assert attempt[0] == 2
    finally:
        reg.terminate_all_sync()


# ---------------------------------------------------------------------------
# Round 7 Adversarial Regression Tests (Cross-gen race, watcher deferral,
# unkillable bridge, disconnect ordering, off-loop finish release, thread-start
# exhaustion, post-spawn Popen FileNotFoundError, prep-lock deadline, pruning)
# ---------------------------------------------------------------------------


async def test_r7_01_cancelled_pip_liveness_check_cannot_kill_newer_generation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A cancelled _ensure_pip_sync liveness check waking up late MUST NEVER close or stop a newer PiP generation."""
    monkeypatch.setattr(cb, "_platform", lambda: "win32")
    monkeypatch.delenv("CI", raising=False)
    monkeypatch.setattr(iso_win32, "is_process_alive", lambda _pid: True)
    monkeypatch.setattr(iso_win32, "terminate_single_pid", lambda _pid: False)

    check_entered = threading.Event()
    check_release = threading.Event()
    hosts: list[Any] = []

    class _GatedPip(_PipStub):
        def __init__(self, **kw: Any) -> None:
            super().__init__(**kw)
            self.block_once = False

        @property
        def is_alive(self) -> bool:
            if self.block_once:
                self.block_once = False
                check_entered.set()
                check_release.wait(timeout=3.0)
            return self._alive

    def _make_host(_d: Path, cb_fn: Any) -> _GatedPip:
        p = _GatedPip(child_sid=2, on_disconnect=cb_fn)
        hosts.append(p)
        return p

    backend = cb.ChildSessionBackend(
        bridge_factory=lambda *a, **k: FakeDriver(),
        probe_fn=_ready_status,
        pip_factory=_make_host,
        bootstrap_fn=lambda **_kw: _HandleStub(tmp_path, auto_exit_on_stop=True),
    )
    cfg = ComputerConfig(isolation="child", lease_dir=str(tmp_path / "leases"), start_timeout=2.0, close_timeout=0.1)
    try:
        first = await backend.prepare_target(Owner(("r7-01-a", "session", ""), "session", 0.0), cfg)
        hosts[0].block_once = True
        pending = asyncio.create_task(backend.prepare_target(Owner(("r7-01-b", "session", ""), "session", 0.0), cfg))
        assert await asyncio.to_thread(check_entered.wait, 2.0)
        pending.cancel()
        with pytest.raises(asyncio.CancelledError):
            await pending
        await first.abort_async()

        # Owner C establishes a brand-new healthy generation 2!
        fresh = await backend.prepare_target(Owner(("r7-01-c", "session", ""), "session", 0.0), cfg)
        assert fresh.driver_factory is not None
        drv = fresh.driver_factory(Owner(("r7-01-c", "session", ""), "session", 0.0), cfg)
        await drv.start()
        assert len(hosts) == 2 and hosts[1].is_alive is True and drv.is_connected is True and backend._pip_refs == 1

        # Now release Owner B's stale cancelled liveness check -> MUST NOT harm generation 2!
        check_release.set()
        await asyncio.sleep(0.10)
        assert len(hosts) == 2
        assert hosts[1].closed == 0
        assert hosts[1].is_alive is True
        assert drv.is_connected is True
        assert backend._pip_refs == 1
        assert drv._ctrl.sent == []  # type: ignore[attr-defined]
        drv.terminate_sync()
        drv.finalize_exit()
    finally:
        check_release.set()
        backend.close_sync()


async def test_r7_02_exit_watcher_survives_repeated_deferred_finalization(tmp_path: Path) -> None:
    """Exit watcher MUST keep polling across repeated deferred finalize_exit() calls until CLOSED."""

    class _DeferredFinDriver(FakeDriver):
        def __init__(self) -> None:
            super().__init__()
            self.finals = 0

        def finalize_exit(self) -> None:
            self.finals += 1
            if self.finals < 3:
                self._open = True

    drv = _DeferredFinDriver()
    reg = ComputerRegistry(
        factory=lambda _o, _c: drv,
        config=ComputerConfig(lease_dir=str(tmp_path / "leases"), close_timeout=0.1),
    )
    owner = Owner(("r7-02", "session", ""), "session", 0.0)
    try:
        await reg.run(owner, lambda d: d.list_apps())
        inst = reg._slots[owner.key].current
        assert inst is not None
        with pytest.raises(ComputerError) as exc:
            await reg.close(owner.key)
        assert exc.value.code == "unavailable"
        assert drv.finals == 1
        assert inst.reap_task is not None

        # First exit signal -> second finalize_exit() defers -> watcher MUST STAY ALIVE!
        drv._open = False
        await asyncio.sleep(0.12)
        assert drv.finals == 2
        assert inst.state == "CLOSING"
        assert inst.reap_task is not None and not inst.reap_task.done()

        # Second exit signal -> third finalize_exit() succeeds -> commits CLOSED and releases quota/lease!
        drv._open = False
        await asyncio.sleep(0.18)
        assert drv.finals == 3
        assert inst.state == "CLOSED"
        assert len(reg._quota) == 0
    finally:
        drv._open = False
        reg.terminate_all_sync()


async def test_r7_03_finalize_exit_never_hides_unkillable_bridge_or_blocks_retry_terminate(tmp_path: Path) -> None:
    """If bridge refuses termination during late start teardown, finalize_exit MUST defer and allow retry terminate."""
    entered = asyncio.Event()
    leave = asyncio.Event()
    pip_releases = 0

    class _GatedRefusingBridge(FakeDriver):
        async def start(self, *, on_disconnect: Any = None) -> None:
            del on_disconnect
            self._open = True
            entered.set()
            await leave.wait()

    bridge = _GatedRefusingBridge(refuse_terminate=True)
    drv = cb.ChildSessionDriver(
        bridge,
        ctrl_conn=_CtrlStub(),  # type: ignore[arg-type]
        worker_pid=7654321,
        scratch_dir=tmp_path / "sc-r7-03",
        close_timeout=0.5,
        release_pip=lambda: (None,),
        is_pid_alive=lambda _p: False,
    )

    def _count_release() -> None:
        nonlocal pip_releases
        pip_releases += 1

    drv._release_pip = _count_release
    t_start = asyncio.create_task(drv.start())
    await entered.wait()
    t_fin = threading.Thread(target=drv.finalize_exit, daemon=True)
    t_fin.start()
    await asyncio.sleep(0.02)
    leave.set()
    with pytest.raises(ComputerError) as exc:
        await t_start
    assert exc.value.code == "not_found"
    t_fin.join(timeout=2.0)

    # Bridge is STILL open -> driver MUST remain open, NOT finalized, PiP NOT released, and retry terminate works!
    assert bridge.terminate_calls == 1
    assert bridge.is_open is True
    assert drv.is_open is True
    assert drv._finalized is False
    assert pip_releases == 0
    drv.terminate_sync()
    assert bridge.terminate_calls == 2

    # Once bridge actually exits, finalize_exit() completes cleanly!
    bridge._open = False
    drv.finalize_exit()
    assert drv._finalized is True
    assert drv.is_open is False
    assert pip_releases == 1


async def test_r7_04_disconnect_notifies_drivers_before_blocking_pip_close_sync(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Dead PiP generation MUST disconnect bound drivers BEFORE blocking in host.close_sync()."""
    monkeypatch.setattr(cb, "_platform", lambda: "win32")
    monkeypatch.delenv("CI", raising=False)
    monkeypatch.setattr(iso_win32, "is_process_alive", lambda _pid: True)
    monkeypatch.setattr(iso_win32, "terminate_single_pid", lambda _pid: False)

    close_entered = threading.Event()
    close_release = threading.Event()

    class _BlockingClosePip(_PipStub):
        def close_sync(self) -> None:
            close_entered.set()
            close_release.wait(timeout=3.0)
            super().close_sync()

    backend = cb.ChildSessionBackend(
        bridge_factory=lambda *a, **k: FakeDriver(),
        probe_fn=_ready_status,
        pip_factory=lambda _d, cb_fn: _BlockingClosePip(child_sid=2, on_disconnect=cb_fn),
        bootstrap_fn=lambda **_kw: _HandleStub(tmp_path, auto_exit_on_stop=True),
    )
    reg = ComputerRegistry(
        factory=_default_driver_factory,
        config=ComputerConfig(isolation="child", lease_dir=str(tmp_path / "leases"), session_idle_seconds=0.0),
        session_backend=backend,
    )
    owner = Owner(("r7-04", "session", ""), "session", 0.0)
    try:
        await reg.run(owner, lambda d: d.list_apps())
        gen = backend._current_pip
        assert gen is not None
        inst = reg._slots[owner.key].current
        assert inst is not None
        stale_drv = inst.driver
        gen.host._alive = False  # type: ignore[attr-defined]

        # Run liveness detection off-loop; while close_sync() is blocked, stale_drv MUST ALREADY be disconnected!
        check_task = asyncio.create_task(asyncio.to_thread(backend._is_pip_gen_valid, gen))
        assert await asyncio.to_thread(close_entered.wait, 2.0)
        assert stale_drv.is_connected is False
        close_release.set()
        assert await check_task is False
    finally:
        close_release.set()
        reg.terminate_all_sync()


async def test_r7_05_normal_finish_releases_lease_off_loop_and_honors_retry_deadline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Slow 260ms DesktopLease.release() during close finalization MUST run off-loop and respect 80ms retry."""
    from icode_computer_use.lease import DesktopLease

    orig_release = DesktopLease.release
    release_on_main: list[bool] = []

    def _slow_release(self: DesktopLease) -> None:
        if self.held:
            release_on_main.append(threading.current_thread() is threading.main_thread())
            time.sleep(0.26)
        orig_release(self)

    reg = ComputerRegistry(
        factory=lambda _o, _c: FakeDriver(),
        config=ComputerConfig(lease_dir=str(tmp_path / "leases"), start_timeout=0.08, close_timeout=1.0),
    )
    owner = Owner(("r7-05", "session", ""), "session", 0.0)
    try:
        await reg.run(owner, lambda d: d.list_apps())
        inst = reg._slots[owner.key].current
        assert inst is not None
        monkeypatch.setattr(DesktopLease, "release", _slow_release)
        reg._begin_close(reg._slots[owner.key], inst)

        t0 = time.monotonic()
        timer_elapsed = 0.0

        async def _timer() -> None:
            nonlocal timer_elapsed
            await asyncio.sleep(0.035)
            timer_elapsed = time.monotonic() - t0

        t_timer = asyncio.create_task(_timer())
        with pytest.raises(ComputerError) as exc:
            await reg.run(owner, lambda d: d.list_apps())
        retry_elapsed = time.monotonic() - t0
        await t_timer

        assert exc.value.code == "timeout"
        assert retry_elapsed < 0.19, f"80ms retry waited for 260ms lease release: {retry_elapsed:.3f}s"
        assert timer_elapsed < 0.14, f"35ms timer stalled on lease release: {timer_elapsed:.3f}s"
        await asyncio.sleep(0.25)
        assert release_on_main == [False]
    finally:
        monkeypatch.setattr(DesktopLease, "release", orig_release)
        reg.terminate_all_sync()


async def test_r7_06_thread_creation_failure_never_sticks_acquiring_or_starting_bridge(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Thread.start() RuntimeError MUST NOT stick domain.acquiring=True or driver._starting_bridge=True."""
    real_start = threading.Thread.start

    def _fail_thread(name: str) -> Any:
        def _wrapped(self: threading.Thread) -> None:
            if self.name == name:
                raise RuntimeError("can't start new thread")
            real_start(self)

        return _wrapped

    # 1. Lease acquire thread-start failure MUST clear domain.acquiring so subsequent retries succeed!
    reg = ComputerRegistry(
        factory=lambda _o, _c: FakeDriver(),
        config=ComputerConfig(lease_dir=str(tmp_path / "leases"), close_timeout=0.1),
    )
    owner = Owner(("r7-06", "session", ""), "session", 0.0)
    try:
        with monkeypatch.context() as mp:
            mp.setattr(threading.Thread, "start", _fail_thread("cua-lease-acquire"))
            with pytest.raises(RuntimeError, match="can't start new thread"):
                await reg.run(owner, lambda d: d.list_apps())
        assert all(not dom.acquiring for dom in reg._domains._domains.values())
        await reg.run(owner, lambda d: d.list_apps())
    finally:
        reg.terminate_all_sync()

    # 2. Control monitor thread-start failure MUST NOT leave _starting_bridge=True or block finalization!
    releases = 0

    def _rel() -> None:
        nonlocal releases
        releases += 1

    drv = cb.ChildSessionDriver(
        FakeDriver(),
        ctrl_conn=_CtrlStub(),  # type: ignore[arg-type]
        worker_pid=7654321,
        scratch_dir=tmp_path / "sc-r7-06",
        close_timeout=0.1,
        release_pip=_rel,
        is_pid_alive=lambda _p: False,
    )
    with monkeypatch.context() as mp:
        mp.setattr(threading.Thread, "start", _fail_thread("cua-child-ctrl-mon"))
        with pytest.raises(RuntimeError, match="can't start new thread"):
            await drv.start()
    assert drv._starting_bridge is False
    drv.terminate_sync()
    drv.finalize_exit()
    assert drv.is_open is False
    assert releases == 1


async def test_r7_07_post_spawn_popen_file_not_found_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """FileNotFoundError raised AFTER Popen returns (in communicate/__exit__) MUST fail closed with zero fallback."""
    monkeypatch.setattr(cb, "_platform", lambda: "win32")
    monkeypatch.setattr(launcher, "_platform", lambda: "win32")
    monkeypatch.delenv("CI", raising=False)

    class _PostSpawnFNFProc:
        returncode = 0

        def __init__(self, *_a: Any, **_k: Any) -> None:
            pass

        def __enter__(self) -> Self:
            return self

        def __exit__(self, *_a: object) -> None:
            raise FileNotFoundError(2, "simulated teardown I/O failure")

        def communicate(self, *_a: Any, **_k: Any) -> tuple[str, str]:
            return ("RUNEX_OK:simulated\n", "")

    def _dispatch(**_kw: Any) -> Any:
        launcher._launch_via_task_scheduler(
            task_name="icode-cua-worker-sim",
            exe_path="sim",
            arguments="",
            working_dir="",
            target_session_id=2,
            timeout_s=1.0,
        )
        raise AssertionError("unreachable")

    monkeypatch.setattr(launcher.subprocess, "Popen", _PostSpawnFNFProc)
    backend = cb.ChildSessionBackend(
        bridge_factory=lambda *a, **k: FakeDriver(),
        probe_fn=_ready_status,
        pip_factory=lambda _d, cb_fn: _PipStub(child_sid=2, on_disconnect=cb_fn),
        bootstrap_fn=_dispatch,
    )
    owner = Owner(("r7-07", "session", ""), "session", 0.0)
    try:
        with pytest.raises(ComputerError) as exc:
            await backend.prepare_target(owner, ComputerConfig(isolation="auto", lease_dir=str(tmp_path / "leases")))
        assert exc.value.code == "unavailable"
        assert backend.fallback_reason(owner.key) == ""
    finally:
        backend.close_sync()


async def test_r7_08_prep_lock_deadline_orphan_prune_and_resolve_access_denied(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify prep-lock respects deadline, orphan release prunes retired backends, and resolve_isolation fails closed."""
    from dataclasses import replace

    from icode_computer_use.lease import DesktopLease
    from icode_computer_use.sessions.backend import LocalSessionBackend

    # 1. Holding _prep_lock beyond deadline MUST time out before dispatching bootstrap!
    monkeypatch.setattr(cb, "_platform", lambda: "win32")
    monkeypatch.delenv("CI", raising=False)
    boot_calls = 0

    def _boot(**_kw: Any) -> _HandleStub:
        nonlocal boot_calls
        boot_calls += 1
        return _HandleStub(tmp_path)

    backend = cb.ChildSessionBackend(
        bridge_factory=lambda *a, **k: FakeDriver(),
        probe_fn=_ready_status,
        pip_factory=lambda _d, cb_fn: _PipStub(child_sid=2, on_disconnect=cb_fn),
        bootstrap_fn=_boot,
    )
    lock = backend._get_prep_lock()
    await lock.acquire()
    loop = asyncio.get_running_loop()
    loop.call_later(0.20, lock.release)
    t0 = time.monotonic()
    try:
        with pytest.raises(ComputerError) as exc:
            await backend.prepare_target(
                Owner(("r7-08-lock", "session", ""), "session", 0.0),
                ComputerConfig(isolation="child", lease_dir=str(tmp_path / "l1")),
                deadline=t0 + 0.05,
            )
        elapsed = time.monotonic() - t0
        assert exc.value.code == "timeout"
        assert elapsed < 0.15, f"prepare_target waited past deadline on _prep_lock: {elapsed:.3f}s"
        assert boot_calls == 0
    finally:
        await asyncio.sleep(0.18)
        backend.close_sync()

    # 2. Orphan lease.acquire() completion MUST schedule prune and close retired backends!
    class _SpyBackend(LocalSessionBackend):
        def __init__(self) -> None:
            self.closes = 0

        def close_sync(self) -> None:
            self.closes += 1

    orig_acq = DesktopLease.acquire
    orig_rel = DesktopLease.release
    acq_started = threading.Event()
    acq_allow = threading.Event()
    rel_done = threading.Event()

    def _delayed_acq(self: DesktopLease, owner_s: str) -> None:
        acq_started.set()
        acq_allow.wait(timeout=3.0)
        orig_acq(self, owner_s)

    def _spy_rel(self: DesktopLease) -> None:
        orig_rel(self)
        rel_done.set()

    monkeypatch.setattr(DesktopLease, "acquire", _delayed_acq)
    monkeypatch.setattr(DesktopLease, "release", _spy_rel)
    old_backend = _SpyBackend()
    reg = ComputerRegistry(
        factory=lambda _o, _c: FakeDriver(),
        session_backend=old_backend,
        resource_resolver=lambda o, _c: f"test:{o.key[0]}",
        config=ComputerConfig(lease_dir=str(tmp_path / "l2"), start_timeout=0.05),
    )
    try:
        t_run = asyncio.create_task(reg.run(Owner(("r7-08-b", "session", ""), "session", 0.0), lambda d: d.list_apps()))
        assert await asyncio.to_thread(acq_started.wait, 2.0)
        reg.configure(session_backend=LocalSessionBackend())
        with pytest.raises(ComputerError) as exc2:
            await t_run
        assert exc2.value.code == "timeout"
        acq_allow.set()
        assert await asyncio.to_thread(rel_done.wait, 2.0)
        await asyncio.sleep(0.08)
        assert reg._domains._domains == {}
        assert reg._domains._retired_backends == []
        assert old_backend.closes == 1
    finally:
        acq_allow.set()
        monkeypatch.setattr(DesktopLease, "acquire", orig_acq)
        monkeypatch.setattr(DesktopLease, "release", orig_rel)
        reg.terminate_all_sync()

    # 3. resolve_isolation_mode() on service_state='access_denied' MUST fail closed in both auto and child!
    denied_snap = replace(_ready_status(), service_state="access_denied", prerequisites_ready=False, reason="denied")
    for mode in ("auto", "child"):
        with pytest.raises(ComputerError) as exc3:
            iso.resolve_isolation_mode(mode, denied_snap, backend_available=True)
        assert exc3.value.code == "permission_denied"
