# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""Real Win32 Named Pipe IPC, policy clamping, bridge, and disconnect-cleanup end-to-end tests."""

from __future__ import annotations

import json
import secrets
import sys
import threading
from pathlib import Path
from typing import Any

import pytest

from icode_computer_use.policy import ComputerConfig, Owner
from icode_computer_use.protocol import ComputerError, NormalizedStep
from icode_computer_use.runtime import ComputerRegistry
from icode_computer_use.sessions.bridge import create_pipe_bridge_driver
from icode_computer_use.sessions.win_pipe import (
    accept_pipe_client,
    client_send_handshake,
    connect_pipe_client,
    create_server_pipe,
    current_session_id,
    generate_auth_token,
    pipe_full_path,
    read_private_token,
    server_verify_handshake,
    write_private_token,
)
from icode_computer_use.sessions.worker import SessionWorker, clamp_rpc_request

_MINI_HELPER_SCRIPT = """
import json, sys
log_path = sys.argv[1]
def log(msg):
    with open(log_path, "a", encoding="utf-8") as f:
        f.write(json.dumps(msg) + "\\n")
for raw in sys.stdin:
    req = json.loads(raw)
    rid = req.get("id", 0)
    method = req.get("method", "")
    log({"method": method, "params": req.get("params", {})})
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
            "result": {
                "state": {"platform": "windows", "windows": [], "elements": []},
                "windows": [],
            },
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


def test_clamp_rpc_request_enforces_worker_policy_fail_closed() -> None:
    worker_cfg = ComputerConfig(
        block_system_input=True,
        allow_elevated=False,
        allow_agent_host=False,
        blocked_apps=frozenset({"cmd", "powershell"}),
        allowed_apps=frozenset({"notepad", "calc"}),
        blocked_hotkeys=frozenset({"alt+f4"}),
    )

    # Host tries to escalate privileges, drop blocked apps, and expand allowed apps.
    hello_req = (
        json.dumps(
            {
                "id": 1,
                "method": "hello",
                "params": {
                    "allow_elevated": True,
                    "allow_agent_host": True,
                    "blocked_apps": ["keepass"],
                    "allowed_apps": ["notepad", "chrome"],
                    "blocked_hotkeys": ["ctrl+alt+delete"],
                },
            }
        ).encode("utf-8")
        + b"\n"
    )
    fwd, err = clamp_rpc_request(hello_req, worker_cfg)
    assert err is None and fwd is not None
    clamped = json.loads(fwd.decode("utf-8"))["params"]
    assert clamped["allow_elevated"] is False
    assert clamped["allow_agent_host"] is False
    assert set(clamped["blocked_apps"]) == {"cmd", "powershell", "keepass"}
    assert clamped["allowed_apps"] == ["notepad"]
    assert set(clamped["blocked_hotkeys"]) == {"alt+f4", "ctrl+alt+delete"}

    # Disjoint allowed_apps intersection MUST fail closed (never send [] which means allow-all).
    disjoint_req = (
        json.dumps({"id": 2, "method": "hello", "params": {"allowed_apps": ["chrome"]}}).encode("utf-8") + b"\n"
    )
    fwd2, err2 = clamp_rpc_request(disjoint_req, worker_cfg)
    assert fwd2 is None and err2 is not None
    err_obj = json.loads(err2.decode("utf-8"))
    assert err_obj["ok"] is False and err_obj["error"]["code"] == "blocked"

    # act & app clamp block_system_input (OR) and allow_elevated (AND).
    act_req = (
        json.dumps(
            {"id": 3, "method": "act", "params": {"block_system_input": False, "allow_elevated": True, "steps": []}}
        ).encode("utf-8")
        + b"\n"
    )
    fwd3, err3 = clamp_rpc_request(act_req, worker_cfg)
    assert err3 is None and fwd3 is not None
    act_params = json.loads(fwd3.decode("utf-8"))["params"]
    assert act_params["block_system_input"] is True
    assert act_params["allow_elevated"] is False

    app_req = (
        json.dumps({"id": 4, "method": "app", "params": {"action": "focus", "allow_elevated": True}}).encode("utf-8")
        + b"\n"
    )
    fwd4, err4 = clamp_rpc_request(app_req, worker_cfg)
    assert err4 is None and fwd4 is not None
    assert json.loads(fwd4.decode("utf-8"))["params"]["allow_elevated"] is False


def test_pipe_name_and_token_file_validation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert pipe_full_path("child-01.test") == r"\\.\pipe\icode-cua-child-01.test"
    for bad in ("", "../escape", "bad/name", "a\\b", "bad name"):
        with pytest.raises(ComputerError) as exc:
            pipe_full_path(bad)
        assert exc.value.code == "bad_request"

    token_path = tmp_path / "tok.txt"
    token = generate_auth_token()
    write_private_token(token_path, token)
    assert read_private_token(token_path) == token

    short_path = tmp_path / "short.txt"
    short_path.write_text("too-short\n", encoding="ascii")
    with pytest.raises(ComputerError) as short_exc:
        read_private_token(short_path)
    assert short_exc.value.code == "permission_denied"

    orig_is_junction = Path.is_junction
    monkeypatch.setattr(Path, "is_junction", lambda self: self == token_path or orig_is_junction(self))
    with pytest.raises(ComputerError) as junc_exc:
        read_private_token(token_path)
    assert junc_exc.value.code == "permission_denied"


@pytest.mark.skipif(sys.platform != "win32", reason="Win32 Named Pipes are Windows-only")
def test_win32_pipe_squatting_bad_token_and_session_mismatch_rejected() -> None:
    pipe_id = f"sec-{secrets.token_hex(6)}"
    srv = create_server_pipe(pipe_id)
    try:
        # FILE_FLAG_FIRST_PIPE_INSTANCE blocks squatting on the same pipe name.
        with pytest.raises(ComputerError) as squat:
            create_server_pipe(pipe_id)
        assert squat.value.code == "permission_denied"

        # Wrong token fails closed on both sides.
        good_token = generate_auth_token()
        srv_err: list[BaseException] = []

        def _accept_and_auth(expected_sid: int | None) -> None:
            try:
                accept_pipe_client(srv, timeout_s=5.0)
                server_verify_handshake(srv, good_token, expected_session_id=expected_sid)
            except BaseException as exc:  # noqa: BLE001
                srv_err.append(exc)

        t = threading.Thread(target=_accept_and_auth, args=(None,), daemon=True)
        t.start()
        cli = connect_pipe_client(pipe_id)
        try:
            with pytest.raises(ComputerError) as cli_exc:
                client_send_handshake(cli, generate_auth_token())
            assert cli_exc.value.code == "permission_denied"
        finally:
            cli.close()
        t.join(timeout=5.0)
        assert srv_err and isinstance(srv_err[0], ComputerError) and srv_err[0].code == "permission_denied"
    finally:
        srv.close()

    # Session ID mismatch fails closed even with a valid token.
    pipe_id2 = f"sid-{secrets.token_hex(6)}"
    srv2 = create_server_pipe(pipe_id2)
    try:
        good_token = generate_auth_token()
        wrong_sid = current_session_id() + 999
        srv_err2: list[BaseException] = []

        def _accept_wrong_sid() -> None:
            try:
                accept_pipe_client(srv2, timeout_s=5.0)
                server_verify_handshake(srv2, good_token, expected_session_id=wrong_sid)
            except BaseException as exc:  # noqa: BLE001
                srv_err2.append(exc)

        t2 = threading.Thread(target=_accept_wrong_sid, daemon=True)
        t2.start()
        cli2 = connect_pipe_client(pipe_id2)
        try:
            with pytest.raises(ComputerError):
                client_send_handshake(cli2, good_token)
        finally:
            cli2.close()
        t2.join(timeout=5.0)
        assert srv_err2 and isinstance(srv_err2[0], ComputerError) and srv_err2[0].code == "permission_denied"
    finally:
        srv2.close()


@pytest.mark.skipif(sys.platform != "win32", reason="Win32 Named Pipes are Windows-only")
async def test_end_to_end_registry_pipe_bridge_worker_and_disconnect_cleanup(tmp_path: Path) -> None:
    """Real HelperDriver -> bridge subprocess -> Win32 Named Pipe -> SessionWorker -> JSONL helper."""
    helper_script = tmp_path / "mini_helper.py"
    helper_script.write_text(_MINI_HELPER_SCRIPT, encoding="utf-8")

    # 1. Clean lifecycle + worker-side policy clamping end-to-end.
    log_clean = tmp_path / "clean.log"
    pipe_clean = f"e2e-{secrets.token_hex(6)}"
    token_file = tmp_path / "e2e.token"
    token = generate_auth_token()
    write_private_token(token_file, token)

    worker_cfg = ComputerConfig(block_system_input=True, allow_elevated=False, session_idle_seconds=0.0)
    worker = SessionWorker(
        pipe_clean,
        token,
        config=worker_cfg,
        helper_argv=[sys.executable, "-u", str(helper_script), str(log_clean)],
        expected_client_session_id=current_session_id(),
    )
    worker_result: list[Any] = []
    worker_thread = threading.Thread(
        target=lambda: worker_result.append(worker.serve_once(accept_timeout_s=10.0)), daemon=True
    )
    worker_thread.start()
    assert worker.ready_event.wait(timeout=5.0)

    host_cfg = ComputerConfig(
        lease_dir=str(tmp_path / "leases"),
        block_system_input=False,
        allow_elevated=True,
        session_idle_seconds=0.0,
    )
    reg = ComputerRegistry(
        factory=lambda owner, cfg: create_pipe_bridge_driver(owner, cfg, pipe_id=pipe_clean, token_file=token_file),
        config=host_cfg,
        resource_resolver=lambda _o, _c: "child:e2e",
    )
    owner = Owner(("s-e2e", "session", ""), "session", 0.0)
    try:
        apps = await reg.run(owner, lambda d: d.list_apps())
        assert apps.state.platform == "windows"
        outcome = await reg.run(owner, lambda d: d.act([NormalizedStep("wait", timeout_ms=50)]))
        assert outcome.batch_complete
    finally:
        await reg.close(owner.key)

    worker_thread.join(timeout=10.0)
    assert not worker_thread.is_alive()
    assert worker_result and worker_result[0].forwarded_requests >= 3

    entries = [json.loads(line) for line in log_clean.read_text(encoding="utf-8").splitlines() if line.strip()]
    hello_entry = next(e for e in entries if e["method"] == "hello")
    act_entry = next(e for e in entries if e["method"] == "act")
    # Worker clamped host's allow_elevated=True -> False and block_system_input=False -> True!
    assert hello_entry["params"]["allow_elevated"] is False
    assert act_entry["params"]["block_system_input"] is True
    assert any(e["method"] == "shutdown" for e in entries)

    # 2. Abrupt disconnect (terminate_all_sync kills bridge) MUST trigger remote cancel + release + shutdown!
    log_drop = tmp_path / "drop.log"
    pipe_drop = f"drop-{secrets.token_hex(6)}"
    token_file2 = tmp_path / "drop.token"
    token2 = generate_auth_token()
    write_private_token(token_file2, token2)

    worker2 = SessionWorker(
        pipe_drop,
        token2,
        config=worker_cfg,
        helper_argv=[sys.executable, "-u", str(helper_script), str(log_drop)],
    )
    worker2_res: list[Any] = []
    wt2 = threading.Thread(target=lambda: worker2_res.append(worker2.serve_once(accept_timeout_s=10.0)), daemon=True)
    wt2.start()
    assert worker2.ready_event.wait(timeout=5.0)

    reg2 = ComputerRegistry(
        factory=lambda owner, cfg: create_pipe_bridge_driver(owner, cfg, pipe_id=pipe_drop, token_file=token_file2),
        config=host_cfg,
        resource_resolver=lambda _o, _c: "child:drop",
    )
    owner2 = Owner(("s-drop", "session", ""), "session", 0.0)
    await reg2.run(owner2, lambda d: d.list_apps())
    # Forcefully kill local bridge subprocess without sending shutdown RPC.
    reg2.terminate_all_sync()

    wt2.join(timeout=10.0)
    assert not wt2.is_alive()
    assert worker2_res and worker2_res[0].cleanup_attempted is True
    assert worker2_res[0].helper_exited is True
    drop_methods = [json.loads(line)["method"] for line in log_drop.read_text(encoding="utf-8").splitlines() if line]
    assert "cancel" in drop_methods
    assert "release_held_inputs" in drop_methods
    assert "shutdown" in drop_methods


@pytest.mark.skipif(sys.platform != "win32", reason="Win32 Named Pipes are Windows-only")
def test_delayed_read_last_frame_delivery_bridge_eof_drain_and_worker_lease(tmp_path: Path) -> None:
    """P1-01 & P0-04: Delayed client reads receive final shutdown reply; worker holds target lease until helper exits."""
    import io
    import time

    from icode_computer_use.sessions.bridge import run_stdio_bridge

    helper_script = tmp_path / "mini_helper.py"
    helper_script.write_text(_MINI_HELPER_SCRIPT, encoding="utf-8")
    log_path = tmp_path / "flush.log"
    pipe_id = f"flush-{secrets.token_hex(6)}"
    token = generate_auth_token()
    lease_dir = tmp_path / "worker-leases"

    worker = SessionWorker(
        pipe_id,
        token,
        config=ComputerConfig(session_idle_seconds=0.0),
        helper_argv=[sys.executable, "-u", str(helper_script), str(log_path)],
        resource_id="child:flush",
        worker_lease_dir=lease_dir,
        cleanup_grace_s=2.0,
    )
    res: list[Any] = []
    wt = threading.Thread(target=lambda: res.append(worker.serve_once(accept_timeout_s=10.0)), daemon=True)
    wt.start()
    assert worker.ready_event.wait(timeout=5.0)

    # P0-04: A second worker on the same target resource_id fails fast with lease_busy while the first is live.
    contender = SessionWorker(
        f"contend-{secrets.token_hex(6)}",
        token,
        resource_id="child:flush",
        worker_lease_dir=lease_dir,
    )
    with pytest.raises(ComputerError) as busy:
        contender.serve_once(accept_timeout_s=1.0)
    assert busy.value.code == "lease_busy"

    # P1-01: Send shutdown, delay reading on the client, and verify final shutdown frame is NOT lost.
    cli = connect_pipe_client(pipe_id)
    try:
        client_send_handshake(cli, token)
        cli.write_all(b'{"id":1,"method":"shutdown","params":{}}\n')
        time.sleep(0.15)
        reply = cli.read_line(max_bytes=65536, timeout_ms=3000)
        assert reply is not None
        parsed = json.loads(reply.decode("utf-8"))
        assert parsed["ok"] is True and parsed["result"]["shutdown"] is True
    finally:
        cli.close()

    wt.join(timeout=10.0)
    assert not wt.is_alive()
    assert res and res[0].shutdown_confirmed is True and res[0].helper_exited is True

    # Verify bridge drains final shutdown reply even when local stdin immediately hits EOF after shutdown.
    pipe_b = f"eof-{secrets.token_hex(6)}"
    tok_file = tmp_path / "eof.token"
    write_private_token(tok_file, token)
    worker_b = SessionWorker(
        pipe_b,
        token,
        config=ComputerConfig(session_idle_seconds=0.0),
        helper_argv=[sys.executable, "-u", str(helper_script), str(tmp_path / "eof.log")],
        resource_id="child:flush",
        worker_lease_dir=lease_dir,
    )
    res_b: list[Any] = []
    wt_b = threading.Thread(target=lambda: res_b.append(worker_b.serve_once(accept_timeout_s=10.0)), daemon=True)
    wt_b.start()
    assert worker_b.ready_event.wait(timeout=5.0)

    stdin_buf = io.BytesIO(b'{"id":9,"method":"shutdown","params":{}}\n')
    stdout_buf = io.BytesIO()
    rc = run_stdio_bridge(pipe_b, tok_file, stdin=stdin_buf, stdout=stdout_buf, drain_grace_s=3.0)
    wt_b.join(timeout=10.0)
    assert rc == 0
    out_text = stdout_buf.getvalue().decode("utf-8").strip()
    assert out_text and json.loads(out_text)["result"]["shutdown"] is True
    assert res_b and res_b[0].shutdown_confirmed is True and res_b[0].helper_exited is True


@pytest.mark.skipif(sys.platform != "win32", reason="Win32 Named Pipes are Windows-only")
def test_worker_terminates_bounded_when_helper_ignores_shutdown(tmp_path: Path) -> None:
    """P0-03 & P1-03: Wedged helper that ignores shutdown is force-terminated within cleanup_grace_s."""
    import time

    stuck_script = tmp_path / "stuck_helper.py"
    stuck_script.write_text("import time\nwhile True:\n    time.sleep(0.5)\n", encoding="utf-8")
    pipe_id = f"stuck-{secrets.token_hex(6)}"
    token = generate_auth_token()

    worker = SessionWorker(
        pipe_id,
        token,
        config=ComputerConfig(session_idle_seconds=0.0),
        helper_argv=[sys.executable, "-u", str(stuck_script)],
        cleanup_grace_s=0.25,
    )
    res: list[Any] = []
    wt = threading.Thread(target=lambda: res.append(worker.serve_once(accept_timeout_s=10.0)), daemon=True)
    wt.start()
    assert worker.ready_event.wait(timeout=5.0)

    cli = connect_pipe_client(pipe_id)
    try:
        client_send_handshake(cli, token)
        cli.write_all(b'{"id":1,"method":"list_apps","params":{}}\n')
        time.sleep(0.1)
    finally:
        started_stop = time.monotonic()
        cli.close()

    wt.join(timeout=5.0)
    elapsed = time.monotonic() - started_stop
    assert not wt.is_alive()
    assert elapsed < 4.5
    assert res and res[0].tree_terminated is True and res[0].helper_exited is True
    assert res[0].shutdown_confirmed is False


@pytest.mark.skipif(sys.platform != "win32", reason="Win32 Named Pipes are Windows-only")
def test_worker_flushes_delayed_error_reply_and_breaks_wedged_full_stdin(tmp_path: Path) -> None:
    """P0-03 & P1-01: Full proc.stdin + client disconnect terminates within grace; delayed error replies flush intact."""
    import time

    # 1. Delayed error reply (disjoint allowed_apps -> immediate worker error frame) is NOT lost on close.
    helper_script = tmp_path / "mini_helper.py"
    helper_script.write_text(_MINI_HELPER_SCRIPT, encoding="utf-8")
    pipe_err = f"errflush-{secrets.token_hex(6)}"
    token = generate_auth_token()
    worker_err = SessionWorker(
        pipe_err,
        token,
        config=ComputerConfig(allowed_apps=frozenset({"notepad"}), session_idle_seconds=0.0),
        helper_argv=[sys.executable, "-u", str(helper_script), str(tmp_path / "err.log")],
        resource_id="child:errflush",
        worker_lease_dir=tmp_path / "wleases",
    )
    wt_err = threading.Thread(target=lambda: worker_err.serve_once(accept_timeout_s=10.0), daemon=True)
    wt_err.start()
    assert worker_err.ready_event.wait(timeout=5.0)

    cli_err = connect_pipe_client(pipe_err)
    try:
        client_send_handshake(cli_err, token)
        cli_err.write_all(b'{"id":7,"method":"hello","params":{"allowed_apps":["chrome"]}}\n')
        cli_err.write_all(b'{"id":8,"method":"shutdown","params":{}}\n')
        time.sleep(0.15)
        r1 = cli_err.read_line(max_bytes=65536, timeout_ms=3000)
        assert r1 is not None and json.loads(r1.decode("utf-8"))["error"]["code"] == "blocked"
    finally:
        cli_err.close()
    wt_err.join(timeout=10.0)
    assert not wt_err.is_alive()

    # 2. P0-03: Helper never reads stdin -> fill OS pipe buffer so t_in blocks on proc.stdin -> disconnect client.
    never_read = tmp_path / "never_read.py"
    never_read.write_text("import time\nwhile True:\n    time.sleep(1.0)\n", encoding="utf-8")
    pipe_full = f"fullstdin-{secrets.token_hex(6)}"
    worker_full = SessionWorker(
        pipe_full,
        token,
        config=ComputerConfig(session_idle_seconds=0.0),
        helper_argv=[sys.executable, "-u", str(never_read)],
        resource_id="child:fullstdin",
        worker_lease_dir=tmp_path / "wleases",
        cleanup_grace_s=0.2,
    )
    res_full: list[Any] = []
    wt_full = threading.Thread(
        target=lambda: res_full.append(worker_full.serve_once(accept_timeout_s=10.0)), daemon=True
    )
    wt_full.start()
    assert worker_full.ready_event.wait(timeout=5.0)

    cli_full = connect_pipe_client(pipe_full)
    try:
        client_send_handshake(cli_full, token)
        # Push >128 KiB to fill Windows child stdin pipe buffer so worker's t_in wedges inside write_framed_line.
        big_pad = "x" * 16000
        frame = json.dumps({"id": 1, "method": "list_apps", "params": {"pad": big_pad}}).encode("utf-8") + b"\n"
        for _ in range(10):
            cli_full.write_all(frame, timeout_ms=1000)
    except OSError, TimeoutError:
        pass
    finally:
        t0 = time.monotonic()
        cli_full.close()

    wt_full.join(timeout=5.0)
    elapsed = time.monotonic() - t0
    assert not wt_full.is_alive()
    assert elapsed < 4.5
    assert res_full and res_full[0].tree_terminated is True and res_full[0].helper_exited is True


def test_survivor_reaper_keeps_lease_on_probe_error_and_write_all_honors_lock_timeout() -> None:
    """P0-04 & P1-02: Reaper never releases lease on liveness exception; write_all honors timeout under lock contention."""
    import time
    from types import SimpleNamespace

    from icode_computer_use.sessions.win_pipe import Win32PipeConn

    released = threading.Event()
    calls = 0

    class _FlakyProc:
        @property
        def alive(self) -> bool:
            nonlocal calls
            calls += 1
            if calls <= 2:
                raise OSError("transient liveness query error")
            return False

    SessionWorker._arm_survivor_lease_reaper(_FlakyProc(), SimpleNamespace(release=released.set))  # type: ignore[arg-type]
    # Must NOT release during the first failing probes, then release once alive cleanly returns False.
    assert released.wait(timeout=2.0)
    assert calls >= 3

    # write_all must fail fast with TimeoutError when _write_lock is held beyond timeout_ms.
    dummy_conn = Win32PipeConn(0, is_server=False)
    dummy_conn._write_lock.acquire()
    try:
        t0 = time.monotonic()
        with pytest.raises(TimeoutError):
            dummy_conn.write_all(b"hello\n", timeout_ms=30)
        assert (time.monotonic() - t0) < 0.25
    finally:
        dummy_conn._write_lock.release()


@pytest.mark.skipif(sys.platform != "win32", reason="PoC verify-parallel uses Win32 APIs")
async def test_child_session_poc_verify_parallel_rejects_serialized_execution(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """P1-04: verify-parallel MUST fail on strictly serialized execution and pass on true concurrent execution."""
    import asyncio
    import importlib.util

    from fake_driver import FakeDriver

    spec = importlib.util.spec_from_file_location(
        "child_session_poc", Path(__file__).resolve().parents[1] / "scripts" / "child_session_poc.py"
    )
    assert spec is not None and spec.loader is not None
    poc = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(poc)

    serial_lock = asyncio.Lock()

    class _TimedDriver(FakeDriver):
        def __init__(self, *, serialized: bool) -> None:
            super().__init__()
            self._serialized = serialized

        async def wait(self, request: Any) -> Any:
            if self._serialized:
                async with serial_lock:
                    await asyncio.sleep(request.timeout_ms / 1000.0)
            else:
                await asyncio.sleep(request.timeout_ms / 1000.0)
            return await super().wait(request)

    monkeypatch.setattr(poc, "current_session_id", lambda: 1)
    monkeypatch.setattr(poc, "_child_session_id", lambda: (True, 2, 0))
    monkeypatch.setattr(
        poc.ComputerConfig,
        "from_env",
        classmethod(lambda cls: ComputerConfig(lease_dir=str(tmp_path / "poc-leases"), session_idle_seconds=0.0)),
    )

    class _StaticUser32:
        def GetForegroundWindow(self) -> int:
            return 42

        def GetCursorPos(self, ptr: Any) -> int:
            ptr._obj.x = ptr._obj.y = 10
            return 1

    real_windll = poc.ctypes.WinDLL
    monkeypatch.setattr(
        poc.ctypes,
        "WinDLL",
        lambda name, *a, **kw: _StaticUser32() if name == "user32" else real_windll(name, *a, **kw),
    )

    # 1. Strictly serialized drivers MUST fail with non-zero exit code.
    monkeypatch.setattr(poc, "create_helper_driver", lambda _o, _c: _TimedDriver(serialized=True))
    monkeypatch.setattr(poc, "create_pipe_bridge_driver", lambda _o, _c, **_kw: _TimedDriver(serialized=True))
    rc_serial = await poc._verify_parallel("p", tmp_path / "t", "child:01")
    assert rc_serial == 1

    # 2. Truly parallel drivers pass and forward expected_server_session_id=child_sid.
    seen_server_sids: list[int | None] = []

    def _capture_bridge(_o: Any, _c: Any, **kw: Any) -> Any:
        seen_server_sids.append(kw.get("expected_server_session_id"))
        return _TimedDriver(serialized=False)

    monkeypatch.setattr(poc, "create_helper_driver", lambda _o, _c: _TimedDriver(serialized=False))
    monkeypatch.setattr(poc, "create_pipe_bridge_driver", _capture_bridge)
    rc_parallel = await poc._verify_parallel("p", tmp_path / "t", "child:01")
    assert rc_parallel == 0
    assert seen_server_sids == [2]

    # 3. Real Win32 GetNamedPipeServerSessionId check in bridge fails closed on mismatched server session.
    import io

    from icode_computer_use.sessions.bridge import run_stdio_bridge

    pipe_sid = f"srv-sid-{secrets.token_hex(6)}"
    tok_path = tmp_path / "srv-sid.token"
    tok = generate_auth_token()
    write_private_token(tok_path, tok)
    srv = create_server_pipe(pipe_sid)
    accepted = threading.Event()
    try:
        accept_err: list[BaseException] = []

        def _accept() -> None:
            try:
                accept_pipe_client(srv, timeout_s=5.0)
                accepted.set()
            except BaseException as exc:  # noqa: BLE001
                accept_err.append(exc)

        t = threading.Thread(target=_accept, daemon=True)
        t.start()
        with pytest.raises(ComputerError) as srv_err:
            run_stdio_bridge(
                pipe_sid,
                tok_path,
                stdin=io.BytesIO(),
                stdout=io.BytesIO(),
                expected_server_session_id=current_session_id() + 777,
            )
        assert srv_err.value.code == "permission_denied"
        t.join(timeout=5.0)
    finally:
        srv.close()
