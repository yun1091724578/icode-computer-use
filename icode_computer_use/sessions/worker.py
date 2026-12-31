# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""Target-session worker hosting unmodified ``icode-cua-helper`` over an authenticated Win32 Named Pipe.

Runs inside an isolated Windows interactive session (e.g., RDP Child Session or VM), enforces
worker-side fail-closed policy clamping, holds an authoritative target-side execution lease until
the real native helper exits, and bounds all teardown paths under one coordinator deadline.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import shutil
import tempfile
import threading
import time
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

from ..helper._wire import FrameTooLargeError, iter_jsonl_frames, write_framed_line
from ..helper.process import ChildProcess, resolve_helper_argv, spawn_helper
from ..lease import DesktopLease, default_private_lease_dir, normalize_resource_id
from ..policy import ComputerConfig
from ..protocol import ComputerError
from .win_pipe import (
    Win32PipeConn,
    accept_pipe_client,
    create_server_pipe,
    server_verify_handshake,
)

MAX_INBOUND_REQ_BYTES: Final = 1024 * 1024  # 1 MiB ceiling matching native/cua-helper/src/main.rs
MAX_OUTBOUND_RESP_BYTES: Final = 32 * 1024 * 1024  # 32 MiB ceiling matching HelperDriver
_CLEANUP_BASE_ID: Final = 900_000_000


def _norm_tokens(values: Any) -> frozenset[str]:
    if not isinstance(values, (list, tuple, set, frozenset)):
        return frozenset()
    out: set[str] = set()
    for item in values:
        if isinstance(item, str) and (cleaned := item.strip().lower()):
            out.add(cleaned)
    return frozenset(out)


def _rpc_error_frame(req_id: Any, code: str, message: str) -> bytes:
    payload = {
        "id": req_id if isinstance(req_id, int) and not isinstance(req_id, bool) else 0,
        "ok": False,
        "error": {"code": code, "message": message},
    }
    return json.dumps(payload, separators=(",", ":")).encode("utf-8") + b"\n"


def clamp_rpc_request(raw_line: bytes, worker_config: ComputerConfig) -> tuple[bytes | None, bytes | None]:
    """Clamp one inbound JSONL RPC line against *worker_config* (fail-closed).

    Returns ``(forward_line, immediate_error_reply)``. Exactly one element is non-``None``.
    """
    try:
        msg = json.loads(raw_line.decode("utf-8"))
    except UnicodeDecodeError, json.JSONDecodeError:
        return None, _rpc_error_frame(0, "bad_request", "Malformed JSONL request.")
    if not isinstance(msg, dict):
        return None, _rpc_error_frame(0, "bad_request", "JSONL request must be an object.")
    req_id = msg.get("id")
    method = msg.get("method")
    params = msg.get("params")
    if not isinstance(method, str):
        return None, _rpc_error_frame(req_id, "bad_request", "Missing RPC method.")
    if not isinstance(params, dict):
        return raw_line, None

    mutated = False
    clamped = dict(params)
    if method == "hello":
        clamped["allow_elevated"] = bool(params.get("allow_elevated")) and worker_config.allow_elevated
        clamped["allow_agent_host"] = bool(params.get("allow_agent_host")) and worker_config.allow_agent_host
        clamped["blocked_apps"] = sorted(_norm_tokens(params.get("blocked_apps")) | worker_config.blocked_apps)
        clamped["blocked_hotkeys"] = sorted(_norm_tokens(params.get("blocked_hotkeys")) | worker_config.blocked_hotkeys)
        host_allowed = _norm_tokens(params.get("allowed_apps"))
        worker_allowed = worker_config.allowed_apps
        if host_allowed and worker_allowed:
            inter = host_allowed & worker_allowed
            if not inter:
                return None, _rpc_error_frame(
                    req_id,
                    "blocked",
                    "Worker and host allowed_apps intersection is empty (fail-closed).",
                )
            clamped["allowed_apps"] = sorted(inter)
        elif worker_allowed:
            clamped["allowed_apps"] = sorted(worker_allowed)
        elif host_allowed:
            clamped["allowed_apps"] = sorted(host_allowed)
        else:
            clamped["allowed_apps"] = []
        mutated = True
    elif method == "act":
        clamped["block_system_input"] = bool(params.get("block_system_input")) or worker_config.block_system_input
        clamped["allow_elevated"] = bool(params.get("allow_elevated")) and worker_config.allow_elevated
        mutated = True
    elif method == "app":
        clamped["allow_elevated"] = bool(params.get("allow_elevated")) and worker_config.allow_elevated
        mutated = True

    if not mutated:
        return raw_line, None
    out = dict(msg)
    out["params"] = clamped
    encoded = json.dumps(out, separators=(",", ":")).encode("utf-8") + b"\n"
    if len(encoded) > MAX_INBOUND_REQ_BYTES:
        return None, _rpc_error_frame(req_id, "bad_request", "Clamped RPC request exceeds maximum frame size.")
    return encoded, None


def worker_lease_filename(resource_id: str) -> str:
    canonical = normalize_resource_id(resource_id)
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]
    return f"worker-{digest}.lease.lock"


@dataclass(slots=True)
class WorkerSessionStats:
    peer_pid: int = 0
    peer_session_id: int = 0
    forwarded_requests: int = 0
    forwarded_responses: int = 0
    shutdown_forwarded: bool = False
    shutdown_confirmed: bool = False
    cleanup_attempted: bool = False
    cleanup_commands_sent: list[str] = field(default_factory=list)
    tree_terminated: bool = False
    helper_exited: bool = False


class SessionWorker:
    """Single-session authenticated Named Pipe worker bridging to unmodified ``icode-cua-helper``."""

    def __init__(
        self,
        pipe_id: str,
        auth_token: str,
        *,
        config: ComputerConfig | None = None,
        helper_argv: Sequence[str] | None = None,
        expected_client_session_id: int | None = None,
        resource_id: str | None = None,
        worker_lease_dir: Path | None = None,
        cleanup_grace_s: float = 2.0,
    ) -> None:
        self._pipe_id = pipe_id
        self._auth_token = auth_token
        self._config = config if config is not None else ComputerConfig.from_env()
        self._helper_argv = list(helper_argv) if helper_argv is not None else None
        self._expected_client_session_id = expected_client_session_id
        self._resource_id = normalize_resource_id(resource_id) if resource_id is not None else None
        self._worker_lease_dir = worker_lease_dir
        self._cleanup_grace_s = max(0.1, cleanup_grace_s)
        self._server: Win32PipeConn | None = None
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._done_event = threading.Event()
        self.ready_event = threading.Event()
        self.stats = WorkerSessionStats()

    def stop(self) -> None:
        self._stop_event.set()
        self._done_event.set()
        with self._lock:
            server = self._server
        if server is not None:
            server.close()

    def _acquire_worker_lease(self) -> DesktopLease:
        rid = self._resource_id or normalize_resource_id(f"worker:{self._pipe_id}")
        base_dir = (
            self._worker_lease_dir
            if self._worker_lease_dir is not None
            else (Path(self._config.lease_dir) if self._config.lease_dir else default_private_lease_dir())
        )
        lease = DesktopLease(base_dir, resource_id=rid, lock_name=worker_lease_filename(rid))
        lease.acquire(f"worker:{self._pipe_id}")
        return lease

    @staticmethod
    def _arm_survivor_lease_reaper(proc: ChildProcess, lease: DesktopLease) -> None:
        """Keep the target-side lease held until an unkilled helper is positively confirmed exited."""

        def _watch() -> None:
            while True:
                with contextlib.suppress(Exception):
                    if not proc.alive:
                        lease.release()
                        return
                time.sleep(0.05)

        threading.Thread(target=_watch, name="cua-worker-lease-reaper", daemon=True).start()

    def _spawn_emergency_sender(self, proc: ChildProcess, stdin_lock: threading.Lock) -> threading.Thread:
        """Send best-effort cancel/release/shutdown off the coordinator thread so wedged stdin cannot stall kill."""

        def _send() -> None:
            self.stats.cleanup_attempted = True
            if not proc.alive:
                return
            if not stdin_lock.acquire(timeout=min(0.1, self._cleanup_grace_s / 2)):
                return
            try:
                for offset, method in enumerate(("cancel", "release_held_inputs", "shutdown"), start=1):
                    if not proc.alive:
                        break
                    frame = (
                        json.dumps({"id": _CLEANUP_BASE_ID + offset, "method": method, "params": {}}).encode("utf-8")
                        + b"\n"
                    )
                    try:
                        write_framed_line(proc.stdin, frame)
                        self.stats.cleanup_commands_sent.append(method)
                    except OSError, ComputerError:
                        break
                with contextlib.suppress(OSError, ValueError):
                    proc.stdin.close()
            finally:
                stdin_lock.release()

        t = threading.Thread(target=_send, name="cua-worker-cleanup", daemon=True)
        t.start()
        return t

    def serve_once(self, *, accept_timeout_s: float = 15.0) -> WorkerSessionStats:
        """Create pipe, hold target execution lease, bridge to helper, and guarantee bounded exit."""
        worker_lease = self._acquire_worker_lease()
        server: Win32PipeConn | None = None
        log_dir: Path | None = None
        proc: ChildProcess | None = None
        stdin_lock = threading.Lock()
        shutdown_req_id: int | None = None
        responses_written = False
        try:
            server = create_server_pipe(self._pipe_id)
            with self._lock:
                self._server = server
            self.ready_event.set()

            accept_pipe_client(server, timeout_s=accept_timeout_s)
            peer_pid, peer_sid = server_verify_handshake(
                server, self._auth_token, expected_session_id=self._expected_client_session_id
            )
            self.stats.peer_pid = peer_pid
            self.stats.peer_session_id = peer_sid

            argv = resolve_helper_argv(self._helper_argv, self._config.helper_path)
            log_dir = Path(tempfile.mkdtemp(prefix="icode-cua-worker-"))
            proc = spawn_helper(argv, log_path=log_dir / "helper.stderr.log")

            def _helper_to_pipe() -> None:
                nonlocal responses_written
                assert proc is not None and server is not None
                try:
                    for line, _eof_after in iter_jsonl_frames(proc.stdout, max_line_bytes=MAX_OUTBOUND_RESP_BYTES):
                        if self._stop_event.is_set() or server.closed:
                            break
                        server.write_all(line)
                        responses_written = True
                        self.stats.forwarded_responses += 1
                        if shutdown_req_id is not None and b'"shutdown"' in line:
                            with contextlib.suppress(UnicodeDecodeError, json.JSONDecodeError):
                                parsed = json.loads(line.decode("utf-8"))
                                if (
                                    isinstance(parsed, dict)
                                    and parsed.get("id") == shutdown_req_id
                                    and parsed.get("ok") is True
                                    and isinstance(parsed.get("result"), dict)
                                    and parsed["result"].get("shutdown") is True
                                ):
                                    self.stats.shutdown_confirmed = True
                except OSError, FrameTooLargeError, ComputerError:
                    pass
                finally:
                    self._done_event.set()

            def _pipe_to_helper() -> None:
                nonlocal shutdown_req_id, responses_written
                assert proc is not None and server is not None
                try:
                    while not self._stop_event.is_set() and not server.closed:
                        raw = server.read_line(max_bytes=MAX_INBOUND_REQ_BYTES)
                        if raw is None:
                            break
                        if not raw.strip():
                            continue
                        forward, err_reply = clamp_rpc_request(raw, self._config)
                        if err_reply is not None:
                            server.write_all(err_reply)
                            responses_written = True
                            continue
                        assert forward is not None
                        parsed_shutdown_id: int | None = None
                        if b'"shutdown"' in forward:
                            with contextlib.suppress(UnicodeDecodeError, json.JSONDecodeError):
                                obj = json.loads(forward.decode("utf-8"))
                                if isinstance(obj, dict) and obj.get("method") == "shutdown":
                                    rid = obj.get("id")
                                    if isinstance(rid, int) and not isinstance(rid, bool):
                                        parsed_shutdown_id = rid
                        with stdin_lock:
                            if parsed_shutdown_id is not None:
                                shutdown_req_id = parsed_shutdown_id
                            write_framed_line(proc.stdin, forward)
                        self.stats.forwarded_requests += 1
                        if parsed_shutdown_id is not None:
                            self.stats.shutdown_forwarded = True
                except OSError, ComputerError:
                    pass
                finally:
                    self._done_event.set()

            t_out = threading.Thread(target=_helper_to_pipe, name="cua-worker-out", daemon=True)
            t_in = threading.Thread(target=_pipe_to_helper, name="cua-worker-in", daemon=True)
            t_out.start()
            t_in.start()

            # Coordinator polls peer liveness so a wedged proc.stdin write cannot block disconnect detection.
            while not self._done_event.wait(timeout=0.05):
                if server.peer_disconnected():
                    break
            deadline = time.monotonic() + self._cleanup_grace_s

            # On normal finish (not stop()), drain t_out and flush pipe buffers so final success/error frames arrive.
            if not self._stop_event.is_set() and not server.closed and not server.peer_disconnected():
                t_out.join(timeout=max(0.05, deadline - time.monotonic()))
                if responses_written and not server.closed and not server.peer_disconnected():
                    server.flush_outbound(timeout_s=max(0.1, min(2.0, deadline - time.monotonic())))

            # Close pipe so any blocked pipe reader wakes up; then enforce bounded helper exit.
            server.close()

            if proc.alive and not self.stats.shutdown_confirmed:
                self._spawn_emergency_sender(proc, stdin_lock)

            while proc.alive and time.monotonic() < deadline:
                time.sleep(0.02)

            if proc.alive:
                # Terminate process tree directly WITHOUT acquiring stdin_lock (breaks wedged stdin writes).
                self.stats.tree_terminated = bool(proc.terminate_tree_sync(timeout=3.0)) and not proc.alive

            self.stats.helper_exited = not proc.alive
            t_out.join(timeout=1.0)
            t_in.join(timeout=0.5)
            if self.stats.helper_exited and not t_out.is_alive():
                proc.close_stdout()
            return self.stats
        finally:
            if server is not None:
                server.close()
            if proc is not None:
                if proc.alive:
                    self.stats.tree_terminated = bool(proc.terminate_tree_sync(timeout=3.0)) and not proc.alive
                self.stats.helper_exited = not proc.alive
            if proc is None or self.stats.helper_exited:
                worker_lease.release()
            else:
                self._arm_survivor_lease_reaper(proc, worker_lease)
            if log_dir is not None:
                shutil.rmtree(log_dir, ignore_errors=True)
            with self._lock:
                self._server = None


__all__ = [
    "MAX_INBOUND_REQ_BYTES",
    "MAX_OUTBOUND_RESP_BYTES",
    "SessionWorker",
    "WorkerSessionStats",
    "clamp_rpc_request",
    "worker_lease_filename",
]
