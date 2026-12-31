# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""``ComputerDriver`` wrapper tracking both local bridge and remote Child Session worker/helper lifetime."""

from __future__ import annotations

import asyncio
import contextlib
import json
import threading
import time
from collections.abc import Callable, Sequence
from pathlib import Path

from .. import protocol as p
from ..helper._win32 import cleanup_temp_dir
from . import _isolation_win32 as _win
from .backend import start_cleanup_thread
from .win_pipe import Win32PipeConn


class ChildSessionDriver:
    """``ComputerDriver`` tracking local bridge, authenticated worker exit, and pinned worker process handle.

    Strictly separates three distinct lifecycle states:
    1. Control-channel disconnection (``_ctrl_disconnected``)
    2. Authenticated remote worker/helper exit confirmation (``_worker_exit_event_received`` + ``_remote_helper_exited``)
    3. OS-level worker process liveness via a pinned handle (``_worker_handle``), terminating ONLY the
       owned worker process (never recursive ``taskkill /F /T``) so detached breakaway GUI apps survive.

    Once finalized, liveness and termination are terminal and a handle-backed driver never reverts to PID termination.
    """

    def __init__(
        self,
        bridge: p.ComputerDriver,
        *,
        ctrl_conn: Win32PipeConn,
        worker_pid: int,
        scratch_dir: Path,
        close_timeout: float,
        release_pip: Callable[[], None],
        worker_handle: int | None = None,
        authorize_start: Callable[[float], None] | None = None,
        is_pip_valid: Callable[[], bool] | None = None,
        start_deadline: float | None = None,
        is_handle_alive: Callable[[int], bool | None] | None = None,
        terminate_handle: Callable[[int], bool] | None = None,
        close_handle: Callable[[int], None] | None = None,
        is_pid_alive: Callable[[int], bool | None] | None = None,
        kill_pid: Callable[[int], bool] | None = None,
    ) -> None:
        self._bridge = bridge
        self._ctrl = ctrl_conn
        self._worker_pid = int(worker_pid)
        self._worker_handle = worker_handle
        self._had_worker_handle = worker_handle is not None
        self._scratch_dir = scratch_dir
        self._close_timeout = max(0.5, close_timeout)
        self._release_pip = release_pip
        self._authorize_start = authorize_start
        self._is_pip_valid = is_pip_valid
        self._start_deadline = start_deadline
        self._is_handle_alive = is_handle_alive
        self._terminate_handle = terminate_handle
        self._close_handle = close_handle
        self._is_pid_alive = is_pid_alive
        self._kill_pid = kill_pid
        self._lifecycle_lock = threading.Lock()
        self._ctrl_disconnected = threading.Event()
        self._worker_exit_event_received = threading.Event()
        self._remote_helper_exited = False
        self._remote_shutdown_confirmed = False
        self._remote_tree_terminated = False
        self._remote_forced_kill = False
        self._closing = False
        self._starting_bridge = False
        self._bridge_started = False
        self._bridge_start_done = threading.Event()
        self._bridge_start_done.set()
        self._finalizing = False
        self._finalized = False
        self._finalize_done = threading.Event()
        self._pip_disconnected = False
        self._disconnect_lock = threading.Lock()
        self._disconnect_fired = False
        self._loop: asyncio.AbstractEventLoop | None = None
        self._on_disconnect: Callable[[], None] | None = None
        self._monitor: threading.Thread | None = None

    def _fire_disconnect_once(self) -> None:
        """Deliver ``on_disconnect`` at most once across PiP, bridge, and control-channel events."""
        with self._disconnect_lock:
            if self._disconnect_fired:
                return
            self._disconnect_fired = True
            loop, cb = self._loop, self._on_disconnect
        if loop is None or cb is None or loop.is_closed():
            return
        try:
            running = asyncio.get_running_loop()
        except RuntimeError:
            running = None
        if running is loop:
            cb()
            return
        with contextlib.suppress(RuntimeError):
            loop.call_soon_threadsafe(cb)

    def notify_pip_disconnected(self) -> None:
        """Called when the owned PiP window closes unexpectedly; notifies registry immediately and stops worker."""
        self._pip_disconnected = True
        self._fire_disconnect_once()
        try:
            on_event_loop = asyncio.get_running_loop() is self._loop
        except RuntimeError:
            on_event_loop = False
        if on_event_loop:
            start_cleanup_thread(self._send_stop_sync, name="cua-child-pip-stop")
        else:
            self._send_stop_sync()

    def _check_worker_alive(self) -> bool | None:
        with self._lifecycle_lock:
            if self._finalized:
                return False
            if self._finalizing:
                return True
            handle = self._worker_handle
            had_handle = self._had_worker_handle
            if handle is not None:
                fn = self._is_handle_alive if self._is_handle_alive is not None else _win.is_handle_alive
                return fn(handle)
            if had_handle:
                return False
        pid_fn = self._is_pid_alive if self._is_pid_alive is not None else _win.is_process_alive
        return pid_fn(self._worker_pid)

    def _terminate_worker_only(self) -> None:
        """Terminate ONLY the exact owned worker process (closing its helper Job, sparing breakaway GUI apps)."""
        with self._lifecycle_lock:
            if self._finalized or self._finalizing:
                return
            handle = self._worker_handle
            had_handle = self._had_worker_handle
            if handle is not None:
                fn = self._terminate_handle if self._terminate_handle is not None else _win.terminate_process_handle
                fn(handle)
                return
            if had_handle:
                # Never revert to numeric PID termination after a pinned handle has been released!
                return
        pid_fn = self._kill_pid if self._kill_pid is not None else _win.terminate_single_pid
        pid_fn(self._worker_pid)

    def _remote_still_alive(self) -> bool:
        with self._lifecycle_lock:
            if self._finalized:
                return False
            if self._finalizing:
                return True
        if self._worker_exit_event_received.is_set() and self._remote_helper_exited:
            return False
        # Both True and None (indeterminate query) remain conservatively open — control EOF NEVER clears this!
        return self._check_worker_alive() is not False

    @property
    def is_open(self) -> bool:
        with self._lifecycle_lock:
            if self._starting_bridge or self._finalizing:
                return True
            if self._finalized:
                return False
        return self._bridge.is_open or self._remote_still_alive()

    @property
    def is_connected(self) -> bool:
        return self._bridge.is_connected and not self._ctrl_disconnected.is_set() and not self._pip_disconnected

    def peek_state(self) -> p.DesktopState | None:
        return self._bridge.peek_state()

    def peek_shutdown(self) -> p.ShutdownReport:
        base = self._bridge.peek_shutdown()
        with self._lifecycle_lock:
            pre_bridge = not self._bridge_started and self._monitor is None
        if pre_bridge:
            # Worker rejected startup before any bridge or input session existed: no unconfirmed input release.
            return p.ShutdownReport(release="confirmed", error=base.error, forced=False)
        if not self._worker_exit_event_received.is_set():
            return p.ShutdownReport(
                release="failed" if base.release == "failed" else "unknown",
                error=base.error
                or p.ComputerError(
                    "unavailable",
                    "Child Session worker exit was not cleanly confirmed over the control channel.",
                ),
                forced=True,
            )
        forced = (
            base.forced or self._remote_forced_kill or self._remote_tree_terminated or not self._remote_helper_exited
        )
        release = base.release
        if release == "confirmed" and (not self._remote_shutdown_confirmed or not self._remote_helper_exited):
            release = "unknown"
        return p.ShutdownReport(release=release, error=base.error, forced=forced)

    def _watch_ctrl(self) -> None:
        try:
            while not self._ctrl.closed:
                try:
                    raw = self._ctrl.read_line(max_bytes=16 * 1024, timeout_ms=250)
                except TimeoutError:
                    if self._check_worker_alive() is False:
                        break
                    continue
                except OSError, p.ComputerError:
                    break
                if raw is None:
                    break
                with contextlib.suppress(UnicodeDecodeError, json.JSONDecodeError):
                    msg = json.loads(raw.decode("utf-8"))
                    if isinstance(msg, dict) and msg.get("event") == "worker_exited":
                        self._remote_helper_exited = bool(msg.get("helper_exited"))
                        self._remote_shutdown_confirmed = bool(msg.get("shutdown_confirmed"))
                        self._remote_tree_terminated = bool(msg.get("tree_terminated"))
                        self._worker_exit_event_received.set()
                        break
        finally:
            self._ctrl_disconnected.set()
            self._fire_disconnect_once()

    async def start(self, *, on_disconnect: Callable[[], None] | None = None) -> None:
        with self._lifecycle_lock:
            if self._closing or self._finalizing or self._finalized:
                raise p.ComputerError("not_found", "Child Session driver was closed before startup.")
        self._loop = asyncio.get_running_loop()
        self._on_disconnect = on_disconnect
        pip_check = self._is_pip_valid
        auth_fn, self._authorize_start = self._authorize_start, None

        def _authorize_and_verify(timeout_s: float) -> None:
            if pip_check is not None and not pip_check():
                raise p.ComputerError("unavailable", "Child Session PiP disconnected before worker authorization.")
            if auth_fn is not None:
                auth_fn(timeout_s)
                if pip_check is not None and not pip_check():
                    raise p.ComputerError("unavailable", "Child Session PiP disconnected during worker authorization.")

        if pip_check is not None or auth_fn is not None:
            auth_timeout = (
                max(0.2, min(12.0, self._start_deadline - time.monotonic()))
                if self._start_deadline is not None
                else min(12.0, max(3.0, self._close_timeout))
            )
            await asyncio.to_thread(_authorize_and_verify, auth_timeout)

        # Closing/finalization is terminal and mutually exclusive with bridge startup!
        # Start monitor thread BEFORE mutating _starting_bridge so thread-start RuntimeError never sticks state.
        monitor = threading.Thread(target=self._watch_ctrl, name="cua-child-ctrl-mon", daemon=True)
        with self._lifecycle_lock:
            if self._closing or self._finalizing or self._finalized:
                raise p.ComputerError("not_found", "Child Session driver was closed during startup.")
            monitor.start()
            self._monitor = monitor
            self._starting_bridge = True
            self._bridge_started = True
            self._bridge_start_done.clear()
        try:
            await self._bridge.start(on_disconnect=self._fire_disconnect_once if on_disconnect is not None else None)
        finally:
            with self._lifecycle_lock:
                closed_during_start = self._closing or self._finalizing or self._finalized
                if not closed_during_start:
                    self._starting_bridge = False
                    self._bridge_start_done.set()
            if closed_during_start:
                # Close/terminate/finalize raced with bridge.start(): tear down on an independent thread immune
                # to caller cancellation and saturated executors, holding _starting_bridge=True until settled!
                def _late_bridge_teardown() -> None:
                    try:
                        with contextlib.suppress(Exception):
                            self._bridge.terminate_sync()
                        if not self._bridge.is_open:
                            with contextlib.suppress(Exception):
                                self._bridge.finalize_exit()
                    finally:
                        with self._lifecycle_lock:
                            self._starting_bridge = False
                            self._bridge_start_done.set()

                done = start_cleanup_thread(_late_bridge_teardown, name="cua-bridge-late-teardown")
                with contextlib.suppress(asyncio.CancelledError, RuntimeError):
                    await done.wait_async(timeout_s=min(self._close_timeout, 2.0))
        with self._lifecycle_lock:
            if self._closing or self._finalizing or self._finalized:
                raise p.ComputerError("not_found", "Child Session driver was closed during bridge startup.")

    def _send_stop_sync(self) -> None:
        with contextlib.suppress(OSError, TimeoutError, p.ComputerError):
            if not self._ctrl.closed:
                self._ctrl.write_all(b'{"cmd":"stop"}\n', timeout_ms=500)

    async def list_apps(self) -> p.AppListOutcome:
        return await self._bridge.list_apps()

    async def observe(self, request: p.ObserveRequest) -> p.ObserveOutcome:
        return await self._bridge.observe(request)

    async def act(
        self,
        steps: Sequence[p.NormalizedStep],
        *,
        block_system_input: bool = False,
        track_refs: tuple[str, ...] = (),
        require_full_refresh: bool = False,
    ) -> p.ActionOutcome:
        return await self._bridge.act(
            steps,
            block_system_input=block_system_input,
            track_refs=track_refs,
            require_full_refresh=require_full_refresh,
        )

    async def app(
        self,
        *,
        action: p.AppAction,
        app_id: str = "",
        window_id: str = "",
        app_name: str = "",
    ) -> p.ActionOutcome:
        return await self._bridge.app(action=action, app_id=app_id, window_id=window_id, app_name=app_name)

    async def clipboard(self, *, action: p.ClipboardAction, text: str = "") -> p.ClipboardOutcome:
        return await self._bridge.clipboard(action=action, text=text)

    async def wait(self, request: p.WaitRequest) -> p.ActionOutcome:
        return await self._bridge.wait(request)

    async def release_held_inputs(self) -> None:
        await self._bridge.release_held_inputs()

    async def close(self) -> None:
        with self._lifecycle_lock:
            self._closing = True
            if self._finalized or self._finalizing:
                return
            has_monitor = self._monitor is not None
        bridge_err: BaseException | None = None
        try:
            await self._bridge.close()
        except BaseException as exc:  # noqa: BLE001
            bridge_err = exc
        if not has_monitor:
            await asyncio.to_thread(self._send_stop_sync)
            deadline = time.monotonic() + min(self._close_timeout, 0.3)
            while time.monotonic() < deadline and self._check_worker_alive() is not False:
                await asyncio.sleep(0.02)
            if bridge_err is not None:
                raise bridge_err
            return
        grace = min(self._close_timeout, 4.0)
        deadline = time.monotonic() + grace
        if not self._worker_exit_event_received.is_set() and not self._ctrl_disconnected.is_set():
            await asyncio.to_thread(self._ctrl_disconnected.wait, min(1.5, grace))
        if not self._worker_exit_event_received.is_set() and not self._ctrl_disconnected.is_set():
            await asyncio.to_thread(self._send_stop_sync)
            rem = max(0.1, deadline - time.monotonic())
            await asyncio.to_thread(self._ctrl_disconnected.wait, rem)
        if bridge_err is not None:
            raise bridge_err

    def terminate_sync(self) -> None:
        with self._lifecycle_lock:
            self._closing = True
            if self._finalized:
                return
            if self._finalizing:
                already_finalizing = True
            else:
                already_finalizing = False
            has_monitor = self._monitor is not None
        if already_finalizing:
            # Wait boundedly for in-flight finalization without reusing closed handle or reverting to PID!
            self._finalize_done.wait(timeout=min(self._close_timeout, 2.0))
            return
        self._send_stop_sync()
        self._bridge.terminate_sync()
        if has_monitor:
            if not self._worker_exit_event_received.is_set() and not self._ctrl_disconnected.is_set():
                self._ctrl_disconnected.wait(timeout=2.0)
        else:
            grace = time.monotonic() + 0.25
            while time.monotonic() < grace and self._check_worker_alive() is not False:
                time.sleep(0.02)
        # Control EOF NEVER substitutes for confirmed remote exit: always terminate a still-live worker.
        if not (self._worker_exit_event_received.is_set() and self._remote_helper_exited):
            alive = self._check_worker_alive()
            if alive is not False:
                self._remote_forced_kill = True
                with contextlib.suppress(Exception):
                    self._terminate_worker_only()
                deadline = time.monotonic() + 1.5
                while time.monotonic() < deadline:
                    if (
                        self._worker_exit_event_received.is_set() and self._remote_helper_exited
                    ) or self._check_worker_alive() is False:
                        break
                    time.sleep(0.05)
        self._ctrl.close()

    def finalize_exit(self) -> None:
        with self._lifecycle_lock:
            self._closing = True
            if self._finalized:
                return
            if self._starting_bridge:
                wait_bridge = True
            else:
                wait_bridge = False
        if wait_bridge:
            self._bridge_start_done.wait(timeout=min(self._close_timeout, 2.0))
        if self._bridge.is_open:
            # Never hide a still-open bridge (e.g. failed terminate_sync) behind terminal _finalized=True!
            return
        with self._lifecycle_lock:
            if self._finalized:
                return
            if self._starting_bridge:
                # Bridge startup/teardown has not settled yet: defer terminal finalization so is_open stays True!
                return
            if self._finalizing:
                already_finalizing = True
                handle = None
            else:
                already_finalizing = False
                self._finalizing = True
                handle, self._worker_handle = self._worker_handle, None
        if already_finalizing:
            # Never return prematurely while another thread is still finalizing: wait boundedly for completion!
            self._finalize_done.wait(timeout=min(self._close_timeout, 2.0))
            return
        try:
            with contextlib.suppress(Exception):
                self._bridge.finalize_exit()
            self._ctrl.close()
            if handle is not None:
                close_fn = self._close_handle if self._close_handle is not None else _win.close_handle
                with contextlib.suppress(Exception):
                    close_fn(handle)
            cleanup_temp_dir(self._scratch_dir, timeout=0.5)
            with contextlib.suppress(Exception):
                self._release_pip()
        finally:
            with self._lifecycle_lock:
                self._finalizing = False
                self._finalized = True
                self._finalize_done.set()


_DRIVER_PROTOCOL_CHECK: type[p.ComputerDriver] = ChildSessionDriver

__all__ = ["ChildSessionDriver"]
