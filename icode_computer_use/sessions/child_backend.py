# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""Production Windows RDP Child Session backend with inert pre-lease bootstrap, PiP generations, and auto-fallback."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import sys
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Protocol

from .. import protocol as p
from ..lease import DEFAULT_LOCAL_RESOURCE_ID, default_private_lease_dir
from ..policy import ComputerConfig, Owner, OwnerKey
from ._child_driver import ChildSessionDriver
from ._child_launcher import BootstrapHandle, bootstrap_inert_worker
from ._child_pip import ChildPipHost
from .backend import (
    AsyncSessionBackend,
    BackendKind,
    DesktopIdentity,
    OperationalFallbackError,
    PreparedTarget,
    accepts_kwarg,
    await_owned_thread,
    start_cleanup_thread,
)
from .isolation import IsolationStatus, probe_isolation_status

logger = logging.getLogger(__name__)
_FALLBACK_LIMIT = 512


def _platform() -> str:
    return sys.platform


def _local_target(reason: str = "") -> PreparedTarget:
    return PreparedTarget(
        DesktopIdentity(DEFAULT_LOCAL_RESOURCE_ID, "local", "local"), pinned=True, fallback_reason=reason
    )


class BridgeDriverFactory(Protocol):
    def __call__(
        self,
        owner: Owner,
        config: ComputerConfig,
        *,
        pipe_id: str,
        token_file: Path,
        python_exe: str | None = None,
        expected_server_session_id: int | None = None,
    ) -> p.ComputerDriver: ...


@dataclass
class _PipGeneration:
    """Explicit generation-scoped ownership record for one ``ChildPipHost`` lifetime."""

    gen_id: int
    host: ChildPipHost
    child_sid: int
    refs: int = 0
    disconnected: bool = False
    closed: bool = False
    drivers: set[ChildSessionDriver] = field(default_factory=set)


class ChildSessionBackend:
    """Production ``AsyncSessionBackend`` routing eligible Windows sessions into isolated RDP Child Sessions."""

    def __init__(
        self,
        *,
        bridge_factory: BridgeDriverFactory,
        probe_fn: Callable[[], IsolationStatus] = probe_isolation_status,
        pip_factory: Callable[[Path, Callable[[], None]], ChildPipHost] | None = None,
        bootstrap_fn: Callable[..., BootstrapHandle] = bootstrap_inert_worker,
    ) -> None:
        self._bridge_factory = bridge_factory
        self._probe_fn = probe_fn
        self._pip_factory = pip_factory
        self._bootstrap_fn = bootstrap_fn
        self._prep_lock: asyncio.Lock | None = None
        self._prep_lock_loop: asyncio.AbstractEventLoop | None = None
        self._state_lock = threading.Lock()
        self._next_pip_gen = 0
        self._current_pip: _PipGeneration | None = None
        self._pip_gens: dict[int, _PipGeneration] = {}
        self._fallback_owners: dict[OwnerKey, str] = {}
        self._active_preps: dict[OwnerKey, set[threading.Event]] = {}

    @property
    def kind(self) -> BackendKind:
        return "child"

    @property
    def _pip(self) -> ChildPipHost | None:
        with self._state_lock:
            return self._current_pip.host if self._current_pip is not None else None

    @property
    def _pip_refs(self) -> int:
        with self._state_lock:
            return self._current_pip.refs if self._current_pip is not None else 0

    def _get_prep_lock(self) -> asyncio.Lock:
        loop = asyncio.get_running_loop()
        if self._prep_lock is None or self._prep_lock_loop is not loop:
            self._prep_lock = asyncio.Lock()
            self._prep_lock_loop = loop
        return self._prep_lock

    def fallback_reason(self, key: OwnerKey) -> str:
        with self._state_lock:
            return self._fallback_owners.get(key, "")

    def resolve_identity(self, owner: Owner, config: ComputerConfig) -> DesktopIdentity:
        del owner
        req = str(config.isolation).strip().lower()
        if req not in {"local", "auto", "child"}:
            raise p.ComputerError(
                "unavailable",
                f"Invalid ICODE_CUA_ISOLATION value {config.isolation!r}; expected 'local', 'auto', or 'child'.",
            )
        if req == "local":
            return DesktopIdentity(DEFAULT_LOCAL_RESOURCE_ID, "local", "local")
        with self._state_lock:
            gen = self._current_pip
            if gen is None or gen.disconnected or gen.closed:
                return DesktopIdentity(DEFAULT_LOCAL_RESOURCE_ID, "local", "local")
            host, expected_sid = gen.host, gen.child_sid
        alive = bool(host.is_process_alive) if hasattr(host, "is_process_alive") else host.is_alive
        if alive and host.child_session_id == expected_sid:
            return DesktopIdentity(f"child:session:{expected_sid}", "child", "pip")
        return DesktopIdentity(DEFAULT_LOCAL_RESOURCE_ID, "local", "local")

    def on_explicit_close(self, key: OwnerKey) -> None:
        with self._state_lock:
            self._fallback_owners.pop(key, None)
            for ev in self._active_preps.get(key, ()):
                ev.set()

    def clear_fallbacks(self) -> None:
        with self._state_lock:
            self._fallback_owners.clear()
            for ev in (e for s in self._active_preps.values() for e in s):
                ev.set()

    def _release_pip_gen(self, gen: _PipGeneration, drv: ChildSessionDriver | None = None) -> None:
        host_to_close: ChildPipHost | None = None
        with self._state_lock:
            if drv is not None:
                gen.drivers.discard(drv)
            gen.refs = max(0, gen.refs - 1)
            if gen.refs == 0:
                if self._current_pip is gen:
                    self._current_pip = None
                self._pip_gens.pop(gen.gen_id, None)
                if not gen.closed:
                    gen.closed = True
                    host_to_close = gen.host
        if host_to_close is not None:
            with contextlib.suppress(Exception):
                host_to_close.close_sync()

    def _on_pip_unexpected_disconnect(self, gen_id: int) -> None:
        host_to_close: ChildPipHost | None = None
        drivers: list[ChildSessionDriver] = []
        with self._state_lock:
            gen = self._pip_gens.get(gen_id)
            if gen is None:
                return
            gen.disconnected = True
            if self._current_pip is gen:
                self._current_pip = None
            drivers = list(gen.drivers)
            if not gen.closed:
                gen.closed = True
                host_to_close = gen.host
            if gen.refs == 0:
                self._pip_gens.pop(gen_id, None)
        # Disconnect bound drivers BEFORE blocking in host_to_close.close_sync() so stale drivers cannot be reused!
        for drv in drivers:
            with contextlib.suppress(Exception):
                drv.notify_pip_disconnected()
        if host_to_close is not None:
            with contextlib.suppress(Exception):
                host_to_close.close_sync()

    def _ensure_pip_sync(
        self, config: ComputerConfig, timeout_s: float, cancel_event: threading.Event
    ) -> _PipGeneration:
        if cancel_event.is_set():
            raise p.ComputerError("unavailable", "Child Session preparation cancelled.")
        with self._state_lock:
            cand = self._current_pip
            cand_host = cand.host if (cand is not None and not cand.disconnected and not cand.closed) else None
            cand_sid = cand.child_sid if cand is not None else None
        # Check WTS liveness outside _state_lock so blocking syscalls never stall lock holders.
        cand_alive = cand_host is not None and cand_host.is_alive and cand_host.child_session_id == cand_sid
        if cancel_event.is_set():
            raise p.ComputerError("unavailable", "Child Session preparation cancelled.")
        if cand is not None and not cand_alive:
            # Coordinate retirement & disconnect notification for all drivers still bound to this dead generation!
            self._on_pip_unexpected_disconnect(cand.gen_id)
        with self._state_lock:
            if cancel_event.is_set():
                raise p.ComputerError("unavailable", "Child Session preparation cancelled.")
            existing = self._current_pip
            if (
                existing is not None
                and not existing.disconnected
                and not existing.closed
                and (existing is not cand or cand_alive)
            ):
                existing.refs += 1
                return existing
            self._next_pip_gen += 1
            gen_id = self._next_pip_gen

        disconnected_early = threading.Event()

        def _on_disc(gid: int = gen_id) -> None:
            disconnected_early.set()
            self._on_pip_unexpected_disconnect(gid)

        lease_dir = Path(config.lease_dir) if config.lease_dir else default_private_lease_dir()
        pip = (
            self._pip_factory(lease_dir, _on_disc)
            if self._pip_factory is not None
            else ChildPipHost(lease_dir=lease_dir, on_disconnect=_on_disc)
        )
        if accepts_kwarg(pip.start_sync, "cancel_event"):
            sid = pip.start_sync(timeout_s=timeout_s, cancel_event=cancel_event)
        else:
            sid = pip.start_sync(timeout_s=timeout_s)
        pip_alive = pip.is_alive
        with self._state_lock:
            if cancel_event.is_set() or disconnected_early.is_set() or not pip_alive:
                pip_to_close = pip
            else:
                gen = _PipGeneration(gen_id=gen_id, host=pip, child_sid=sid, refs=1)
                self._pip_gens[gen_id] = gen
                self._current_pip = gen
                return gen
        with contextlib.suppress(Exception):
            pip_to_close.close_sync()
        if cancel_event.is_set():
            raise p.ComputerError("unavailable", "Child Session preparation cancelled.")
        raise OperationalFallbackError("unavailable", "Child Session PiP disconnected during startup.")

    def _call_bootstrap_sync(
        self, child_sid: int, rid: str, cfg: ComputerConfig, timeout_s: float, cancel_ev: threading.Event
    ) -> BootstrapHandle:
        kw: dict[str, Any] = {"child_session_id": child_sid, "resource_id": rid, "config": cfg, "timeout_s": timeout_s}
        if accepts_kwarg(self._bootstrap_fn, "cancel_event"):
            kw["cancel_event"] = cancel_ev
        return self._bootstrap_fn(**kw)

    def _is_pip_gen_valid(self, gen: _PipGeneration, *, full_wts: bool = True) -> bool:
        """Validate *gen* without holding _state_lock across host/WTS calls (``full_wts=False`` is event-loop-safe)."""
        with self._state_lock:
            if gen.disconnected or gen.closed or self._current_pip is not gen:
                return False
            host, expected_sid = gen.host, gen.child_sid
        alive = (
            bool(host.is_process_alive) and host.child_session_id == expected_sid
            if (not full_wts and hasattr(host, "is_process_alive"))
            else (host.is_alive and host.child_session_id == expected_sid)
        )
        if not alive and full_wts:
            self._on_pip_unexpected_disconnect(gen.gen_id)
        return alive

    def _record_fallback(self, key: OwnerKey, reason: str, *, invalidated: threading.Event) -> None:
        with self._state_lock:
            if invalidated.is_set():
                return
            self._fallback_owners.pop(key, None)
            self._fallback_owners[key] = reason
            while len(self._fallback_owners) > _FALLBACK_LIMIT:
                self._fallback_owners.pop(next(iter(self._fallback_owners)))

    async def prepare_target(
        self, owner: Owner, config: ComputerConfig, *, deadline: float | None = None
    ) -> PreparedTarget:
        req = str(config.isolation).strip().lower()
        if req not in {"local", "auto", "child"}:
            raise p.ComputerError(
                "unavailable",
                f"Invalid ICODE_CUA_ISOLATION value {config.isolation!r}; expected 'local', 'auto', or 'child'.",
            )
        if req == "local":
            return _local_target()

        plat = _platform()
        if plat != "win32":
            if req == "child":
                raise p.ComputerError(
                    "unavailable", f"Isolated Child Session mode is unsupported on platform {plat!r}."
                )
            return _local_target()

        prep_invalidated = threading.Event()
        with self._state_lock:
            prev_fallback = self._fallback_owners.get(owner.key, "")
            self._active_preps.setdefault(owner.key, set()).add(prep_invalidated)

        try:
            if req == "auto":
                if os.environ.get("CI"):
                    return _local_target()
                if prev_fallback:
                    return _local_target(prev_fallback)

            # Run Win32 readiness probe off-loop so SCM/WTS calls never stall the event loop.
            probe_timeout = max(0.05, deadline - time.monotonic()) if deadline is not None else None
            try:
                probe_coro = asyncio.to_thread(self._probe_fn)
                status = await (
                    asyncio.wait_for(probe_coro, timeout=probe_timeout) if probe_timeout is not None else probe_coro
                )
            except PermissionError as exc:
                raise p.ComputerError("permission_denied", f"Access denied probing TermService: {exc}") from exc
            except TimeoutError as exc:
                if req == "child":
                    raise p.ComputerError("timeout", "Child Session readiness probe timed out.") from exc
                reason = "Child Session readiness probe timed out."
                self._record_fallback(owner.key, reason, invalidated=prep_invalidated)
                return _local_target(reason)

            if status.service_state == "access_denied":
                raise p.ComputerError("permission_denied", f"Access denied probing TermService: {status.reason}")
            if not status.prerequisites_ready or status.interactive_session is not True:
                detail = (
                    status.reason
                    if not status.prerequisites_ready
                    else "Interactive desktop session could not be confirmed for Child Session isolation."
                )
                if req == "child":
                    raise p.ComputerError("unavailable", f"Isolated Child Session mode unavailable: {detail}")
                return _local_target(detail)

            return await self._prepare_isolated(owner, config, req=req, deadline=deadline, invalidated=prep_invalidated)
        finally:
            with self._state_lock:
                active = self._active_preps.get(owner.key)
                if active is not None:
                    active.discard(prep_invalidated)
                    if not active:
                        self._active_preps.pop(owner.key, None)

    async def _prepare_isolated(
        self,
        owner: Owner,
        config: ComputerConfig,
        *,
        req: str,
        deadline: float | None,
        invalidated: threading.Event,
    ) -> PreparedTarget:
        lock = self._get_prep_lock()
        if deadline is not None:
            try:
                await asyncio.wait_for(lock.acquire(), timeout=max(0.0, deadline - time.monotonic()))
            except TimeoutError as exc:
                raise p.ComputerError("timeout", "Child Session preparation timed out waiting for prep lock.") from exc
        else:
            await lock.acquire()
        try:
            cancel_ev = threading.Event()
            pip_gen: _PipGeneration | None = None
            handle: BootstrapHandle | None = None
            now = time.monotonic()
            if deadline is not None:
                if now >= deadline:
                    raise p.ComputerError("timeout", "Child Session preparation timed out before startup.")
                remaining = deadline - now
                prep_deadline = now + max(0.02, remaining - min(0.25, remaining * 0.25))
            else:
                budget = config.start_timeout if config.start_timeout > 0 else 20.0
                prep_deadline = now + max(0.5, budget)

            try:
                pip_budget = max(0.05, (prep_deadline - time.monotonic()) * 0.65)
                try:
                    pip_gen = await asyncio.wait_for(
                        await_owned_thread(
                            self._ensure_pip_sync,
                            config,
                            pip_budget,
                            cancel_ev,
                            on_orphan=self._release_pip_gen,
                            cancel_event=cancel_ev,
                            deadline=deadline,
                        ),
                        timeout=pip_budget,
                    )
                except TimeoutError as exc:
                    cancel_ev.set()
                    raise OperationalFallbackError(
                        "timeout", f"Child Session PiP did not become ready within {pip_budget:.2f}s."
                    ) from exc

                if not await asyncio.to_thread(self._is_pip_gen_valid, pip_gen):
                    raise OperationalFallbackError("unavailable", "Child Session PiP disconnected before bootstrap.")

                child_sid = pip_gen.child_sid
                rid = f"child:session:{child_sid}"
                effective_cfg = replace(config, helper_path=owner.helper_path) if owner.helper_path else config
                boot_rem = max(0.05, prep_deadline - time.monotonic())
                boot_internal = max(0.05, min(15.0, boot_rem - min(0.15, boot_rem * 0.2)))

                def _abort_orphan_handle(orphaned: BootstrapHandle) -> None:
                    orphaned.abort()

                try:
                    handle = await asyncio.wait_for(
                        await_owned_thread(
                            self._call_bootstrap_sync,
                            child_sid,
                            rid,
                            effective_cfg,
                            boot_internal,
                            cancel_ev,
                            on_orphan=_abort_orphan_handle,
                            cancel_event=cancel_ev,
                            deadline=deadline,
                        ),
                        timeout=boot_rem,
                    )
                except TimeoutError as exc:
                    # Outer bootstrap guard timed out without positive operational classification -> FAIL CLOSED!
                    cancel_ev.set()
                    raise p.ComputerError(
                        "timeout", f"Child Session worker bootstrap did not complete within {boot_rem:.2f}s."
                    ) from exc

                if not await asyncio.to_thread(self._is_pip_gen_valid, pip_gen):
                    # Worker already bootstrapped -> fail closed without redirecting to local desktop!
                    raise p.ComputerError("unavailable", "Child Session PiP disconnected after worker bootstrap.")
            except BaseException as exc:
                cancel_ev.set()
                if handle is not None or pip_gen is not None:
                    h_clean, g_clean = handle, pip_gen

                    def _cleanup_prep() -> None:
                        try:
                            if h_clean is not None:
                                h_clean.abort()
                        finally:
                            if g_clean is not None:
                                self._release_pip_gen(g_clean)

                    done = start_cleanup_thread(_cleanup_prep, name="cua-child-cleanup")
                    # Reserve a small margin before outer deadline so the original exception code is preserved.
                    rem_clean = (deadline - time.monotonic() - 0.02) if deadline is not None else None
                    if rem_clean is None or rem_clean > 0.0:
                        if isinstance(exc, (asyncio.CancelledError, KeyboardInterrupt, SystemExit)):
                            with contextlib.suppress(asyncio.CancelledError, RuntimeError):
                                await done.wait_async(timeout_s=rem_clean)
                        else:
                            with contextlib.suppress(RuntimeError):
                                await done.wait_async(timeout_s=rem_clean)

                if isinstance(exc, (asyncio.CancelledError, KeyboardInterrupt, SystemExit)):
                    raise
                if isinstance(exc, PermissionError):
                    raise p.ComputerError("permission_denied", f"Child Session permission denied: {exc}") from exc
                if req == "child" or not isinstance(exc, OperationalFallbackError):
                    if isinstance(exc, p.ComputerError):
                        raise
                    raise p.ComputerError("unavailable", f"Child Session preparation failed: {exc}") from exc
                reason = exc.message
                logger.warning("Child Session auto-launch failed; falling back to local_cooperative: %s", reason)
                self._record_fallback(owner.key, reason, invalidated=invalidated)
                return _local_target(reason)

            assert pip_gen is not None and handle is not None
            return self._build_prepared_target(rid, pip_gen, handle, deadline)
        finally:
            lock.release()

    def _build_prepared_target(
        self, rid: str, bound_gen: _PipGeneration, bound_handle: BootstrapHandle, deadline: float | None
    ) -> PreparedTarget:
        settled = False

        def _abort() -> None:
            nonlocal settled
            with self._state_lock:
                if settled:
                    return
                settled = True
            try:
                bound_handle.abort()
            finally:
                self._release_pip_gen(bound_gen)

        def _authorize_fn(timeout_s: float) -> None:
            if accepts_kwarg(bound_handle.authorize_start, "abort_on_error"):
                bound_handle.authorize_start(timeout_s=timeout_s, abort_on_error=False)
            else:
                bound_handle.authorize_start(timeout_s=timeout_s)

        def _make_driver(target_owner: Owner, target_cfg: ComputerConfig) -> p.ComputerDriver:
            nonlocal settled
            if not self._is_pip_gen_valid(bound_gen, full_wts=False):
                raise p.ComputerError("unavailable", "Child Session PiP disconnected before worker authorization.")
            bridge = self._bridge_factory(
                target_owner,
                target_cfg,
                pipe_id=bound_handle.data_pipe_id,
                token_file=bound_handle.token_file,
                expected_server_session_id=bound_gen.child_sid,
            )
            drv_ref: list[ChildSessionDriver] = []

            def _release_driver_pip() -> None:
                self._release_pip_gen(bound_gen, drv_ref[0] if drv_ref else None)

            with self._state_lock:
                if settled:
                    raise p.ComputerError(
                        "unavailable", "Prepared Child Session target was already consumed or aborted."
                    )
                if bound_gen.disconnected or bound_gen.closed or self._current_pip is not bound_gen:
                    raise p.ComputerError("unavailable", "Child Session PiP disconnected before driver handoff.")
                settled = True
                worker_handle = (
                    bound_handle.take_worker_handle() if hasattr(bound_handle, "take_worker_handle") else None
                )
                drv = ChildSessionDriver(
                    bridge,
                    ctrl_conn=bound_handle.ctrl_conn,
                    worker_pid=bound_handle.worker_pid,
                    worker_handle=worker_handle,
                    scratch_dir=bound_handle.scratch_dir,
                    close_timeout=target_cfg.close_timeout,
                    release_pip=_release_driver_pip,
                    authorize_start=_authorize_fn,
                    is_pip_valid=lambda: self._is_pip_gen_valid(bound_gen),
                    start_deadline=deadline,
                )
                drv_ref.append(drv)
                bound_gen.drivers.add(drv)
            return drv

        return PreparedTarget(
            identity=DesktopIdentity(rid, "child", bound_handle.data_pipe_id),
            driver_factory=_make_driver,
            on_abort=_abort,
            pinned=True,
        )

    def _retire_generations(self, *, close_referenced: bool) -> None:
        hosts_to_close: list[ChildPipHost] = []
        with self._state_lock:
            self._current_pip = None
            for gid, gen in list(self._pip_gens.items()):
                if close_referenced or gen.refs == 0:
                    gen.disconnected = True
                    gen.drivers.clear()
                    self._pip_gens.pop(gid, None)
                    if not gen.closed:
                        gen.closed = True
                        hosts_to_close.append(gen.host)
            self._fallback_owners.clear()
            for ev in (e for s in self._active_preps.values() for e in s):
                ev.set()
            self._prep_lock = None
            self._prep_lock_loop = None
        for host in hosts_to_close:
            with contextlib.suppress(Exception):
                host.close_sync()

    def retire_idle_sync(self) -> None:
        """Retire idle unreferenced PiP hosts on backend replacement while preserving survivor-owned PiPs."""
        self._retire_generations(close_referenced=False)

    def close_sync(self) -> None:
        self._retire_generations(close_referenced=True)


_PROTOCOL_CHECK: type[AsyncSessionBackend] = ChildSessionBackend

__all__ = ["BridgeDriverFactory", "ChildSessionBackend", "ChildSessionDriver"]
