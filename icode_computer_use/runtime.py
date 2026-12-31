# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""Per-resource desktop helper registry: 4-state lifecycle, deadlines, idle reclaim, and desktop leases."""

from __future__ import annotations

import asyncio
import atexit
import contextlib
import functools
import logging
import time
from collections.abc import Awaitable, Callable
from dataclasses import replace

from . import protocol as p
from . import shutdown as sd
from .lease import DesktopLease  # noqa: F401  (re-exported for runtime callers/tests)
from .policy import ComputerConfig, Owner, OwnerKey
from .sessions import UNSET, DomainPool, OwnerSlot, ResourceResolver, RuntimeInstance, SessionBackend, UnsetType
from .sessions.bridge import create_pipe_bridge_driver
from .sessions.child_backend import ChildSessionBackend
from .shutdown import CloseOutcome
from .shutdown import DeadlineExceeded as _DeadlineExceeded

logger = logging.getLogger(__name__)

DriverFactory = Callable[[Owner, ComputerConfig], p.ComputerDriver]
_Instance = RuntimeInstance
_Slot = OwnerSlot
_DEADLINE_CANCEL_GRACE_SECONDS = 0.05
_CALLER_CANCEL_GRACE_SECONDS = 1.0
_RELEASE_INPUTS_TIMEOUT_SECONDS = 1.5


def _default_driver_factory(owner: Owner, config: ComputerConfig) -> p.ComputerDriver:
    from .helper import create_helper_driver

    return create_helper_driver(owner, config)


def _limit(seconds: float) -> float | None:
    return seconds if seconds > 0 else None


class ComputerRegistry:
    def __init__(
        self,
        factory: DriverFactory = _default_driver_factory,
        config: ComputerConfig | None = None,
        *,
        session_backend: SessionBackend | None = None,
        resource_resolver: ResourceResolver | None = None,
    ) -> None:
        self._factory = factory
        self.config = config if config is not None else ComputerConfig.from_env()
        self._slots: dict[OwnerKey, _Slot] = {}
        # A takeover ends input for the host invocation across helper restarts and desktop resources.
        self._takeovers: dict[OwnerKey, str | None] = {}
        backend = session_backend or ChildSessionBackend(bridge_factory=create_pipe_bridge_driver)
        self._domains: DomainPool[_Instance] = DomainPool(session_backend=backend, resource_resolver=resource_resolver)
        self._loop: asyncio.AbstractEventLoop | None = None

    @property
    def _quota(self) -> set[_Instance]:
        return self._domains.all_instances()

    def configure(
        self,
        *,
        factory: DriverFactory | None = None,
        config: ComputerConfig | None = None,
        session_backend: SessionBackend | None = None,
        resource_resolver: ResourceResolver | None | UnsetType = UNSET,
    ) -> None:
        if factory is not None:
            self._factory = factory
        if config is not None:
            self.config = config
        self._domains.configure(
            session_backend=session_backend,
            resource_resolver=resource_resolver,
            reset_idle_leases=config is not None,
            bump_version=factory is not None,
        )

    def _require_control(self, key: OwnerKey, invocation_id: str | None) -> None:
        if key in self._takeovers and (not invocation_id or invocation_id == self._takeovers[key]):
            raise p.ComputerError("human_takeover", "User took control. Stop sending input for this invocation.")

    def yield_input(self, key: OwnerKey, invocation_id: str | None) -> None:
        sd.record_takeover(self._takeovers, key, invocation_id)

    def invocation_start(self, key: OwnerKey, invocation_id: str | None, started: float) -> float:
        """Use the active slot only. No timers or state retained after the helper closes."""
        slot = self._slots[key]
        if not invocation_id or slot.invocation_id != invocation_id:
            slot.invocation_id = invocation_id
            slot.first_call = started
        return slot.first_call

    def _instance_matches_config(self, inst: _Instance, owner: Owner | None = None) -> bool:
        if inst.config_version != self._domains.config_version:
            return False
        if inst.pinned_target and not self._domains.has_custom_resolver:
            return True
        target_owner = inst.owner if owner is None else owner
        try:
            return inst.resource_id == self._domains.resolve_resource_id(target_owner, self.config)
        except Exception:  # noqa: BLE001
            return False

    def peek_state(self, key: OwnerKey) -> p.DesktopState | None:
        slot = self._slots.get(key)
        inst = slot.current if slot is not None else None
        if inst is None or not self._usable(inst) or not self._instance_matches_config(inst):
            return None
        return inst.driver.peek_state()

    def _slot_valid(self, key: OwnerKey, slot: _Slot, seen_epoch: int) -> bool:
        return self._slots.get(key) is slot and slot.close_epoch == seen_epoch

    async def run[T](
        self,
        owner: Owner,
        fn: Callable[[p.ComputerDriver], Awaitable[T]],
        *,
        lazy_start: bool = True,
        release_inputs_after: bool = False,
        requires_control: bool = False,
        invocation_id: str | None = None,
    ) -> T:
        """Run *fn* on *owner*'s desktop helper under its slot lock."""
        key = owner.key
        self._bind_loop()
        slot = self._slots.setdefault(key, _Slot()) if lazy_start else self._slots.get(key)
        bound = None if lazy_start or slot is None else slot.current
        if slot is None or (not lazy_start and (bound is None or bound.state not in {"STARTING", "READY"})):
            raise p.ComputerError("not_found", "No desktop automation helper is running.")
        seen_epoch = slot.close_epoch
        slot.admitted += 1
        try:
            async with slot.lock:
                # A queued call must see any takeover before it can (re)start a helper.
                if requires_control:
                    self._require_control(key, invocation_id)
                if self._slots.get(key) is not slot or (lazy_start and slot.close_epoch != seen_epoch):
                    raise p.ComputerError("not_found", "Desktop helper was closed while waiting; retry the call.")
                inst = await self._acquire(slot, owner, bound, seen_epoch)
                if (
                    requires_control
                    and invocation_id
                    and key in self._takeovers
                    and self._takeovers[key] != invocation_id
                ):
                    del self._takeovers[key]
                self._cancel_idle(slot)
                try:
                    try:
                        result = await self._await_bounded(fn(inst.driver), self.config.op_timeout, inst, slot)
                    except p.ComputerError as exc:
                        if exc.code == "human_takeover":
                            self.yield_input(key, invocation_id)
                        if cleanup_note := await self._post_run_check(inst, slot, release_inputs_after):
                            msg = f"{exc.message} {cleanup_note}".strip()
                            raise p.ComputerError(exc.code, msg, cleanup_warning=cleanup_note) from exc
                        raise
                    except _DeadlineExceeded as exc:
                        logger.warning("Desktop op for %s exceeded %gs; closing helper", key, self.config.op_timeout)
                        out = None
                        if (close_task := self._begin_close(slot, inst)) is not None:
                            limit = min(_limit(self.config.close_timeout) or 3.0, 3.0)
                            with contextlib.suppress(Exception):  # Never swallow caller CancelledError.
                                out = await asyncio.wait_for(asyncio.shield(close_task), timeout=limit)
                        if out is None:
                            out = CloseOutcome.snapshot(inst.driver, finished=inst.state == "CLOSED")
                        self._domains.acknowledge_one(inst, out)
                        raise out.operation_timeout(self.config.op_timeout) from exc
                    if cleanup_note := await self._post_run_check(inst, slot, release_inputs_after):
                        result = sd.attach_cleanup_failure(result, cleanup_note)
                    return result
                except asyncio.CancelledError:
                    # Cancelled in-flight RPC may still run on wire; close so it is never reused.
                    logger.warning("Desktop operation for %s cancelled in flight; closing helper", key)
                    self._begin_close(slot, inst)
                    raise
                except p.ComputerError:
                    raise
                except Exception:
                    self._begin_close(slot, inst)
                    raise
        finally:
            slot.admitted -= 1
            self._maybe_drop_slot(key, slot)

    async def _post_run_check(self, inst: _Instance, slot: _Slot, release_inputs_after: bool) -> str:
        disconnected = (
            "Helper disconnected before held-input release could be confirmed; re-observe without replaying."
            if release_inputs_after
            else "Native CUA helper disconnected; re-observe before acting."
        )
        if release_inputs_after and self._usable(inst):
            try:
                await asyncio.wait_for(inst.driver.release_held_inputs(), timeout=_RELEASE_INPUTS_TIMEOUT_SECONDS)
                disconnected = "Helper disconnected after held-input release; re-observe without replaying."
            except Exception:
                logger.warning("release_held_inputs failed for %s", inst.owner.key, exc_info=True)
                inst.failure_reported = True
                self._begin_close(slot, inst)
                return "Failed to confirm held-input release; helper is being restarted. Re-observe without replaying."
        # Drain already queued transport notifications before committing the returned view.
        await asyncio.sleep(0)
        if self._settle(slot, inst):
            return ""
        inst.failure_reported = True
        return disconnected

    async def close(self, key: OwnerKey, *, caller_visible: bool = True) -> bool:
        """Close *key*'s helpers; only caller-visible closes acknowledge ``TakeoverGate``."""
        self._bind_loop()
        slot = self._slots.get(key)
        targets = {inst for inst in self._quota if inst.owner.key == key}
        if slot is not None:
            if targets or slot.current is not None or slot.admitted > 0:
                slot.close_epoch += 1
            if slot.current is not None:
                targets.add(slot.current)
        pairs = [(inst, task) for inst in targets if (task := self._begin_close(slot, inst)) is not None]
        err: p.ComputerError | None = None
        if pairs:
            outcomes = await asyncio.gather(*(asyncio.shield(task) for _, task in pairs))
            err = self._domains.acknowledge_outcomes([i for i, _ in pairs], outcomes, caller_visible=caller_visible)
        if caller_visible:
            self._domains.on_explicit_close(key)
        if err is not None:
            raise err
        return bool(pairs)

    def terminate_all_sync(self) -> None:
        self._terminate_all_sync(preserve_takeovers=False)

    def _terminate_all_sync(self, *, preserve_takeovers: bool) -> None:
        if not preserve_takeovers:
            self._takeovers.clear()
        instances = self._quota | {slot.current for slot in self._slots.values() if slot.current is not None}
        for slot in self._slots.values():
            slot.close_epoch += 1
            self._cancel_idle(slot)
            slot.current = None
        loop_closed = self._loop is None or self._loop.is_closed()
        self._domains.clear_for_terminate(preserve_gates=preserve_takeovers)
        for inst in instances:
            sd.cancel_tasks(
                *inst.pending_tasks, inst.reap_task, inst.close_task, inst.finish_task, loop_closed=loop_closed
            )
            inst.pending_tasks.clear()
            inst.reap_task = inst.close_task = inst.finish_task = None
            if self._terminate(inst):
                with contextlib.suppress(Exception):
                    inst.driver.finalize_exit()
                if not inst.driver.is_open:
                    inst.state = "CLOSED"
                    continue
            inst.state = "CLOSING"
            self._domains.get(inst.resource_id).quota.add(inst)
            self._arm_exit_watcher(inst)
        self._slots = {}
        self._loop = None
        self._domains.release_empty()
        if not self._quota:
            self._domains.close_backend_sync()

    def _bind_loop(self) -> None:
        loop = asyncio.get_running_loop()
        if self._loop is loop:
            return
        if self._loop is not None and (self._slots or self._quota):
            if not self._loop.is_closed():
                raise RuntimeError("The computer registry belongs to another running event loop.")
            logger.warning("Event loop of computer registry closed with helper running; killing it")
            self._terminate_all_sync(preserve_takeovers=True)
        self._loop = loop
        for inst in self._quota:
            if inst.state == "CLOSING":
                self._arm_exit_watcher(inst)

    @staticmethod
    def _terminate(inst: _Instance) -> bool:
        return sd.terminate_driver(inst.driver, inst.owner.key, logger)

    @staticmethod
    def _usable(inst: _Instance) -> bool:
        return inst.state == "READY" and inst.driver.is_open and inst.driver.is_connected

    async def _await_bounded[T](
        self, coro: Awaitable[T], seconds: float, inst: _Instance, slot: _Slot | None = None
    ) -> T:
        def _on_hang() -> None:
            logger.warning(
                "Desktop operation for %s ignored cancel grace (%gs); moving helper to CLOSING",
                inst.owner.key,
                _CALLER_CANCEL_GRACE_SECONDS,
            )
            self._begin_close(slot, inst)

        return await sd.await_bounded(
            coro,
            seconds,
            inst.pending_tasks,
            deadline_grace=_DEADLINE_CANCEL_GRACE_SECONDS,
            cancel_grace=_CALLER_CANCEL_GRACE_SECONDS,
            on_cancel_hang=_on_hang if slot is not None else None,
        )

    async def _close_and_ack(self, slot: _Slot | None, inst: _Instance, *, deadline: float | None = None) -> None:
        if (task := self._begin_close(slot, inst)) is None:
            return
        out = await sd.await_shielded_bounded(
            task, deadline, f"Desktop helper did not start within {self.config.start_timeout:g}s."
        )
        self._domains.acknowledge_one(inst, out)
        if out.cleanup_error is not None:
            raise out.cleanup_error

    async def _acquire(self, slot: _Slot, owner: Owner, bound: _Instance | None, seen_epoch: int) -> _Instance:
        inst = slot.current
        if inst is not None and not self._usable(inst):
            self._begin_close(slot, inst)
            inst = None
        if bound is not None:
            if inst is not bound or not self._instance_matches_config(inst, owner):
                raise p.ComputerError("not_found", "Desktop helper was closed or restarted.")
            return inst
        start_limit = _limit(self.config.start_timeout)
        deadline = (time.monotonic() + start_limit) if start_limit is not None else None
        if inst is not None:
            if self._instance_matches_config(inst, owner):
                return inst
            await self._close_and_ack(slot, inst, deadline=deadline)
        for closing in [i for i in self._quota if i.owner.key == owner.key and i.state == "CLOSING"]:
            await self._close_and_ack(None, closing, deadline=deadline)
        if not self._slot_valid(owner.key, slot, seen_epoch):
            raise p.ComputerError("not_found", "Desktop helper was closed while waiting.")
        return await self._start(slot, owner, seen_epoch, deadline=deadline)

    async def _start(self, slot: _Slot, owner: Owner, seen_epoch: int, *, deadline: float | None = None) -> _Instance:
        factory, base_config = self._factory, self.config
        if deadline is None and (start_limit := _limit(base_config.start_timeout)) is not None:
            deadline = time.monotonic() + start_limit
        resource_id, cfg_ver, pinned, domain, driver = await self._domains.admit_start(
            owner,
            base_config,
            factory,
            _default_driver_factory,
            self._slots,
            self._begin_close,
            self._finish,
            lambda: self._slot_valid(owner.key, slot, seen_epoch),
            lambda: self.config,
            deadline=deadline,
        )
        inst = _Instance(owner, driver, resource_id=resource_id, config_version=cfg_ver, pinned_target=pinned)
        domain.quota.add(inst)
        slot.current = inst
        try:
            if not self._slot_valid(owner.key, slot, seen_epoch) or not self._instance_matches_config(inst, owner):
                raise p.ComputerError("not_found", "Desktop helper closed or configuration changed during startup.")
            remaining = (deadline - time.monotonic()) if deadline is not None else 0.0
            if deadline is not None and remaining <= 0.0:
                raise _DeadlineExceeded
            await self._await_bounded(
                inst.driver.start(on_disconnect=functools.partial(self._on_disconnect, inst)),
                remaining if deadline is not None else 0.0,
                inst,
            )
            if (
                inst.state != "STARTING"
                or not self._slot_valid(owner.key, slot, seen_epoch)
                or slot.current is not inst
                or not inst.driver.is_connected
                or not self._instance_matches_config(inst, owner)
            ):
                raise p.ComputerError("not_found", "Desktop helper closed or configuration changed during startup.")
        except _DeadlineExceeded as exc:
            logger.warning("Desktop helper for %s did not start within %gs", owner.key, base_config.start_timeout)
            await self._retire_or_close(slot, inst, deadline=deadline)
            raise p.ComputerError(
                "timeout", f"Desktop helper did not start within {base_config.start_timeout:g}s."
            ) from exc
        except GeneratorExit:
            raise
        except BaseException:
            await self._retire_or_close(slot, inst, deadline=deadline)
            raise
        inst.state = "READY"
        inst.ever_ready = True
        return inst

    def _detach_slot(self, slot: _Slot | None, inst: _Instance) -> None:
        if slot is not None and slot.current is inst:
            self._cancel_idle(slot)
            slot.current = None
            self._maybe_drop_slot(inst.owner.key, slot)

    async def _retire_or_close(self, slot: _Slot, inst: _Instance, *, deadline: float | None = None) -> None:
        """Finalize an already-closed unstarted instance off-loop, bounded by *deadline* while retaining ownership."""
        if inst.ever_ready or inst.driver.is_open or inst.state != "STARTING" or inst.close_task or inst.finish_task:
            self._begin_close(slot, inst)
            return
        inst.state = "CLOSING"
        self._detach_slot(slot, inst)
        await self._finish(inst, record_gate=False, deadline=deadline)

    def _settle(self, slot: _Slot, inst: _Instance) -> bool:
        """Commit helper reuse and publication of its interaction IDs together."""
        inst.last_used = time.monotonic()
        if slot.current is not inst or inst.state != "READY":
            return False
        if not self._usable(inst):
            self._begin_close(slot, inst)
            return False
        self._arm_idle(slot, inst)
        return True

    def _on_disconnect(self, inst: _Instance) -> None:
        if inst.state == "CLOSED":
            return
        if self._loop is None or self._loop is not sd.running_loop():
            logger.error("CUA driver for %s reported disconnect off the registry event loop", inst.owner.key)
            raise RuntimeError("on_disconnect must be called on the computer registry's event loop thread.")
        self._begin_close(self._slots.get(inst.owner.key), inst)

    def _begin_close(self, slot: _Slot | None, inst: _Instance) -> asyncio.Task[CloseOutcome] | None:
        if inst.state == "CLOSED":
            return None
        loop = asyncio.get_running_loop()
        inst.state = "CLOSING"
        self._detach_slot(slot, inst)
        if inst.close_task is None or inst.close_task.done():
            inst.close_task = loop.create_task(self._run_close(inst))
            inst.close_task.add_done_callback(sd.consume_task_exception)
        return inst.close_task

    async def _run_close(self, inst: _Instance) -> CloseOutcome:
        reason: str | None = None
        cleanup_error: p.ComputerError | None = None
        try:
            await self._await_bounded(inst.driver.close(), self.config.close_timeout, inst)
            if inst.driver.is_open:
                reason = "close() returned with driver still open"
        except p.ComputerError as exc:
            cleanup_error = exc
            if inst.driver.is_open:
                reason = repr(exc)
        except _DeadlineExceeded:
            reason = f"timed out after {self.config.close_timeout:g}s"
        except Exception as exc:  # noqa: BLE001
            reason = repr(exc)
        except GeneratorExit:
            # Never await or submit to ThreadPoolExecutor during coroutine GC destruction.
            raise
        except BaseException as exc:
            logger.warning("Graceful close of CUA helper %s interrupted (%r); killing it", inst.owner.key, exc)
            try:
                if await sd.run_sync(self._terminate, inst):
                    await self._finish(inst)
            finally:
                if inst.state != "CLOSED":
                    inst.close_task = None
                    self._arm_exit_watcher(inst)
            raise

        out: CloseOutcome | None = None
        if reason is None:
            out = CloseOutcome.snapshot(inst.driver, finished=True, error=cleanup_error)
        else:
            logger.warning("Graceful close of CUA helper %s failed (%s); killing it", inst.owner.key, reason)
            if await sd.run_sync(self._terminate, inst):
                forced = reason if inst.driver.peek_shutdown().forced else None
                out = CloseOutcome.snapshot(inst.driver, finished=True, error=cleanup_error, forced_reason=forced)
        if out is not None:
            await self._finish(inst, out)
            if inst.state == "CLOSED":
                return out

        inst.close_task = None
        self._arm_exit_watcher(inst)
        msg = f"Desktop helper for {inst.owner.key} could not be terminated; lease remains reserved until exit is confirmed."
        out = CloseOutcome.snapshot(inst.driver, error=cleanup_error)
        msg = f"{out.cleanup_error.message} {msg}" if out.cleanup_error is not None else msg
        return replace(out, cleanup_error=p.ComputerError("unavailable", msg))

    def _arm_exit_watcher(self, inst: _Instance) -> None:
        """Background reaper so a CLOSING instance that later exits (or finishes late-spawn reap) releases the lease."""
        if inst.state == "CLOSED" or (inst.reap_task is not None and not inst.reap_task.done()):
            return
        loop = sd.running_loop()
        if loop is None or loop.is_closed():
            return

        async def _watch() -> None:
            try:
                while inst.state == "CLOSING":
                    if not inst.driver.is_open:
                        await self._finish(inst)
                        if inst.state == "CLOSED":
                            return
                    await asyncio.sleep(0.05)
            except asyncio.CancelledError:
                return
            finally:
                if inst.reap_task is asyncio.current_task():
                    inst.reap_task = None

        inst.reap_task = loop.create_task(_watch())
        inst.reap_task.add_done_callback(sd.consume_task_exception)

    async def _finish(
        self,
        inst: _Instance,
        out: CloseOutcome | None = None,
        *,
        record_gate: bool = True,
        deadline: float | None = None,
    ) -> None:
        if inst.state == "CLOSED":
            return
        task = inst.finish_task if inst.finish_task is not None and not inst.finish_task.done() else None
        if task is None:

            async def _commit() -> None:
                try:
                    try:
                        await sd.run_sync(inst.driver.finalize_exit)
                    except asyncio.CancelledError:
                        self._arm_exit_watcher(inst)
                        raise
                    except Exception:
                        logger.exception("Could not finalize an exited desktop helper")
                    if inst.driver.is_open:
                        self._arm_exit_watcher(inst)
                        return
                    final_out = (out or CloseOutcome.snapshot(inst.driver, finished=True)) if record_gate else None
                    await self._domains.finish_instance_async(inst.resource_id, inst, final_out)
                    inst.state = "CLOSED"
                    inst.close_task = None
                    reap, inst.reap_task = inst.reap_task, None
                    if reap is not asyncio.current_task():
                        sd.cancel_tasks(reap)
                finally:
                    if inst.finish_task is asyncio.current_task():
                        inst.finish_task = None

            task = asyncio.get_running_loop().create_task(_commit())
            inst.finish_task = task
            task.add_done_callback(sd.consume_task_exception)
        if deadline is None:
            await asyncio.shield(task)
        elif (rem := deadline - time.monotonic()) > 0.0:
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(asyncio.shield(task), timeout=rem)

    def _maybe_drop_slot(self, key: OwnerKey, slot: _Slot) -> None:
        if slot.current is None and slot.admitted == 0 and slot.idle_task is None and self._slots.get(key) is slot:
            self._slots.pop(key, None)

    def _cancel_idle(self, slot: _Slot) -> None:
        task, slot.idle_task = slot.idle_task, None
        if task is not None and (sd.running_loop() is None or task is not asyncio.current_task()):
            sd.cancel_tasks(task)

    def _arm_idle(self, slot: _Slot, inst: _Instance) -> None:
        self._cancel_idle(slot)
        idle = inst.owner.idle_seconds
        if idle <= 0 or inst.state != "READY":
            return

        async def _reclaim() -> None:
            with contextlib.suppress(asyncio.CancelledError):
                while slot.current is inst and inst.state == "READY":
                    remaining = idle - (time.monotonic() - inst.last_used)
                    if remaining > 0 or slot.admitted > 0:
                        await asyncio.sleep(remaining if remaining > 0 else min(idle, 0.05))
                        continue
                    slot.idle_task = None
                    self._begin_close(slot, inst)
                    return
            if slot.idle_task is asyncio.current_task():
                slot.idle_task = None
                self._maybe_drop_slot(inst.owner.key, slot)

        slot.idle_task = asyncio.get_running_loop().create_task(_reclaim())


registry = ComputerRegistry()
atexit.register(registry.terminate_all_sync)
