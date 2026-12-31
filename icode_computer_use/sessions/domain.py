# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""Per-resource desktop admission domain and self-pruning pool for parallel desktop execution."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import time
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Final, Literal, Protocol

from ..lease import DEFAULT_LOCAL_RESOURCE_ID, DesktopLease, default_private_lease_dir, normalize_resource_id
from ..policy import ComputerConfig, Owner, OwnerKey
from ..protocol import ComputerDriver, ComputerError
from ..shutdown import (
    CloseOutcome,
    TakeoverGate,
    await_shielded_bounded,
    consume_task_exception,
    first_cleanup_error,
    takeover_blocked_error,
)
from .backend import (
    DesktopIdentity,
    LocalSessionBackend,
    PreparedTarget,
    ResourceResolver,
    SessionBackend,
    accepts_kwarg,
    run_off_loop_claimed,
    start_cleanup_thread,
)

logger = logging.getLogger(__name__)
RuntimeState = Literal["STARTING", "READY", "CLOSING", "CLOSED"]


@dataclass(eq=False)
class RuntimeInstance:
    """Live or closing desktop driver instance owned by ``ComputerRegistry``."""

    owner: Owner
    driver: ComputerDriver
    resource_id: str = DEFAULT_LOCAL_RESOURCE_ID
    config_version: int = 0
    state: RuntimeState = "STARTING"
    ever_ready: bool = False
    failure_reported: bool = False
    pinned_target: bool = False
    last_used: float = field(default_factory=time.monotonic)
    close_task: asyncio.Task[CloseOutcome] | None = None
    finish_task: asyncio.Task[None] | None = None
    reap_task: asyncio.Task[None] | None = None
    pending_tasks: set[asyncio.Task[Any]] = field(default_factory=set)


@dataclass
class OwnerSlot:
    """Per-owner serialization lock, close epoch, and active desktop instance pointer."""

    lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    admitted: int = 0
    close_epoch: int = 0
    invocation_id: str | None = None
    first_call: float = 0.0
    current: RuntimeInstance | None = None
    idle_task: asyncio.Task[None] | None = None


class UnsetType:
    """Sentinel distinguishing an omitted optional argument from an explicit ``None``."""


UNSET: Final = UnsetType()


class _OwnedResource(Protocol):
    @property
    def resource_id(self) -> str: ...


class _ManagedInstance(_OwnedResource, Protocol):
    @property
    def owner(self) -> Owner: ...

    @property
    def driver(self) -> ComputerDriver: ...

    @property
    def state(self) -> str: ...

    @property
    def close_task(self) -> asyncio.Task[CloseOutcome] | None: ...


@dataclass
class DesktopDomain[T]:
    """Exclusive execution domain for one interactive desktop ``resource_id``."""

    resource_id: str
    quota: set[T] = field(default_factory=set)
    takeover_gate: TakeoverGate = field(default_factory=TakeoverGate)
    lease: DesktopLease | None = None
    acquiring: bool = False

    def lease_obj(self, configured_dir: str) -> DesktopLease:
        target_dir = Path(configured_dir) if configured_dir else default_private_lease_dir()
        if self.lease is not None and not self.lease.held and self.lease.directory != target_dir:
            self.lease = None
        if self.lease is None:
            self.lease = DesktopLease(target_dir, resource_id=self.resource_id)
        return self.lease

    def reset_idle_lease(self) -> None:
        if not self.quota and not self.acquiring and self.lease is not None and not self.lease.held:
            self.lease = None

    def release_if_empty(self) -> None:
        if not self.quota and not self.acquiring and self.lease is not None:
            self.lease.release()
            self.lease = None

    @property
    def is_prunable(self) -> bool:
        return (
            not self.quota
            and not self.acquiring
            and not self.takeover_gate.has_pending
            and (self.lease is None or not self.lease.held)
        )


class DomainPool[T: _ManagedInstance]:
    """Registry-owned map of ``resource_id`` -> ``DesktopDomain`` with config versioning and pruning."""

    def __init__(
        self,
        *,
        session_backend: SessionBackend | None = None,
        resource_resolver: ResourceResolver | None = None,
    ) -> None:
        self._domains: dict[str, DesktopDomain[T]] = {}
        self._backend: SessionBackend = session_backend or LocalSessionBackend()
        self._retired_backends: list[SessionBackend] = []
        self._resolver = resource_resolver
        self._config_version = 0

    @property
    def config_version(self) -> int:
        return self._config_version

    @property
    def has_custom_resolver(self) -> bool:
        return self._resolver is not None

    def configure(
        self,
        *,
        session_backend: SessionBackend | None = None,
        resource_resolver: ResourceResolver | None | UnsetType = UNSET,
        reset_idle_leases: bool = False,
        bump_version: bool = False,
    ) -> None:
        changed = bump_version
        if session_backend is not None:
            old_backend = self._backend
            self._backend = session_backend
            if self._has_active_work():
                retire_idle = getattr(old_backend, "retire_idle_sync", None)
                if callable(retire_idle):
                    retire_idle()
                self._retired_backends.append(old_backend)
            else:
                self._close_one_backend(old_backend)
                self._drain_retired_backends()
            changed = True
        if not isinstance(resource_resolver, UnsetType):
            self._resolver = resource_resolver
            changed = True
        if reset_idle_leases:
            for domain in self._domains.values():
                domain.reset_idle_lease()
            changed = True
        if changed:
            self._config_version += 1
            clear_fb = getattr(self._backend, "clear_fallbacks", None)
            if callable(clear_fb):
                clear_fb()
        self.prune()

    async def prepare_target(
        self, owner: Owner, config: ComputerConfig, *, deadline: float | None = None
    ) -> PreparedTarget:
        if self._resolver is not None:
            rid = normalize_resource_id(self._resolver(owner, config))
            return PreparedTarget(identity=DesktopIdentity(resource_id=rid), pinned=False)
        prep = getattr(self._backend, "prepare_target", None)
        if callable(prep):
            target = (
                await prep(owner, config, deadline=deadline)
                if accepts_kwarg(prep, "deadline")
                else await prep(owner, config)
            )
            assert isinstance(target, PreparedTarget)
            return replace(
                target,
                identity=replace(target.identity, resource_id=normalize_resource_id(target.identity.resource_id)),
            )
        ident = self._backend.resolve_identity(owner, config)
        return PreparedTarget(
            identity=replace(ident, resource_id=normalize_resource_id(ident.resource_id)), pinned=False
        )

    def on_explicit_close(self, key: OwnerKey) -> None:
        fn = getattr(self._backend, "on_explicit_close", None)
        if callable(fn):
            fn(key)

    @staticmethod
    def _close_one_backend(backend: SessionBackend) -> None:
        fn = getattr(backend, "close_sync", None)
        if callable(fn):
            fn()

    def _has_active_work(self) -> bool:
        return any(domain.quota or domain.acquiring for domain in self._domains.values())

    def _drain_retired_backends(self) -> None:
        if not self._retired_backends or self._has_active_work():
            return
        retired, self._retired_backends = self._retired_backends, []
        for backend in retired:
            with contextlib.suppress(Exception):
                self._close_one_backend(backend)

    def close_backend_sync(self) -> None:
        self._drain_retired_backends()
        self._close_one_backend(self._backend)

    def resolve_resource_id(self, owner: Owner, config: ComputerConfig) -> str:
        raw = (
            self._resolver(owner, config)
            if self._resolver is not None
            else self._backend.resolve_identity(owner, config).resource_id
        )
        return normalize_resource_id(raw)

    def get(self, resource_id: str) -> DesktopDomain[T]:
        canonical = normalize_resource_id(resource_id)
        domain = self._domains.get(canonical)
        if domain is None:
            domain = DesktopDomain(resource_id=canonical)
            self._domains[canonical] = domain
        return domain

    def all_instances(self) -> set[T]:
        return {inst for domain in self._domains.values() for inst in domain.quota}

    def prune(self, resource_id: str | None = None) -> None:
        if resource_id is not None:
            domain = self._domains.get(resource_id)
            if domain is not None and domain.is_prunable:
                self._domains.pop(resource_id, None)
            self._drain_retired_backends()
            return
        for rid in [rid for rid, domain in self._domains.items() if domain.is_prunable]:
            self._domains.pop(rid, None)
        self._drain_retired_backends()

    def clear_for_terminate(self, *, preserve_gates: bool = False) -> None:
        for domain in self._domains.values():
            if not preserve_gates:
                domain.takeover_gate.clear()
            domain.quota.clear()

    def release_empty(self) -> None:
        for domain in list(self._domains.values()):
            domain.release_if_empty()
        self.prune()

    def _schedule_prune(self, loop: asyncio.AbstractEventLoop, resource_id: str) -> None:
        if not loop.is_closed():
            with contextlib.suppress(RuntimeError):
                loop.call_soon_threadsafe(self.prune, resource_id)

    def _release_lease_in_bg(
        self, resource_id: str, domain: DesktopDomain[T], ls: DesktopLease, loop: asyncio.AbstractEventLoop
    ) -> None:
        try:
            ls.release()
        finally:
            if domain.lease is ls:
                domain.lease = None
            domain.acquiring = False
            self._schedule_prune(loop, resource_id)

    async def finish_instance_async(self, resource_id: str, inst: T, out: CloseOutcome | None = None) -> None:
        """Record exit outcome, release lease off-loop when *inst* is last owner, then discard quota & prune."""
        domain = self.get(resource_id) if out is not None else self._domains.get(resource_id)
        if domain is None:
            return
        if out is not None:
            domain.takeover_gate.record(inst, out)
        no_other_owners = not (domain.quota - {inst})
        if no_other_owners and not domain.acquiring and domain.lease is not None and domain.lease.held:
            ls = domain.lease
            domain.acquiring = True
            loop = asyncio.get_running_loop()
            done = start_cleanup_thread(
                lambda: self._release_lease_in_bg(resource_id, domain, ls, loop), name="cua-lease-release"
            )
            try:
                await done.wait_async()
            finally:
                domain.quota.discard(inst)
                if not domain.acquiring:
                    self.prune(resource_id)
            return
        domain.quota.discard(inst)
        domain.release_if_empty()
        self.prune(resource_id)

    async def ensure_singleton(
        self,
        owner: Owner,
        resource_id: str,
        slots: Mapping[OwnerKey, Any],
        begin_close: Callable[[Any, Any], asyncio.Task[CloseOutcome] | None],
        finish: Callable[[Any], Awaitable[None]],
        *,
        deadline: float | None = None,
    ) -> None:
        """Reclaim an idle helper on *resource_id*, finalize dead survivors, or fail fast with ``lease_busy``."""
        while (domain := self._domains.get(resource_id)) is not None and (domain.quota or domain.acquiring):
            if domain.acquiring:
                raise ComputerError(
                    "lease_busy",
                    "The physical desktop is currently starting for another invocation; wait for it to finish.",
                )
            if deadline is not None and time.monotonic() >= deadline:
                raise ComputerError("timeout", "Desktop startup timed out before reclaiming previous idle helper.")
            other = next(iter(domain.quota))
            if other.state == "CLOSING" and not other.driver.is_open and other.close_task is None:
                finish_task = asyncio.ensure_future(finish(other))
                finish_task.add_done_callback(consume_task_exception)
                await await_shielded_bounded(
                    finish_task, deadline, "Desktop startup timed out while waiting for previous helper to finalize."
                )
                continue
            other_slot = slots.get(other.owner.key)
            is_idle = (
                other.owner.key != owner.key
                and other.state == "READY"
                and other_slot is not None
                and other_slot.current is other
                and other_slot.admitted == 0
                and not other_slot.lock.locked()
            )
            if not is_idle:
                raise ComputerError(
                    "lease_busy",
                    "The physical desktop is currently in use by another active invocation; wait for it to finish.",
                )
            logger.info("Reclaiming idle desktop helper from %s for %s", other.owner.key, owner.key)
            if (task := begin_close(other_slot, other)) is None:
                continue
            out = await await_shielded_bounded(
                task, deadline, "Desktop startup timed out while waiting for previous idle helper to close."
            )
            live_domain = self._domains.get(resource_id)
            if live_domain is not None and other in live_domain.quota:
                raise ComputerError(
                    "lease_busy", "Previous desktop helper could not be terminated; desktop remains reserved."
                )
            if out.blocks_takeover:
                if live_domain is not None:
                    live_domain.takeover_gate.acknowledge(other, out)
                    self.prune(resource_id)
                raise takeover_blocked_error()

    def ensure_factory_allowed(
        self,
        resource_id: str,
        factory: Callable[[Owner, ComputerConfig], ComputerDriver],
        default_factory: Callable[[Owner, ComputerConfig], ComputerDriver],
    ) -> None:
        if factory is default_factory and resource_id != DEFAULT_LOCAL_RESOURCE_ID:
            raise ComputerError(
                "unavailable",
                f"Default local helper cannot isolate desktop resource {resource_id!r}; "
                "configure a dedicated driver factory.",
            )

    async def admit_start(
        self,
        owner: Owner,
        base_config: ComputerConfig,
        factory: Callable[[Owner, ComputerConfig], ComputerDriver],
        default_factory: Callable[[Owner, ComputerConfig], ComputerDriver],
        slots: Mapping[OwnerKey, Any],
        begin_close: Callable[[Any, Any], asyncio.Task[CloseOutcome] | None],
        finish: Callable[[Any], Awaitable[None]],
        slot_valid: Callable[[], bool],
        current_config: Callable[[], ComputerConfig],
        *,
        deadline: float | None = None,
    ) -> tuple[str, int, bool, DesktopDomain[T], ComputerDriver]:
        """Prepare target, validate admission generation, enforce singleton, and acquire lease + driver off-loop."""
        cfg_ver = self._config_version
        use_backend_prep = factory is default_factory and self._resolver is None
        prepared: PreparedTarget | None = None
        if deadline is None and base_config.start_timeout > 0:
            deadline = time.monotonic() + base_config.start_timeout

        if use_backend_prep:
            rem_prep = max(0.0, deadline - time.monotonic()) if deadline is not None else None
            if rem_prep is not None and rem_prep <= 0.0:
                raise ComputerError(
                    "timeout", f"Desktop target preparation did not complete within {base_config.start_timeout:g}s."
                )
            try:
                coro = self.prepare_target(owner, base_config, deadline=deadline)
                prepared = await (asyncio.wait_for(coro, timeout=rem_prep) if rem_prep is not None else coro)
            except TimeoutError as exc:
                raise ComputerError(
                    "timeout", f"Desktop target preparation did not complete within {base_config.start_timeout:g}s."
                ) from exc
            resource_id = prepared.identity.resource_id
            effective_factory = prepared.driver_factory or factory
            pinned = prepared.pinned
        else:
            resource_id = self.resolve_resource_id(owner, base_config)
            effective_factory = factory
            pinned = False

        reserved_domain: DesktopDomain[T] | None = None
        acquired_lease: DesktopLease | None = None
        acquire_handed_off = False
        try:
            # Validate slot epoch & config IMMEDIATELY after preparation, BEFORE any idle-reclaim side effects!
            if not slot_valid():
                raise ComputerError("not_found", "Desktop helper was closed while waiting.")
            if self._config_version != cfg_ver or (
                not pinned and self.resolve_resource_id(owner, current_config()) != resource_id
            ):
                raise ComputerError("not_found", "Desktop configuration changed while waiting; retry the call.")

            self.ensure_factory_allowed(resource_id, effective_factory, default_factory)
            await self.ensure_singleton(owner, resource_id, slots, begin_close, finish, deadline=deadline)

            # Revalidate slot, config, and remaining startup deadline AFTER awaited reclamation.
            if not slot_valid():
                raise ComputerError("not_found", "Desktop helper was closed while waiting.")
            if self._config_version != cfg_ver or (
                not pinned and self.resolve_resource_id(owner, current_config()) != resource_id
            ):
                raise ComputerError("not_found", "Desktop configuration changed while waiting; retry the call.")
            if not pinned and self.resolve_resource_id(owner, base_config) != resource_id:
                raise ComputerError("not_found", "Desktop target changed before acquisition; retry the call.")
            if deadline is not None and time.monotonic() >= deadline:
                raise ComputerError("timeout", f"Desktop helper did not start within {base_config.start_timeout:g}s.")

            domain = self.get(resource_id)
            if domain.quota or domain.acquiring:
                raise ComputerError(
                    "lease_busy",
                    "The physical desktop is currently in use by another active invocation; wait for it to finish.",
                )
            if (blocked := domain.takeover_gate.consume()) is not None:
                self.prune(resource_id)
                raise blocked
            lease = domain.lease_obj(base_config.lease_dir)
            domain.acquiring = True
            reserved_domain = domain
            loop = asyncio.get_running_loop()

            def _acquire_sync() -> DesktopLease:
                lease.acquire(str(owner.key))
                return lease

            def _clear_acquiring(dom: DesktopDomain[T] = domain) -> None:
                dom.acquiring = False
                self._schedule_prune(loop, resource_id)

            rem_acq: float | None = None
            if deadline is not None:
                rem_acq = deadline - time.monotonic()
                if rem_acq <= 0.0:
                    raise ComputerError(
                        "timeout", f"Desktop helper did not start within {base_config.start_timeout:g}s."
                    )

            def _on_orphan_lease(ls: DesktopLease, dom: DesktopDomain[T] = domain) -> None:
                self._release_lease_in_bg(resource_id, dom, ls, loop)

            acquire_handed_off = True
            try:
                acquired_lease = await run_off_loop_claimed(
                    _acquire_sync,
                    on_orphan=_on_orphan_lease,
                    on_abandoned_error=_clear_acquiring,
                    timeout_s=rem_acq,
                    name="cua-lease-acquire",
                )
            except TimeoutError as exc:
                raise ComputerError(
                    "timeout", f"Desktop helper did not start within {base_config.start_timeout:g}s."
                ) from exc
            acquire_handed_off = False

            if not slot_valid():
                raise ComputerError("not_found", "Desktop helper was closed while waiting.")
            if self._config_version != cfg_ver or (
                not pinned and self.resolve_resource_id(owner, current_config()) != resource_id
            ):
                raise ComputerError("not_found", "Desktop configuration changed while waiting; retry the call.")
            if deadline is not None and time.monotonic() >= deadline:
                raise ComputerError("timeout", f"Desktop helper did not start within {base_config.start_timeout:g}s.")

            config = replace(base_config, helper_path=owner.helper_path) if owner.helper_path else base_config
            # Construct driver synchronously (still inert — authorization runs inside driver.start() under registry quota!).
            created_driver = effective_factory(owner, config)
            domain.acquiring = False
            reserved_domain = None
            acquired_lease = None
            return resource_id, cfg_ver, pinned, domain, created_driver
        except BaseException as exc:
            if reserved_domain is not None:
                if acquired_lease is not None and not reserved_domain.quota:
                    # Offload potentially blocking kernel lease unlock while retaining domain.acquiring=True!
                    ls_clean, dom_clean = acquired_lease, reserved_domain
                    rb_loop = asyncio.get_running_loop()
                    done = start_cleanup_thread(
                        lambda: self._release_lease_in_bg(resource_id, dom_clean, ls_clean, rb_loop),
                        name="cua-lease-rollback",
                    )
                    rem_rb = (deadline - time.monotonic() - 0.01) if deadline is not None else None
                    if rem_rb is None or rem_rb > 0.0:
                        with contextlib.suppress(asyncio.CancelledError, RuntimeError):
                            await done.wait_async(timeout_s=rem_rb)
                    if not reserved_domain.acquiring:
                        self.prune(resource_id)
                elif acquire_handed_off:
                    # In-flight acquire/orphan cleanup owns clearing domain.acquiring; prune only if already settled.
                    if not reserved_domain.acquiring:
                        self.prune(resource_id)
                else:
                    reserved_domain.acquiring = False
                    reserved_domain.release_if_empty()
                    self.prune(resource_id)
            else:
                self.prune(resource_id)
            if prepared is not None:
                abort_budget = max(0.0, deadline - time.monotonic()) if deadline is not None else None
                if isinstance(exc, (asyncio.CancelledError, KeyboardInterrupt, SystemExit)):
                    with contextlib.suppress(asyncio.CancelledError):
                        await prepared.abort_async(timeout_s=abort_budget)
                else:
                    await prepared.abort_async(timeout_s=abort_budget)
            raise

    def acknowledge_one(self, inst: _OwnedResource, out: CloseOutcome) -> None:
        domain = self._domains.get(inst.resource_id)
        if domain is not None:
            domain.takeover_gate.acknowledge(inst, out)
            self.prune(inst.resource_id)

    def acknowledge_outcomes(
        self,
        instances: Sequence[_OwnedResource],
        outcomes: Sequence[CloseOutcome],
        *,
        caller_visible: bool,
    ) -> ComputerError | None:
        if not caller_visible:
            return first_cleanup_error(outcomes)
        err: ComputerError | None = None
        for inst, out in zip(instances, outcomes, strict=True):
            domain = self._domains.get(inst.resource_id)
            if domain is not None:
                domain.takeover_gate.acknowledge(inst, out)
                self.prune(inst.resource_id)
            if err is None and out.cleanup_error is not None:
                err = out.cleanup_error
        return err


__all__ = ["UNSET", "DesktopDomain", "DomainPool", "OwnerSlot", "RuntimeInstance", "RuntimeState", "UnsetType"]
