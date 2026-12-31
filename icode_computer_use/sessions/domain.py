# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""Per-resource desktop admission domain and self-pruning pool for parallel desktop execution."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Final, Protocol

from ..lease import DEFAULT_LOCAL_RESOURCE_ID, DesktopLease, default_private_lease_dir, normalize_resource_id
from ..policy import ComputerConfig, Owner, OwnerKey
from ..protocol import ComputerDriver, ComputerError
from ..shutdown import CloseOutcome, TakeoverGate, first_cleanup_error, takeover_blocked_error
from .backend import LocalSessionBackend, ResourceResolver, SessionBackend

logger = logging.getLogger(__name__)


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

    def lease_obj(self, configured_dir: str) -> DesktopLease:
        target_dir = Path(configured_dir) if configured_dir else default_private_lease_dir()
        if self.lease is not None and not self.lease.held and self.lease.directory != target_dir:
            self.lease = None
        if self.lease is None:
            self.lease = DesktopLease(target_dir, resource_id=self.resource_id)
        return self.lease

    def reset_idle_lease(self) -> None:
        if not self.quota and self.lease is not None and not self.lease.held:
            self.lease = None

    def release_if_empty(self) -> None:
        if not self.quota and self.lease is not None:
            self.lease.release()
            self.lease = None

    @property
    def is_prunable(self) -> bool:
        return not self.quota and not self.takeover_gate.has_pending and (self.lease is None or not self.lease.held)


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
        self._resolver = resource_resolver
        self._config_version = 0

    @property
    def config_version(self) -> int:
        return self._config_version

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
            self._backend = session_backend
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
        self.prune()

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
            return
        for rid in [rid for rid, domain in self._domains.items() if domain.is_prunable]:
            self._domains.pop(rid, None)

    def clear_for_terminate(self, *, preserve_gates: bool = False) -> None:
        for domain in self._domains.values():
            if not preserve_gates:
                domain.takeover_gate.clear()
            domain.quota.clear()

    def release_empty(self) -> None:
        for domain in list(self._domains.values()):
            domain.release_if_empty()
        self.prune()

    def discard_and_release(self, resource_id: str, inst: T) -> None:
        domain = self._domains.get(resource_id)
        if domain is None:
            return
        domain.quota.discard(inst)
        domain.release_if_empty()
        self.prune(resource_id)

    def record_finish(self, resource_id: str, inst: T, out: CloseOutcome) -> None:
        domain = self.get(resource_id)
        domain.takeover_gate.record(inst, out)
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
    ) -> None:
        """Reclaim an idle helper on *resource_id*, finalize dead survivors, or fail fast with ``lease_busy``."""
        while (domain := self._domains.get(resource_id)) is not None and domain.quota:
            other = next(iter(domain.quota))
            if other.state == "CLOSING" and not other.driver.is_open and other.close_task is None:
                await finish(other)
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
            out = await asyncio.shield(task)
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

    def acquire_driver(
        self,
        resource_id: str,
        owner: Owner,
        base_config: ComputerConfig,
        factory: Callable[[Owner, ComputerConfig], ComputerDriver],
    ) -> tuple[DesktopDomain[T], ComputerDriver]:
        if self.resolve_resource_id(owner, base_config) != resource_id:
            raise ComputerError("not_found", "Desktop target changed before acquisition; retry the call.")
        domain = self.get(resource_id)
        if (blocked := domain.takeover_gate.consume()) is not None:
            self.prune(resource_id)
            raise blocked
        lease = domain.lease_obj(base_config.lease_dir)
        try:
            lease.acquire(str(owner.key))
            config = replace(base_config, helper_path=owner.helper_path) if owner.helper_path else base_config
            return domain, factory(owner, config)
        except BaseException:
            domain.release_if_empty()
            self.prune(resource_id)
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


__all__ = ["UNSET", "DesktopDomain", "DomainPool", "UnsetType"]
