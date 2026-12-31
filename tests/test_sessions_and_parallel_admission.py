# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""First-principles per-resource desktop admission, lease hardening, and P0/P1 lifecycle regression tests."""

from __future__ import annotations

import asyncio
import json
import os
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from fake_driver import FakeDriver

from icode_computer_use.lease import (
    DEFAULT_LOCAL_LEASE_NAME,
    DEFAULT_LOCAL_RESOURCE_ID,
    DesktopLease,
    lease_filename_for_resource,
    normalize_resource_id,
)
from icode_computer_use.policy import ComputerConfig, Owner
from icode_computer_use.protocol import ComputerError, NormalizedStep
from icode_computer_use.runtime import ComputerRegistry
from icode_computer_use.sessions import DesktopIdentity, LocalSessionBackend


def test_resource_id_normalization_and_strict_lease_validation(tmp_path: Path) -> None:
    assert normalize_resource_id("") == DEFAULT_LOCAL_RESOURCE_ID
    assert normalize_resource_id("  LOCAL:Default  ") == DEFAULT_LOCAL_RESOURCE_ID
    assert lease_filename_for_resource("") == DEFAULT_LOCAL_LEASE_NAME
    assert lease_filename_for_resource("local:default") == DEFAULT_LOCAL_LEASE_NAME

    child_lock = lease_filename_for_resource("child:session-1")
    vm_lock = lease_filename_for_resource("vm:win11-01")
    assert child_lock != DEFAULT_LOCAL_LEASE_NAME
    assert vm_lock != DEFAULT_LOCAL_LEASE_NAME
    assert child_lock != vm_lock

    # Invalid resource_id raises ComputerError (never raw ValueError).
    for bad_rid in ("../escape", "bad id", "a\x00b", "x" * 129):
        with pytest.raises(ComputerError) as exc:
            normalize_resource_id(bad_rid)
        assert exc.value.code == "bad_request"

    # DesktopLease auto-derives collision-free lock_name from resource_id when lock_name is omitted.
    lease_dir = tmp_path / "leases"
    local_lease = DesktopLease(lease_dir)
    child_lease = DesktopLease(lease_dir, resource_id="child:01")
    assert local_lease.path.name == DEFAULT_LOCAL_LEASE_NAME
    assert child_lease.path.name == lease_filename_for_resource("child:01")
    assert local_lease.path != child_lease.path

    # Strict lock_name validation blocks Windows reserved device names, trailing space/dot, colons, control chars.
    for bad_name in ("../bad.lock", "CON", "nul.lock", "COM1.lock", "bad name.lock", "trail ", "trail.", "a:b", "a\nb"):
        with pytest.raises(ComputerError) as name_exc:
            DesktopLease(lease_dir, lock_name=bad_name)
        assert name_exc.value.code == "permission_denied"


def test_per_resource_leases_are_independent_and_rollback_fd_on_metadata_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    lease_dir = tmp_path / "leases"
    local_lease = DesktopLease(lease_dir)
    child_lease = DesktopLease(lease_dir, resource_id="child:01")

    local_lease.acquire("owner-local")
    child_lease.acquire("owner-child")
    assert local_lease.held and child_lease.held

    contender = DesktopLease(lease_dir, resource_id="child:01")
    with pytest.raises(ComputerError) as busy_exc:
        contender.acquire("owner-child-2")
    assert busy_exc.value.code == "lease_busy"

    local_lease.release()
    child_lease.release()
    contender.acquire("owner-child-2")
    contender.release()

    # P1-07: metadata serialization error after acquiring the kernel lock MUST unlock and close the fd.
    closed_fds: list[int] = []
    real_close = os.close

    def tracking_close(fd: int) -> None:
        closed_fds.append(fd)
        real_close(fd)

    monkeypatch.setattr(os, "close", tracking_close)
    monkeypatch.setattr(json, "dumps", lambda *_a, **_kw: (_ for _ in ()).throw(RuntimeError("boom")))
    broken = DesktopLease(lease_dir, resource_id="child:rollback")
    with pytest.raises(RuntimeError, match="boom"):
        broken.acquire("owner-broken")
    assert not broken.held
    assert len(closed_fds) == 1

    # Verify lock was actually released so a subsequent caller can acquire it immediately.
    monkeypatch.undo()
    reacquire = DesktopLease(lease_dir, resource_id="child:rollback")
    reacquire.acquire("owner-ok")
    reacquire.release()


async def test_default_factory_rejects_non_local_resource_fail_closed(tmp_path: Path) -> None:
    """P0-01: Default local helper factory MUST never start on a non-local resource_id."""
    cfg = ComputerConfig(lease_dir=str(tmp_path / "leases"), session_idle_seconds=0.0)
    reg = ComputerRegistry(config=cfg, resource_resolver=lambda _o, _c: "child:01")
    owner = Owner(("s1", "session", ""), "session", 0.0)

    with pytest.raises(ComputerError) as exc:
        await reg.run(owner, lambda d: d.list_apps())
    assert exc.value.code == "unavailable"
    assert not reg._quota
    assert not reg._domains._domains


async def test_parallel_execution_proven_with_two_sided_barrier_and_same_resource_exclusion(tmp_path: Path) -> None:
    """P1-09: Prove true concurrent execution across resources using a two-sided Event barrier (fails if serialized)."""
    drivers: dict[str, FakeDriver] = {}
    entered_local = asyncio.Event()
    entered_child = asyncio.Event()
    release_barrier = asyncio.Event()

    def factory(owner: Owner, _cfg: ComputerConfig) -> FakeDriver:
        drv = FakeDriver()
        drivers[str(owner.key)] = drv
        return drv

    def resolver(owner: Owner, _cfg: ComputerConfig) -> str:
        return "child:01" if owner.key[2].startswith("sub-child") else DEFAULT_LOCAL_RESOURCE_ID

    cfg = ComputerConfig(lease_dir=str(tmp_path / "leases"), session_idle_seconds=0.0, invocation_idle_seconds=0.0)
    reg = ComputerRegistry(factory=factory, config=cfg, resource_resolver=resolver)

    owner_local = Owner(("s1", "session", ""), "session", 0.0)
    owner_child_1 = Owner(("s1", "sub_agent", "sub-child-1"), "invocation", 0.0)
    owner_child_2 = Owner(("s1", "sub_agent", "sub-child-2"), "invocation", 0.0)

    async def op_local(drv: Any) -> Any:
        entered_local.set()
        await asyncio.wait_for(entered_child.wait(), timeout=2.0)
        await asyncio.wait_for(release_barrier.wait(), timeout=2.0)
        return await drv.list_apps()

    async def op_child(drv: Any) -> Any:
        entered_child.set()
        await asyncio.wait_for(entered_local.wait(), timeout=2.0)
        await asyncio.wait_for(release_barrier.wait(), timeout=2.0)
        return await drv.list_apps()

    task_local = asyncio.create_task(reg.run(owner_local, op_local))
    task_child = asyncio.create_task(reg.run(owner_child_1, op_child))
    await asyncio.wait_for(asyncio.gather(entered_local.wait(), entered_child.wait()), timeout=2.0)

    # While child:01 is active, a second owner targeting child:01 MUST fail fast with lease_busy.
    with pytest.raises(ComputerError) as busy_exc:
        await reg.run(owner_child_2, lambda d: d.list_apps())
    assert busy_exc.value.code == "lease_busy"

    release_barrier.set()
    await asyncio.gather(task_local, task_child)

    # Once owner_child_1 is idle, owner_child_2 reclaims ONLY child:01 without touching owner_local.
    await reg.run(owner_child_2, lambda d: d.list_apps())
    assert not drivers[str(owner_child_1.key)].is_open
    assert drivers[str(owner_child_2.key)].is_open
    assert drivers[str(owner_local.key)].is_open

    reg.terminate_all_sync()
    assert not reg._quota
    assert not reg._domains._domains


async def test_same_owner_resource_switch_reconfig_barrier_and_resolver_clear(tmp_path: Path) -> None:
    """P0-02: Switching resource closes old driver & drops stale peek_state; reconfig across await aborts cleanly."""
    created: list[tuple[str, FakeDriver]] = []
    target = "child:1"

    def factory(_owner: Owner, _cfg: ComputerConfig) -> FakeDriver:
        drv = FakeDriver()
        created.append((target, drv))
        return drv

    cfg = ComputerConfig(lease_dir=str(tmp_path / "leases"), session_idle_seconds=0.0)
    reg = ComputerRegistry(factory=factory, config=cfg, resource_resolver=lambda _o, _c: target)
    owner = Owner(("s1", "session", ""), "session", 0.0)

    await reg.run(owner, lambda d: d.list_apps())
    assert len(created) == 1 and created[0][1].is_open
    assert reg.peek_state(owner.key) is not None

    # Switching target immediately hides stale peek_state and replaces the old driver on next run.
    target = "child:2"
    assert reg.peek_state(owner.key) is None
    await reg.run(owner, lambda d: d.list_apps())
    assert len(created) == 2
    assert not created[0][1].is_open and created[1][1].is_open

    # Explicit resource_resolver=None clears the resolver and falls back to session_backend.
    class _StubBackend(LocalSessionBackend):
        def resolve_identity(self, owner: Owner, config: ComputerConfig) -> DesktopIdentity:
            del owner, config
            return DesktopIdentity(resource_id="child:backend", backend="child", worker_id="w1")

    reg.configure(session_backend=_StubBackend(), resource_resolver=None)
    assert reg._domains.resolve_resource_id(owner, cfg) == "child:backend"
    await reg.run(owner, lambda d: d.list_apps())
    assert not created[1][1].is_open and created[2][1].is_open

    # Reconfiguring during idle-reclaim await aborts cleanly instead of mismatching factory and domain.
    close_started = asyncio.Event()
    allow_close = asyncio.Event()

    class _SlowCloseDriver(FakeDriver):
        async def close(self) -> None:
            close_started.set()
            await allow_close.wait()
            await super().close()

    await reg.close(owner.key)
    slow_drv = _SlowCloseDriver()
    reg.configure(factory=lambda _o, _c: slow_drv, resource_resolver=lambda _o, _c: "child:race")
    owner_a = Owner(("s2", "session", ""), "session", 0.0)
    owner_b = Owner(("s2", "sub_agent", "sub-race"), "invocation", 0.0)
    await reg.run(owner_a, lambda d: d.list_apps())

    reclaim_task = asyncio.create_task(reg.run(owner_b, lambda d: d.list_apps()))
    await asyncio.wait_for(close_started.wait(), timeout=2.0)
    reg.configure(factory=lambda _o, _c: FakeDriver(), resource_resolver=lambda _o, _c: "child:other")
    allow_close.set()

    with pytest.raises(ComputerError) as reconfig_exc:
        await reclaim_task
    assert reconfig_exc.value.code == "not_found"
    assert not reg._quota
    reg.terminate_all_sync()


async def test_terminate_all_sync_invalidates_queued_calls_without_dual_active(tmp_path: Path) -> None:
    """P0-03: Queued calls waiting on an old slot MUST fail after terminate_all_sync() instead of creating dual-active."""
    started = asyncio.Event()
    release = asyncio.Event()
    created: list[FakeDriver] = []

    def factory(_owner: Owner, _cfg: ComputerConfig) -> FakeDriver:
        drv = FakeDriver()
        created.append(drv)
        return drv

    cfg = ComputerConfig(lease_dir=str(tmp_path / "leases"), session_idle_seconds=0.0)
    reg = ComputerRegistry(factory=factory, config=cfg)
    owner = Owner(("s1", "session", ""), "session", 0.0)

    async def hold(drv: Any) -> Any:
        started.set()
        await release.wait()
        return await drv.list_apps()

    t1 = asyncio.create_task(reg.run(owner, hold))
    await asyncio.wait_for(started.wait(), timeout=2.0)
    t2 = asyncio.create_task(reg.run(owner, lambda d: d.list_apps()))
    await asyncio.sleep(0.02)

    reg.terminate_all_sync()
    release.set()
    t3 = asyncio.create_task(reg.run(owner, lambda d: d.list_apps()))
    results = await asyncio.gather(t1, t2, t3, return_exceptions=True)

    assert isinstance(results[1], ComputerError) and results[1].code == "not_found"
    assert not isinstance(results[2], BaseException)
    assert len(reg._quota) == 1
    await reg.close(owner.key)


async def test_cross_domain_human_takeover_and_failed_admission_preserve_latch(tmp_path: Path) -> None:
    """P1-05: Real takeover on child:01 stays blocked across domain switch and failed new-invocation admission."""
    target = "child:01"
    cfg = ComputerConfig(lease_dir=str(tmp_path / "leases"), session_idle_seconds=0.0)
    reg = ComputerRegistry(factory=lambda _o, _c: FakeDriver(), config=cfg, resource_resolver=lambda _o, _c: target)
    owner = Owner(("s1", "session", ""), "session", 0.0)
    blocker = Owner(("s2", "session", ""), "session", 0.0)

    # Start real driver on child:01 and trigger human_takeover.
    await reg.run(owner, lambda d: d.list_apps(), requires_control=True, invocation_id="inv-A")
    reg.yield_input(owner.key, "inv-A")

    # Switch to local:default; same invocation MUST still be blocked even after closing old helper.
    await reg.close(owner.key)
    target = DEFAULT_LOCAL_RESOURCE_ID
    with pytest.raises(ComputerError) as blocked_exc:
        await reg.run(owner, lambda d: d.list_apps(), requires_control=True, invocation_id="inv-A")
    assert blocked_exc.value.code == "human_takeover"

    # Hold local:default busy so inv-B fails admission with lease_busy; inv-A MUST NOT be cleared!
    hold_started = asyncio.Event()
    hold_release = asyncio.Event()

    async def hold_desktop(drv: Any) -> Any:
        hold_started.set()
        await hold_release.wait()
        return await drv.list_apps()

    hold_task = asyncio.create_task(reg.run(blocker, hold_desktop))
    await asyncio.wait_for(hold_started.wait(), timeout=2.0)

    with pytest.raises(ComputerError) as busy_exc:
        await reg.run(owner, lambda d: d.list_apps(), requires_control=True, invocation_id="inv-B")
    assert busy_exc.value.code == "lease_busy"

    hold_release.set()
    await hold_task
    await reg.close(blocker.key)

    # inv-A is STILL blocked because inv-B never succeeded in taking control.
    with pytest.raises(ComputerError) as still_blocked:
        await reg.run(owner, lambda d: d.list_apps(), requires_control=True, invocation_id="inv-A")
    assert still_blocked.value.code == "human_takeover"

    # Once inv-B succeeds, new invocation runs cleanly.
    await reg.run(owner, lambda d: d.list_apps(), requires_control=True, invocation_id="inv-B")
    await reg.close(owner.key)


async def test_domain_pruning_lease_dir_reconfig_and_off_loop_survivor_recovery(tmp_path: Path) -> None:
    """P1-04 & P1-06: Dynamic domains prune cleanly, lease_dir updates after close, and off-loop survivors recover."""
    dir_a = tmp_path / "lease-a"
    dir_b = tmp_path / "lease-b"
    cfg = ComputerConfig(lease_dir=str(dir_a), session_idle_seconds=0.0)
    reg = ComputerRegistry(
        factory=lambda _o, _c: FakeDriver(),
        config=cfg,
        resource_resolver=lambda o, _c: f"child:{o.key[2] or '0'}",
    )

    # Dynamic domains MUST be pruned when closed (no unbounded growth).
    for idx in range(30):
        owner = Owner(("s-prune", "sub_agent", f"r{idx}"), "invocation", 0.0)
        await reg.run(owner, lambda d: d.list_apps())
        await reg.close(owner.key)
    assert not reg._domains._domains

    # Changing lease_dir while active MUST take effect on the next start after close.
    owner_dir = Owner(("s-dir", "session", ""), "session", 0.0)
    await reg.run(owner_dir, lambda d: d.list_apps())
    assert (dir_a / lease_filename_for_resource("child:0")).is_file()
    reg.configure(config=replace(cfg, lease_dir=str(dir_b)))
    await reg.close(owner_dir.key)
    await reg.run(owner_dir, lambda d: d.list_apps())
    assert (dir_b / lease_filename_for_resource("child:0")).is_file()
    await reg.close(owner_dir.key)

    # P1-04: Survivor left after off-loop terminate_all_sync() recovers once driver exits on a new loop.
    survivor = FakeDriver(fail_close=True, refuse_terminate=True)
    reg2 = ComputerRegistry(
        factory=lambda _o, _c: survivor,
        config=ComputerConfig(lease_dir=str(tmp_path / "lease-surv"), session_idle_seconds=0.0),
    )
    owner_surv = Owner(("s-surv", "session", ""), "session", 0.0)
    owner_next = Owner(("s-next", "session", ""), "session", 0.0)
    await reg2.run(owner_surv, lambda d: d.list_apps())
    # Simulate off-loop terminate_all_sync (no running loop when _arm_exit_watcher runs).
    reg2._loop = None
    reg2.terminate_all_sync()
    assert len(reg2._quota) == 1

    # While survivor is still open, next owner gets lease_busy.
    with pytest.raises(ComputerError) as busy:
        await reg2.run(owner_next, lambda d: d.list_apps())
    assert busy.value.code == "lease_busy"

    # Once survivor exits, re-armed watcher / singleton check finalizes it and admits owner_next.
    survivor._open = False
    reg2.configure(factory=lambda _o, _c: FakeDriver())
    await reg2.run(owner_next, lambda d: d.list_apps())
    await reg2.close(owner_next.key)
    assert not reg2._quota
    assert not reg2._domains._domains


async def test_per_domain_takeover_gate_isolates_cleanup_failure_across_resources(tmp_path: Path) -> None:
    """Cleanup failure on domain A blocks domain A once without blocking domain B."""

    class _FailReleaseCloseDriver(FakeDriver):
        async def close(self) -> None:
            self._open = False
            raise ComputerError("unavailable", "simulated release failure")

    drv_a = _FailReleaseCloseDriver()
    drv_b = FakeDriver()

    def factory(owner: Owner, _cfg: ComputerConfig) -> FakeDriver:
        return drv_a if owner.key[0] == "dom-a" else drv_b

    def resolver(owner: Owner, _cfg: ComputerConfig) -> str:
        return "child:a" if owner.key[0] == "dom-a" else "child:b"

    cfg = ComputerConfig(lease_dir=str(tmp_path / "lease-gate"), session_idle_seconds=0.0)
    reg = ComputerRegistry(factory=factory, config=cfg, resource_resolver=resolver)
    owner_a = Owner(("dom-a", "session", ""), "session", 0.0)
    owner_b = Owner(("dom-b", "session", ""), "session", 0.0)

    await reg.run(owner_a, lambda d: d.act([NormalizedStep("wait", timeout_ms=10)]))
    # Background/non-caller-visible close records unreported cleanup failure on domain A only.
    with pytest.raises(ComputerError):
        await reg.close(owner_a.key, caller_visible=False)

    # Domain B is completely unaffected.
    await reg.run(owner_b, lambda d: d.list_apps())
    await reg.close(owner_b.key)

    # Domain A blocks next admission once, then succeeds on retry.
    reg.configure(factory=lambda _o, _c: FakeDriver())
    with pytest.raises(ComputerError) as blocked:
        await reg.run(owner_a, lambda d: d.list_apps())
    assert blocked.value.code == "blocked"

    await reg.run(owner_a, lambda d: d.list_apps())
    await reg.close(owner_a.key)
    assert not reg._domains._domains


async def test_reconfig_during_driver_start_and_dynamic_drift_never_invoke_stale_driver(tmp_path: Path) -> None:
    """P0-01: Config/resolver change during driver.start() or idle reclaim MUST never dispatch fn() to a stale driver."""
    start_entered = asyncio.Event()
    allow_start = asyncio.Event()
    callback_called = False

    class _SlowStartDriver(FakeDriver):
        async def start(self, *, on_disconnect: Any = None) -> None:
            start_entered.set()
            await allow_start.wait()
            await super().start(on_disconnect=on_disconnect)

    slow_drv = _SlowStartDriver()
    cfg = ComputerConfig(lease_dir=str(tmp_path / "leases-start"), session_idle_seconds=0.0)
    reg = ComputerRegistry(factory=lambda _o, _c: slow_drv, config=cfg, resource_resolver=lambda _o, _c: "child:1")
    owner = Owner(("s-start", "session", ""), "session", 0.0)

    async def _op(drv: Any) -> Any:
        nonlocal callback_called
        callback_called = True
        return await drv.list_apps()

    run_task = asyncio.create_task(reg.run(owner, _op))
    await asyncio.wait_for(start_entered.wait(), timeout=2.0)
    reg.configure(factory=lambda _o, _c: FakeDriver(), resource_resolver=lambda _o, _c: "child:2")
    allow_start.set()

    with pytest.raises(ComputerError) as exc:
        await run_task
    assert exc.value.code == "not_found"
    assert callback_called is False
    for _ in range(50):
        if not slow_drv.is_open and not reg._quota:
            break
        await asyncio.sleep(0.02)
    assert not slow_drv.is_open and not reg._quota

    # Dynamic resolver changing during idle reclaim (without calling configure()) MUST also abort cleanly.
    close_entered = asyncio.Event()
    allow_close = asyncio.Event()

    class _SlowClose(FakeDriver):
        async def close(self) -> None:
            close_entered.set()
            await allow_close.wait()
            await super().close()

    dyn_target = "child:dyn-a"
    reg2 = ComputerRegistry(
        factory=lambda _o, _c: _SlowClose(),
        config=ComputerConfig(lease_dir=str(tmp_path / "leases-dyn"), session_idle_seconds=0.0),
        resource_resolver=lambda _o, _c: dyn_target,
    )
    owner_a = Owner(("s-dyn", "session", ""), "session", 0.0)
    owner_b = Owner(("s-dyn", "sub_agent", "sub-dyn"), "invocation", 0.0)
    await reg2.run(owner_a, lambda d: d.list_apps())
    reclaim_task = asyncio.create_task(reg2.run(owner_b, lambda d: d.list_apps()))
    await asyncio.wait_for(close_entered.wait(), timeout=2.0)
    dyn_target = "child:dyn-b"
    allow_close.set()
    with pytest.raises(ComputerError) as dyn_exc:
        await reclaim_task
    assert dyn_exc.value.code == "not_found"
    assert not reg2._quota


async def test_closing_exited_before_close_outcome_cannot_admit_next_owner(tmp_path: Path) -> None:
    """P0-02 & P2-01: In-flight close() that already dropped is_open MUST finish before next owner enters, and gate releases driver ref."""
    import gc
    import weakref

    exited_mid_close = asyncio.Event()
    finish_close = asyncio.Event()
    finalize_calls = 0

    class _DelayedFailCloseDriver(FakeDriver):
        async def close(self) -> None:
            self._open = False
            exited_mid_close.set()
            await finish_close.wait()
            raise ComputerError("unavailable", "late release failure")

        def finalize_exit(self) -> None:
            nonlocal finalize_calls
            finalize_calls += 1
            super().finalize_exit()

    drv1: _DelayedFailCloseDriver | None = _DelayedFailCloseDriver()
    drv1_ref = weakref.ref(drv1)
    next_factory_calls = 0

    def factory(owner: Owner, _cfg: ComputerConfig) -> FakeDriver:
        nonlocal next_factory_calls
        if owner.key[0] == "o1":
            assert drv1 is not None
            return drv1
        next_factory_calls += 1
        return FakeDriver()

    cfg = ComputerConfig(lease_dir=str(tmp_path / "leases-close"), session_idle_seconds=0.0)
    reg = ComputerRegistry(factory=factory, config=cfg)
    o1 = Owner(("o1", "session", ""), "session", 0.0)
    o2 = Owner(("o2", "session", ""), "session", 0.0)

    await reg.run(o1, lambda d: d.list_apps())
    close_task = asyncio.create_task(reg.close(o1.key, caller_visible=False))
    await asyncio.wait_for(exited_mid_close.wait(), timeout=2.0)

    # While close() is still pending, o2 MUST receive lease_busy and factory MUST NOT be called.
    with pytest.raises(ComputerError) as busy_exc:
        await reg.run(o2, lambda d: d.list_apps())
    assert busy_exc.value.code == "lease_busy"
    assert next_factory_calls == 0

    finish_close.set()
    try:
        await close_task
    except ComputerError:
        pass
    else:
        pytest.fail("Expected close() to surface delayed release failure.")
    assert finalize_calls == 1

    # P2-01: TakeoverGate keeps lightweight id, NOT strong reference to closed driver.
    del busy_exc, close_task
    drv1 = None
    await asyncio.sleep(0)
    gc.collect()
    assert drv1_ref() is None

    # First admission after unreported close failure is blocked once; retry succeeds.
    with pytest.raises(ComputerError) as blocked:
        await reg.run(o2, lambda d: d.list_apps())
    assert blocked.value.code == "blocked"
    await reg.run(o2, lambda d: d.list_apps())
    await reg.close(o2.key)


async def test_owner_metadata_change_and_post_start_resolver_exception_clean_up_properly(tmp_path: Path) -> None:
    """P0-01 & resolver-exception regression: incoming Owner is re-resolved, and resolver errors never leak STARTING."""
    created: list[FakeDriver] = []

    def factory(_owner: Owner, _cfg: ComputerConfig) -> FakeDriver:
        drv = FakeDriver()
        created.append(drv)
        return drv

    # Resolver depends on owner.helper_path (same owner.key, different Owner instance).
    def resolver(owner: Owner, _cfg: ComputerConfig) -> str:
        return "child:b" if owner.helper_path.endswith("b.exe") else "child:a"

    cfg = ComputerConfig(lease_dir=str(tmp_path / "leases-meta"), session_idle_seconds=0.0)
    reg = ComputerRegistry(factory=factory, config=cfg, resource_resolver=resolver)
    owner_a = Owner(("s-meta", "session", ""), "session", 0.0, helper_path="a.exe")
    owner_b = Owner(("s-meta", "session", ""), "session", 0.0, helper_path="b.exe")

    await reg.run(owner_a, lambda d: d.list_apps())
    assert len(created) == 1 and created[0].is_open
    # Same owner.key with updated Owner metadata MUST close old driver and start a fresh one on child:b.
    await reg.run(owner_b, lambda d: d.list_apps())
    assert len(created) == 2 and not created[0].is_open and created[1].is_open
    await reg.close(owner_b.key)

    # Resolver raising a plain RuntimeError right after driver.start() MUST NOT leave a stuck STARTING instance.
    fail_post_start = False

    class _FlagStartDriver(FakeDriver):
        async def start(self, *, on_disconnect: Any = None) -> None:
            nonlocal fail_post_start
            await super().start(on_disconnect=on_disconnect)
            if not fail_post_start:
                fail_post_start = True

    resolver_recovered = False

    def flaky_resolver(_owner: Owner, _cfg: ComputerConfig) -> str:
        if fail_post_start and not resolver_recovered:
            raise RuntimeError("transient post-start resolver crash")
        return "child:flaky"

    reg2 = ComputerRegistry(
        factory=lambda _o, _c: _FlagStartDriver(),
        config=ComputerConfig(lease_dir=str(tmp_path / "leases-flaky"), session_idle_seconds=0.0),
        resource_resolver=flaky_resolver,
    )
    o_flaky = Owner(("s-flaky", "session", ""), "session", 0.0)
    with pytest.raises(ComputerError) as exc:
        await reg2.run(o_flaky, lambda d: d.list_apps())
    assert exc.value.code == "not_found"
    for _ in range(50):
        if not reg2._quota:
            break
        await asyncio.sleep(0.02)
    assert not reg2._quota
    # Once resolver recovers, a subsequent owner is admitted immediately (no leaked lease_busy).
    resolver_recovered = True
    o_next = Owner(("s-flaky-2", "session", ""), "session", 0.0)
    await reg2.run(o_next, lambda d: d.list_apps())
    await reg2.close(o_next.key)
