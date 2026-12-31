# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""Minimal interactive-desktop identity, prepared-target contract, and session backend protocol."""

from __future__ import annotations

import asyncio
import contextlib
import inspect
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Literal, Protocol

from ..lease import DEFAULT_LOCAL_RESOURCE_ID
from ..policy import ComputerConfig, Owner, OwnerKey
from ..protocol import ComputerDriver, ComputerError

BackendKind = Literal["local", "child", "vm", "remote"]
ResourceResolver = Callable[[Owner, ComputerConfig], str]
TargetDriverFactory = Callable[[Owner, ComputerConfig], ComputerDriver]


def accepts_kwarg(fn: Callable[..., Any], name: str) -> bool:
    """Return True if *fn* accepts *name* as a keyword argument (rejecting positional-only parameters)."""
    try:
        sig = inspect.signature(fn)
    except TypeError, ValueError:
        return False
    param = sig.parameters.get(name)
    if param is not None and param.kind in (
        inspect.Parameter.POSITIONAL_OR_KEYWORD,
        inspect.Parameter.KEYWORD_ONLY,
    ):
        return True
    return any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values())


_NO_RESULT: Any = object()


class _ResultClaim[T]:
    """Thread-safe atomic ownership & value handoff ensuring orphaned results clean up even after loop shutdown."""

    __slots__ = ("_abandoned", "_claimed", "_failed", "_lock", "_result")

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._abandoned = False
        self._claimed = False
        self._failed = False
        self._result: Any = _NO_RESULT

    def try_publish(self, result: T) -> bool:
        with self._lock:
            if self._abandoned:
                return False
            self._result = result
            self._claimed = True
            return True

    def mark_failed(self) -> bool:
        """Record worker failure; return True iff caller already abandoned (worker owns error cleanup)."""
        with self._lock:
            self._failed = True
            return self._abandoned

    def abandon_or_take(self) -> tuple[bool, Any]:
        """Atomically abandon before publish, or take the already-published result under the same lock."""
        abandoned, res, _ = self.abandon_or_take_status()
        return abandoned, res

    def abandon_or_take_status(self) -> tuple[bool, Any, bool]:
        """Atomically abandon or take result, and also report whether worker already failed."""
        with self._lock:
            if not self._claimed:
                self._abandoned = True
                return True, _NO_RESULT, self._failed
            res = self._result
            self._result = _NO_RESULT
            return False, res, False


class CleanupHandle:
    """Completion handle for an independent non-daemon cleanup thread — awaitable with zero executor dependency."""

    __slots__ = ("_done", "_lock", "_waiters")

    def __init__(self) -> None:
        self._done = threading.Event()
        self._lock = threading.Lock()
        self._waiters: list[tuple[asyncio.AbstractEventLoop, asyncio.Future[None]]] = []

    def is_set(self) -> bool:
        return self._done.is_set()

    def wait(self, timeout: float | None = None) -> bool:
        return self._done.wait(timeout)

    def _complete(self) -> None:
        with self._lock:
            self._done.set()
            waiters, self._waiters = self._waiters, []
        for loop, fut in waiters:
            if not fut.done() and not loop.is_closed():
                with contextlib.suppress(RuntimeError):
                    loop.call_soon_threadsafe(self._resolve, fut)

    @staticmethod
    def _resolve(fut: asyncio.Future[None]) -> None:
        if not fut.done():
            fut.set_result(None)

    async def wait_async(self, *, timeout_s: float | None = None) -> bool:
        """Await thread completion via ``call_soon_threadsafe`` without touching the default ThreadPoolExecutor."""
        if self._done.is_set():
            return True
        if timeout_s is not None and timeout_s <= 0.0:
            return False
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[None] = loop.create_future()
        entry = (loop, fut)
        with self._lock:
            if self._done.is_set():
                return True
            self._waiters.append(entry)
        try:
            if timeout_s is not None:
                await asyncio.wait_for(asyncio.shield(fut), timeout=timeout_s)
            else:
                await asyncio.shield(fut)
            return True
        except TimeoutError:
            return False
        finally:
            with self._lock:
                if entry in self._waiters:
                    self._waiters.remove(entry)


def start_cleanup_thread(fn: Callable[[], None], *, name: str = "cua-cleanup") -> CleanupHandle:
    """Run *fn* on an independent non-daemon thread (falling back inline if thread creation fails)."""
    handle = CleanupHandle()

    def _run() -> None:
        try:
            with contextlib.suppress(Exception):
                fn()
        finally:
            handle._complete()

    try:
        threading.Thread(target=_run, name=name, daemon=False).start()
    except RuntimeError:
        _run()
    return handle


async def run_off_loop_claimed[T](
    fn: Callable[[], T],
    *,
    on_orphan: Callable[[T], None],
    on_abandoned_error: Callable[[], None] | None = None,
    timeout_s: float | None = None,
    name: str = "cua-offloop",
) -> T:
    """Run *fn* on a dedicated thread (immune to busy default executors) with atomic orphan cleanup."""
    loop = asyncio.get_running_loop()
    fut: asyncio.Future[T] = loop.create_future()
    # Consume any late exception if caller already timed out or cancelled before _worker finishes.
    fut.add_done_callback(lambda f: None if f.cancelled() else f.exception())
    claim: _ResultClaim[T] = _ResultClaim()

    def _set_exc(exc: BaseException) -> None:
        if not fut.done():
            fut.set_exception(exc)

    def _set_res(res: T) -> None:
        if not fut.done():
            fut.set_result(res)

    def _worker() -> None:
        try:
            res = fn()
        except BaseException as exc:  # noqa: BLE001
            if claim.mark_failed() or loop.is_closed():
                if on_abandoned_error is not None:
                    with contextlib.suppress(Exception):
                        on_abandoned_error()
            elif not fut.done():
                try:
                    loop.call_soon_threadsafe(_set_exc, exc)
                except RuntimeError:
                    if on_abandoned_error is not None:
                        with contextlib.suppress(Exception):
                            on_abandoned_error()
            return
        if not claim.try_publish(res):
            with contextlib.suppress(Exception):
                on_orphan(res)
            return
        if not loop.is_closed():
            with contextlib.suppress(RuntimeError):
                loop.call_soon_threadsafe(_set_res, res)
                return
        abandoned, orphaned = claim.abandon_or_take()
        if not abandoned and orphaned is not _NO_RESULT:
            with contextlib.suppress(Exception):
                on_orphan(orphaned)

    try:
        threading.Thread(target=_worker, name=name, daemon=False).start()
    except BaseException:
        if on_abandoned_error is not None:
            with contextlib.suppress(Exception):
                on_abandoned_error()
        raise
    try:
        return await (asyncio.wait_for(asyncio.shield(fut), timeout=timeout_s) if timeout_s is not None else fut)
    except BaseException:
        abandoned, orphaned, already_failed = claim.abandon_or_take_status()
        if not abandoned and orphaned is not _NO_RESULT:
            start_cleanup_thread(lambda: on_orphan(orphaned), name=f"{name}-orphan")
        elif abandoned and already_failed and on_abandoned_error is not None:
            with contextlib.suppress(Exception):
                on_abandoned_error()
        raise


async def await_owned_thread[T](
    fn: Callable[..., T],
    *args: Any,
    on_orphan: Callable[[T], None],
    cancel_event: threading.Event,
    deadline: float | None = None,
    **kwargs: Any,
) -> T:
    """Run *fn* off-loop and guarantee exact-once orphan cleanup independent of event-loop lifetime."""
    claim: _ResultClaim[T] = _ResultClaim()

    def _run_in_thread() -> T:
        res = fn(*args, **kwargs)
        if not claim.try_publish(res):
            # Caller already abandoned (including during asyncio.run() teardown): clean up on this thread.
            with contextlib.suppress(Exception):
                on_orphan(res)
            raise RuntimeError("Thread result abandoned before delivery.")
        return res

    task: asyncio.Task[T] = asyncio.create_task(asyncio.to_thread(_run_in_thread))
    try:
        return await asyncio.shield(task)
    except BaseException:
        cancel_event.set()
        abandoned, orphaned = claim.abandon_or_take()
        if not abandoned and orphaned is not _NO_RESULT:
            # Worker thread already published before cancellation: clean up on an independent thread boundedly.
            done = start_cleanup_thread(lambda: on_orphan(orphaned), name="cua-orphan-cleanup")
            rem = (deadline - time.monotonic() - 0.02) if deadline is not None else None
            if rem is None or rem > 0.0:
                with contextlib.suppress(asyncio.CancelledError, RuntimeError):
                    await done.wait_async(timeout_s=rem)
        else:
            # Ensure any internal exception from _run_in_thread is consumed if the loop stays alive.
            task.add_done_callback(lambda t: None if t.cancelled() else t.exception())
        raise


class OperationalFallbackError(ComputerError):
    """Positively classified pre-admission operational error eligible for ``auto`` local fallback.

    Security/authorization rejections, ``PermissionError``, ``lease_busy``, malformed frames,
    and ambiguous worker startup failures MUST NOT use this subclass so ``auto`` mode fails closed.
    """


@dataclass(frozen=True, slots=True)
class DesktopIdentity:
    """Stable identity of one interactive desktop resource."""

    resource_id: str = DEFAULT_LOCAL_RESOURCE_ID
    backend: BackendKind = "local"
    worker_id: str = "local"


@dataclass(slots=True)
class PreparedTarget:
    """Pre-admission desktop target resolved by a ``SessionBackend`` before acquiring any lease."""

    identity: DesktopIdentity
    driver_factory: TargetDriverFactory | None = None
    on_abort: Callable[[], None] | None = None
    pinned: bool = False
    fallback_reason: str = ""
    _aborted: bool = False
    _abort_done: CleanupHandle | None = None

    def abort(self) -> None:
        if self._aborted:
            return
        self._aborted = True
        if self.on_abort is not None:
            with contextlib.suppress(Exception):
                self.on_abort()

    def start_abort_background(self) -> CleanupHandle | None:
        """Start off-loop abort on an independent non-daemon thread immune to event-loop shutdown."""
        if self._aborted and self._abort_done is None:
            return None
        if self._abort_done is None:
            self._abort_done = start_cleanup_thread(self.abort, name="cua-target-abort")
        return self._abort_done

    async def abort_async(self, *, timeout_s: float | None = None) -> None:
        """Run abort cleanup on an independent thread and await boundedly without touching the default executor."""
        done = self.start_abort_background()
        if done is None or done.is_set():
            return
        await done.wait_async(timeout_s=timeout_s)


class SessionBackend(Protocol):
    """Contract resolving which isolated interactive desktop resource an owner targets."""

    @property
    def kind(self) -> BackendKind: ...

    def resolve_identity(self, owner: Owner, config: ComputerConfig) -> DesktopIdentity:
        """Synchronously resolve the canonical desktop resource identity for *owner*."""
        ...


class AsyncSessionBackend(SessionBackend, Protocol):
    """Extended session backend supporting pre-admission async target preparation and cleanup."""

    async def prepare_target(
        self, owner: Owner, config: ComputerConfig, *, deadline: float | None = None
    ) -> PreparedTarget:
        """Asynchronously prepare an isolated target BEFORE acquiring any desktop lease."""
        ...

    def on_explicit_close(self, key: OwnerKey) -> None:
        """Reset owner-scoped fallback state after an explicit caller-visible close."""
        ...

    def close_sync(self) -> None:
        """Synchronously release any backend-owned host resources (e.g. owned PiP host)."""
        ...


class LocalSessionBackend:
    """Default backend strictly bound to the host's single local interactive desktop."""

    @property
    def kind(self) -> BackendKind:
        return "local"

    def resolve_identity(self, owner: Owner, config: ComputerConfig) -> DesktopIdentity:
        del owner, config
        return DesktopIdentity(resource_id=DEFAULT_LOCAL_RESOURCE_ID, backend="local", worker_id="local")

    async def prepare_target(
        self, owner: Owner, config: ComputerConfig, *, deadline: float | None = None
    ) -> PreparedTarget:
        del deadline
        return PreparedTarget(identity=self.resolve_identity(owner, config), pinned=False)

    def on_explicit_close(self, key: OwnerKey) -> None:
        del key

    def close_sync(self) -> None:
        return None


_PROTOCOL_CHECK: type[SessionBackend] = LocalSessionBackend

__all__ = [
    "AsyncSessionBackend",
    "BackendKind",
    "CleanupHandle",
    "DesktopIdentity",
    "LocalSessionBackend",
    "OperationalFallbackError",
    "PreparedTarget",
    "ResourceResolver",
    "SessionBackend",
    "TargetDriverFactory",
    "accepts_kwarg",
    "await_owned_thread",
    "run_off_loop_claimed",
    "start_cleanup_thread",
]
