# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""Cross-process kernel-backed desktop lease and canonical resource-id/lock-name validation."""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import stat
import sys
import time
from pathlib import Path
from typing import Any, cast

from .protocol import ComputerError

_WIN_LOCK_OFFSET = 4096

DEFAULT_LOCAL_RESOURCE_ID = "local:default"
DEFAULT_LOCAL_LEASE_NAME = "desktop.lease.lock"

_RESOURCE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9:._-]{0,127}$")
_LOCK_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,126}[A-Za-z0-9]$")
_WIN_RESERVED_STEMS = frozenset(
    {"con", "prn", "aux", "nul", *(f"com{i}" for i in range(1, 10)), *(f"lpt{i}" for i in range(1, 10))}
)


def normalize_resource_id(raw: str) -> str:
    """Canonicalize an interactive-desktop resource identifier (empty maps to ``local:default``)."""
    cleaned = raw.strip().lower()
    if not cleaned:
        return DEFAULT_LOCAL_RESOURCE_ID
    if not _RESOURCE_ID_RE.fullmatch(cleaned):
        raise ComputerError(
            "bad_request",
            f"Invalid desktop resource_id {raw!r}; expected 1-128 chars matching [a-z0-9:._-].",
        )
    return cleaned


def lease_filename_for_resource(resource_id: str) -> str:
    """Map *resource_id* to a collision-free lock filename, preserving ``desktop.lease.lock`` for local."""
    canonical = normalize_resource_id(resource_id)
    if canonical == DEFAULT_LOCAL_RESOURCE_ID:
        return DEFAULT_LOCAL_LEASE_NAME
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]
    return f"desktop-{digest}.lease.lock"


def _validate_lock_name(lock_name: str) -> str:
    if (
        not _LOCK_NAME_RE.fullmatch(lock_name)
        or ".." in lock_name
        or lock_name.split(".", 1)[0].lower() in _WIN_RESERVED_STEMS
    ):
        raise ComputerError("permission_denied", f"Unsafe desktop lease filename {lock_name!r}.")
    return lock_name


def _lock_fd_nonblocking(fd: int) -> bool:
    """Acquire an OS-kernel exclusive non-blocking lock on *fd* (auto-released by kernel on crash)."""
    if sys.platform == "win32":
        import msvcrt

        try:
            os.lseek(fd, _WIN_LOCK_OFFSET, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            return True
        except OSError:
            return False
    import fcntl

    try:
        cast(Any, fcntl).flock(fd, cast(Any, fcntl).LOCK_EX | cast(Any, fcntl).LOCK_NB)
        return True
    except OSError:
        return False


def _unlock_fd(fd: int) -> None:
    if sys.platform == "win32":
        import msvcrt

        with contextlib.suppress(OSError):
            os.lseek(fd, _WIN_LOCK_OFFSET, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
        return
    import fcntl

    with contextlib.suppress(OSError):
        cast(Any, fcntl).flock(fd, cast(Any, fcntl).LOCK_UN)


def default_private_lease_dir() -> Path:
    """Return a per-user private directory for the desktop lease (never shared ``/tmp``)."""
    if sys.platform == "win32":
        local_app = os.environ.get("LOCALAPPDATA", "").strip()
        base = Path(local_app) if local_app else Path.home() / "AppData" / "Local"
        return base / "chrys" / "computer-use-lease"
    xdg_runtime = os.environ.get("XDG_RUNTIME_DIR", "").strip()
    if xdg_runtime:
        candidate = Path(xdg_runtime)
        with contextlib.suppress(OSError):
            st = candidate.lstat()
            if stat.S_ISDIR(st.st_mode) and not stat.S_ISLNK(st.st_mode) and st.st_uid == os.getuid():
                return candidate / "chrys-cua-lease"
    return Path.home() / ".chrys" / "computer-use-lease"


def _ensure_private_dir(directory: Path) -> None:
    """Create *directory* owner-only and reject symlinks, junctions, or group/world-writable directories on POSIX."""
    if directory.is_symlink() or directory.is_junction():
        raise ComputerError(
            "permission_denied", f"Desktop lease directory {directory} must not be a symlink or junction."
        )
    try:
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        st = directory.lstat()
    except OSError as exc:
        raise ComputerError(
            "permission_denied", f"Failed to prepare desktop lease directory {directory}: {exc}"
        ) from exc
    if directory.is_junction() or stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise ComputerError("permission_denied", f"Desktop lease path {directory} is not a real directory.")
    if sys.platform != "win32":
        uid = os.getuid()
        if st.st_uid != uid:
            raise ComputerError(
                "permission_denied", f"Desktop lease directory {directory} is not owned by current user."
            )
        if st.st_mode & 0o077:
            with contextlib.suppress(OSError):
                os.chmod(directory, 0o700)
            st2 = directory.lstat()
            if st2.st_mode & 0o077:
                raise ComputerError("permission_denied", f"Desktop lease directory {directory} has unsafe permissions.")


class DesktopLease:
    """Kernel-backed cross-process desktop lease in a private user directory.

    Scope: advisory singleton coordination among cooperative iCode processes under the same OS user
    account on one interactive desktop resource. POSIX enforces ``O_NOFOLLOW``, UID ownership, and
    ``0o700`` mode; Windows uses a user-private ``%LOCALAPPDATA%`` directory with symlink/reparse
    rejection and ``msvcrt.locking``.
    """

    def __init__(
        self,
        directory: Path,
        *,
        resource_id: str = DEFAULT_LOCAL_RESOURCE_ID,
        lock_name: str | None = None,
    ) -> None:
        self._resource_id = normalize_resource_id(resource_id)
        resolved_name = (
            lease_filename_for_resource(self._resource_id) if lock_name is None else _validate_lock_name(lock_name)
        )
        self._dir = directory
        self._path = directory / resolved_name
        self._fd: int | None = None

    @property
    def held(self) -> bool:
        return self._fd is not None

    @property
    def directory(self) -> Path:
        return self._dir

    @property
    def resource_id(self) -> str:
        return self._resource_id

    @property
    def path(self) -> Path:
        return self._path

    def acquire(self, owner_label: str) -> None:
        if self._fd is not None:
            return
        _ensure_private_dir(self._dir)
        if self._path.is_symlink() or self._path.is_junction():
            raise ComputerError(
                "permission_denied", f"Desktop lease path {self._path} must not be a symlink or junction."
            )
        flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(str(self._path), flags, 0o600)
        except OSError as exc:
            raise ComputerError("permission_denied", f"Failed to open desktop lease file safely: {exc}") from exc
        locked = False
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise ComputerError("permission_denied", "Desktop lease path is not a regular file.")
            if sys.platform != "win32" and st.st_uid != os.getuid():
                raise ComputerError("permission_denied", "Desktop lease file is not owned by the current user.")
            if not _lock_fd_nonblocking(fd):
                holder = self._read_holder()
                pid_info = f" (pid={holder.get('pid')})" if holder else ""
                raise ComputerError(
                    "lease_busy",
                    f"Another live process currently holds the desktop automation lease{pid_info}.",
                )
            locked = True
            payload = json.dumps(
                {"pid": os.getpid(), "owner": owner_label, "resource_id": self._resource_id, "acquired_at": time.time()}
            ).encode("utf-8")
            try:
                os.ftruncate(fd, 0)
                os.lseek(fd, 0, os.SEEK_SET)
                os.write(fd, payload)
            except OSError:
                pass
            self._fd = fd
        except BaseException:
            if locked:
                _unlock_fd(fd)
            with contextlib.suppress(OSError):
                os.close(fd)
            raise

    def _read_holder(self) -> dict[str, Any] | None:
        try:
            data = json.loads(self._path.read_text(encoding="utf-8"))
        except OSError, json.JSONDecodeError, UnicodeDecodeError:
            return None
        return data if isinstance(data, dict) else None

    def release(self) -> None:
        fd = self._fd
        if fd is None:
            return
        self._fd = None
        _unlock_fd(fd)
        with contextlib.suppress(OSError):
            os.close(fd)


__all__ = [
    "DEFAULT_LOCAL_LEASE_NAME",
    "DEFAULT_LOCAL_RESOURCE_ID",
    "DesktopLease",
    "default_private_lease_dir",
    "lease_filename_for_resource",
    "normalize_resource_id",
]
