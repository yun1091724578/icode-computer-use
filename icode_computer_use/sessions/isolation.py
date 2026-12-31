# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""Windows Child Session isolation readiness probe, one-click trusted UAC setup, and automatic fallback.

Design invariants:
- Zero subprocesses, zero elevation, zero ``chrys`` imports, and zero system mutations during read-only probes.
- Never compresses query failures / access-denied states into ``False`` (explicit ``unknown`` / ``None`` tri-state).
- Never elevates a generic Python interpreter: UAC elevation invokes ONLY the dedicated single-purpose
  ``icode-cua-isolation-setup.exe`` binary via official Win32 ``ShellExecuteExW("runas")``.
- Distinguishes ``prerequisites_ready`` (TermService + WTS enabled) from an actually running Child Session backend.
- ``auto`` cleanly falls back to ``local_cooperative`` before resource acquisition; explicit ``child`` fails closed.
"""

from __future__ import annotations

import base64
import csv
import hashlib
import hmac
import os
import stat
import struct
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from ..lease import DEFAULT_LOCAL_RESOURCE_ID
from ..protocol import ComputerError
from . import _isolation_win32 as _win
from ._isolation_win32 import ERROR_CANCELLED as _ERROR_CANCELLED
from ._isolation_win32 import WAIT_TIMEOUT as _WAIT_TIMEOUT
from ._isolation_win32 import ServiceStartType, ServiceState
from .win_pipe import current_session_id

IsolationRequest = Literal["local", "auto", "child"]
IsolationMode = Literal["local_cooperative", "child_session"]

_ISOLATION_SETUP_BIN = "icode-cua-isolation-setup.exe"
_MAX_SETUP_BINARY_BYTES = 16 * 1024 * 1024
_FILE_ATTRIBUTE_REPARSE_POINT = 0x0400

_SUPPORTED_WINDOWS_EDITIONS: frozenset[str] = frozenset(
    {
        "professional",
        "professionaln",
        "professionalworkstation",
        "professionalworkstationn",
        "professionaleducation",
        "professionaleducationn",
        "enterprise",
        "enterprisen",
        "enterprises",
        "enterprisesn",
        "enterpriseeval",
        "enterpriseseval",
        "iotenterprise",
        "iotenterprises",
        "education",
        "educationn",
        "serverstandard",
        "serverdatacenter",
        "serverstandardcor",
        "serverdatacentereval",
        "serverstandardeval",
    }
)


@dataclass(frozen=True, slots=True)
class IsolationStatus:
    """Snapshot of Windows Child Session prerequisites (distinct from an active isolated backend)."""

    platform: str
    supported: bool
    edition: str
    mstscax_present: bool
    service_state: ServiceState
    service_start_type: ServiceStartType
    child_enabled: bool | None
    child_session_id: int | None
    elevated: bool | None
    interactive_session: bool | None
    prerequisites_ready: bool
    reason: str


@dataclass(frozen=True, slots=True)
class IsolationDecision:
    """Pure pre-acquisition routing decision preserving single-desktop ``local:default`` semantics."""

    requested: IsolationRequest
    mode: IsolationMode
    backend: Literal["local", "child"]
    resource_id: str
    fallback: bool
    reason: str
    status: IsolationStatus


def is_supported_windows_edition(edition: str) -> bool:
    """Return True only for Windows editions that support local RDS Child Sessions (exact allowlist)."""
    return edition.strip().lower() in _SUPPORTED_WINDOWS_EDITIONS


def _run_elevated_binary(binary: Path, params: str, timeout: float) -> tuple[bool, int | None, int]:
    return _win.run_elevated_binary(binary, params, timeout)


def probe_isolation_status() -> IsolationStatus:
    """Read-only, non-elevated probe of Windows Child Session prerequisites."""
    if sys.platform != "win32":
        return IsolationStatus(
            platform=sys.platform,
            supported=False,
            edition="",
            mstscax_present=False,
            service_state="unknown",
            service_start_type="unknown",
            child_enabled=None,
            child_session_id=None,
            elevated=None,
            interactive_session=None,
            prerequisites_ready=False,
            reason=f"Platform {sys.platform!r} does not support Windows RDP Child Sessions; using local cooperative mode.",
        )

    edition = _win.read_windows_edition()
    mstscax = _win.mstscax_present()
    supported = is_supported_windows_edition(edition) and mstscax
    service_state, service_start_type = _win.query_termservice()
    child_enabled, child_sid = _win.query_wts_child_sessions()
    elevated = _win.query_token_elevated()
    try:
        sid: int | None = current_session_id()
    except ComputerError, OSError:
        sid = None
    if sid is None:
        interactive: bool | None = None
    elif sid <= 0:
        interactive = False
    else:
        connect_state = _win.query_session_connect_state(sid)
        winsta_visible = _win.is_interactive_window_station()
        if connect_state is None or winsta_visible is None:
            interactive = None
        else:
            interactive = connect_state == _win.WTS_ACTIVE and winsta_visible
    prerequisites_ready = supported and service_state == "running" and child_enabled is True

    if not supported:
        if not mstscax:
            reason = "mstscax.dll is missing; using local cooperative mode."
        else:
            reason = f"Windows edition {edition or 'unknown'!r} does not support Child Sessions; using local cooperative mode."
    elif prerequisites_ready:
        reason = "Child Session prerequisites ready (TermService running, Child Sessions enabled)."
    elif service_state != "running":
        reason = f"TermService is {service_state} (start={service_start_type}); run icode-cua-setup --enable-isolation."
    elif child_enabled is False:
        reason = "WTS Child Sessions are disabled; run icode-cua-setup --enable-isolation."
    else:
        reason = "Unable to confirm WTS Child Sessions status; using local cooperative mode."

    return IsolationStatus(
        platform="win32",
        supported=supported,
        edition=edition,
        mstscax_present=mstscax,
        service_state=service_state,
        service_start_type=service_start_type,
        child_enabled=child_enabled,
        child_session_id=child_sid,
        elevated=elevated,
        interactive_session=interactive,
        prerequisites_ready=prerequisites_ready,
        reason=reason,
    )


def resolve_isolation_mode(
    requested: IsolationRequest | str,
    status: IsolationStatus | None = None,
    *,
    backend_available: bool = False,
) -> IsolationDecision:
    """Resolve effective desktop mode BEFORE acquiring any desktop lease or publishing observations.

    ``auto`` cleanly falls back to ``local_cooperative`` (``backend="local"``, ``resource_id="local:default"``)
    when Child Session prerequisites or runtime backend are unavailable. Explicit ``child`` and unrecognized
    isolation values fail closed.
    """
    norm = str(requested).strip().lower()
    if norm not in {"local", "auto", "child"}:
        raise ComputerError(
            "unavailable",
            f"Invalid ICODE_CUA_ISOLATION value {requested!r}; expected 'local', 'auto', or 'child'.",
        )
    req: IsolationRequest = norm  # type: ignore[assignment]
    if req == "local":
        snap = (
            status
            if status is not None
            else IsolationStatus(
                platform=sys.platform,
                supported=False,
                edition="",
                mstscax_present=False,
                service_state="unknown",
                service_start_type="unknown",
                child_enabled=None,
                child_session_id=None,
                elevated=None,
                interactive_session=None,
                prerequisites_ready=False,
                reason="Local cooperative desktop mode requested.",
            )
        )
        return IsolationDecision(
            requested="local",
            mode="local_cooperative",
            backend="local",
            resource_id=DEFAULT_LOCAL_RESOURCE_ID,
            fallback=False,
            reason="Local cooperative desktop mode requested.",
            status=snap,
        )
    snap = probe_isolation_status() if status is None else status
    if snap.service_state == "access_denied":
        raise ComputerError("permission_denied", f"Access denied probing TermService: {snap.reason}")
    if snap.prerequisites_ready and backend_available and snap.child_session_id is not None:
        return IsolationDecision(
            requested=req,
            mode="child_session",
            backend="child",
            resource_id=f"child:session:{snap.child_session_id}",
            fallback=False,
            reason="Child Session prerequisites and isolated backend are active.",
            status=snap,
        )
    detail = (
        "Child Session prerequisites are ready, but no active Child Session worker backend is attached."
        if snap.prerequisites_ready
        else snap.reason
    )
    if req == "child":
        raise ComputerError("unavailable", f"Isolated Child Session mode unavailable: {detail}")
    return IsolationDecision(
        requested="auto",
        mode="local_cooperative",
        backend="local",
        resource_id=DEFAULT_LOCAL_RESOURCE_ID,
        fallback=True,
        reason=f"Automatic fallback to local cooperative mode: {detail}",
        status=snap,
    )


def _is_reparse_or_link(path: Path) -> bool:
    """Return True if *path* is a symlink, Windows junction, or NTFS reparse point."""
    try:
        if path.is_symlink() or path.is_junction():
            return True
        st = os.lstat(path)
        if stat.S_ISLNK(st.st_mode):
            return True
        attrs = getattr(st, "st_file_attributes", 0)
        return bool(attrs & _FILE_ATTRIBUTE_REPARSE_POINT)
    except OSError:
        return True


def _is_valid_pe64(data: bytes) -> bool:
    """Return True if *data* starts with a valid 64-bit Windows PE32+ (AMD64/ARM64) header."""
    if len(data) < 64 or data[:2] != b"MZ":
        return False
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_off + 26 > len(data) or data[pe_off : pe_off + 4] != b"PE\x00\x00":
        return False
    machine = struct.unpack_from("<H", data, pe_off + 4)[0]
    opt_magic = struct.unpack_from("<H", data, pe_off + 24)[0]
    return machine in {0x8664, 0xAA64} and opt_magic == 0x020B


def _package_roots() -> tuple[Path, Path]:
    """Return ``(pkg_dir, repo_root)`` without resolving symlinks or Windows junctions."""
    pkg_dir = Path(os.path.abspath(__file__)).parents[1]
    return pkg_dir, pkg_dir.parent


def _validate_unlinked_chain(nodes: list[Path]) -> tuple[bool, str]:
    """Verify every node in an uncanonicalized path chain is free of symlinks, junctions, and reparse points."""
    for node in nodes:
        if _is_reparse_or_link(node):
            return False, f"Refusing symlink, junction, or reparse point in setup path: {node}"
    return True, ""


def _is_installed_wheel_layout(binary: Path, pkg_dir: Path) -> bool:
    """Return True if *binary* resides in the installed-wheel ``icode_computer_use/bin`` directory."""
    pkg_bin = pkg_dir / "bin"
    return os.path.normcase(os.path.abspath(str(binary.parent))) == os.path.normcase(os.path.abspath(str(pkg_bin)))


def _verify_wheel_record_sha256(binary: Path, actual_bytes: bytes) -> tuple[bool, str]:
    """Require & verify SHA-256 against installed wheel ``.dist-info/RECORD`` for ``pkg_dir/bin``."""
    pkg_dir, repo_root = _package_roots()
    if not _is_installed_wheel_layout(binary, pkg_dir):
        return True, ""

    ok_root, root_err = _validate_unlinked_chain([repo_root, pkg_dir])
    if not ok_root:
        return False, root_err

    record_files = sorted(repo_root.glob("icode_computer_use-*.dist-info/RECORD"))
    if not record_files:
        return (
            False,
            f"Installed wheel RECORD metadata is missing for {_ISOLATION_SETUP_BIN!r}; refusing unverified binary.",
        )

    expected_arc = f"icode_computer_use/bin/{_ISOLATION_SETUP_BIN}"
    actual_b64 = "sha256=" + base64.urlsafe_b64encode(hashlib.sha256(actual_bytes).digest()).rstrip(b"=").decode(
        "ascii"
    )
    for rec_path in record_files:
        if _is_reparse_or_link(rec_path) or _is_reparse_or_link(rec_path.parent):
            return False, f"Refusing symlink/reparse dist-info RECORD: {rec_path}"
        try:
            text = rec_path.read_text(encoding="utf-8")
            rows = list(csv.reader(text.splitlines()))
        except (OSError, UnicodeError, csv.Error) as exc:
            return False, f"Malformed or unreadable installed wheel RECORD {rec_path}: {exc}"
        for row in rows:
            if len(row) >= 2 and row[0].replace("\\", "/") == expected_arc:
                if row[1].isascii() and hmac.compare_digest(row[1], actual_b64):
                    return True, ""
                return False, f"SHA-256 mismatch against installed wheel RECORD for {_ISOLATION_SETUP_BIN!r}."
    return False, f"Installed wheel RECORD does not list {_ISOLATION_SETUP_BIN!r}; refusing untrusted binary."


def _verify_trusted_setup_binary(binary: Path) -> tuple[bool, str]:
    """Verify filename, uncanonicalized ancestry, regular file bounds, PE32+ header, and wheel RECORD hash."""
    if binary.name.lower() != _ISOLATION_SETUP_BIN:
        return False, f"Unexpected setup utility name {binary.name!r}; refusing elevation."
    pkg_dir, repo_root = _package_roots()
    if _is_installed_wheel_layout(binary, pkg_dir):
        check_dirs = [repo_root, pkg_dir, pkg_dir / "bin", binary]
    else:
        check_dirs = [binary, binary.parent]
        if binary.parent.name.lower() in {"win-amd64", "bin"}:
            check_dirs.extend([binary.parent.parent, binary.parent.parent.parent])
    ok_chain, chain_err = _validate_unlinked_chain(check_dirs)
    if not ok_chain:
        return False, chain_err

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(str(binary), flags)
    except OSError as exc:
        return False, f"Cannot open trusted setup binary {binary}: {exc}"
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return False, f"Setup binary is not a regular file: {binary}"
        if st.st_size <= 0 or st.st_size > _MAX_SETUP_BINARY_BYTES:
            return False, f"Setup binary size ({st.st_size} bytes) is outside trusted bounds."
        with os.fdopen(fd, "rb", closefd=True) as fh:
            fd = -1
            data = fh.read(_MAX_SETUP_BINARY_BYTES + 1)
    finally:
        if fd >= 0:
            os.close(fd)

    if len(data) > _MAX_SETUP_BINARY_BYTES or not _is_valid_pe64(data):
        return False, f"Setup binary {binary.name!r} failed 64-bit Windows PE32+ header verification."
    return _verify_wheel_record_sha256(binary, data)


def locate_isolation_setup_binary() -> Path | None:
    """Locate ``icode-cua-isolation-setup.exe`` in packaged/installed locations, checking uncanonicalized roots."""
    if sys.platform != "win32":
        return None
    pkg_dir, repo_root = _package_roots()
    candidates: list[tuple[Path, list[Path]]] = [
        (pkg_dir / "bin" / _ISOLATION_SETUP_BIN, [repo_root, pkg_dir, pkg_dir / "bin"]),
        (
            repo_root / "bin" / "win-amd64" / _ISOLATION_SETUP_BIN,
            [repo_root, repo_root / "bin", repo_root / "bin" / "win-amd64"],
        ),
    ]
    for path, parents in candidates:
        ok_chain, _ = _validate_unlinked_chain([*parents, path])
        if ok_chain and path.is_file():
            return path
    return None


def enable_child_session_elevated(
    *,
    allow_enable_service: bool = False,
    interactive: bool | None = None,
    timeout: float = 45.0,
) -> tuple[bool, str, IsolationStatus]:
    """Enable Windows Child Session prerequisites via official UAC using the dedicated native setup binary."""
    status = probe_isolation_status()
    if not status.supported:
        return False, f"Child Session isolation unsupported: {status.reason}", status
    if status.prerequisites_ready:
        return (
            True,
            "Child Session prerequisites are already ready (TermService running, Child Sessions enabled).",
            status,
        )
    if status.service_start_type == "disabled" and not allow_enable_service:
        return (
            False,
            (
                "TermService is currently disabled. Pass --allow-enable-service to explicitly permit changing its "
                "startup type to Manual (Demand Start), or stay in local cooperative mode."
            ),
            status,
        )

    binary = locate_isolation_setup_binary()
    if binary is None:
        return (
            False,
            (
                f"Trusted native setup utility {_ISOLATION_SETUP_BIN!r} was not found. "
                "Reinstall the bundled Windows plugin/wheel, or stay in local cooperative mode."
            ),
            status,
        )
    ok_bin, bin_err = _verify_trusted_setup_binary(binary)
    if not ok_bin:
        return False, f"Refusing untrusted isolation setup binary: {bin_err}", status

    args = ["--apply", "--allow-enable-service"] if allow_enable_service else ["--apply"]
    if status.elevated is True:
        try:
            proc = subprocess.run(
                [os.path.abspath(str(binary)), *args],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
                check=False,
            )
            exit_code: int | None = proc.returncode
        except subprocess.TimeoutExpired:
            refreshed = probe_isolation_status()
            return (
                refreshed.prerequisites_ready,
                "Isolation setup timed out before confirming completion; check status before retrying.",
                refreshed,
            )
        except OSError as exc:
            return False, f"Failed to execute {binary}: {exc}", status
    else:
        is_interactive = status.interactive_session is True and not os.environ.get("CI") and interactive is not False
        if not is_interactive:
            return (
                False,
                "Non-interactive / CI / Session 0 environment detected; refusing UAC prompt and keeping local cooperative mode.",
                status,
            )
        launched, exit_code, winerr = _run_elevated_binary(binary, " ".join(args), timeout)
        if not launched:
            if winerr == _ERROR_CANCELLED:
                return (
                    False,
                    "UAC elevation was cancelled by the user; continuing in zero-config local cooperative mode.",
                    status,
                )
            return False, f"Failed to launch elevated isolation setup (winerr={winerr}).", status
        if winerr == _WAIT_TIMEOUT:
            refreshed = probe_isolation_status()
            return (
                refreshed.prerequisites_ready,
                "Elevated isolation setup did not finish within the wait limit; status unconfirmed, do not blindly retry.",
                refreshed,
            )

    refreshed = probe_isolation_status()
    if refreshed.prerequisites_ready:
        return (
            True,
            "Child Session prerequisites enabled and verified (TermService running, Child Sessions enabled).",
            refreshed,
        )
    if exit_code == 3:
        return (
            False,
            (
                "TermService is disabled; re-run with --allow-enable-service to explicitly permit Demand Start, "
                "or stay in local cooperative mode."
            ),
            refreshed,
        )
    return (
        False,
        f"Isolation setup exited (code={exit_code}), but prerequisites are still not ready: {refreshed.reason}",
        refreshed,
    )


__all__ = [
    "IsolationDecision",
    "IsolationMode",
    "IsolationRequest",
    "IsolationStatus",
    "ServiceStartType",
    "ServiceState",
    "enable_child_session_elevated",
    "is_supported_windows_edition",
    "locate_isolation_setup_binary",
    "probe_isolation_status",
    "resolve_isolation_mode",
]
