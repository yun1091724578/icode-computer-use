# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""Tests for Windows Child Session readiness probe, automatic fallback, and trusted UAC setup."""

from __future__ import annotations

import base64
import hashlib
import os
import struct
from pathlib import Path

import pytest

from icode_computer_use.lease import DEFAULT_LOCAL_RESOURCE_ID
from icode_computer_use.protocol import ComputerError
from icode_computer_use.sessions import isolation as iso


def _fake_pe64_bytes(*, machine: int = 0x8664, opt_magic: int = 0x020B) -> bytes:
    buf = bytearray(128)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, 0x40)
    buf[0x40:0x44] = b"PE\x00\x00"
    struct.pack_into("<H", buf, 0x44, machine)
    struct.pack_into("<H", buf, 0x58, opt_magic)
    return bytes(buf)


def _status(**overrides: object) -> iso.IsolationStatus:
    base: dict[str, object] = {
        "platform": "win32",
        "supported": True,
        "edition": "Professional",
        "mstscax_present": True,
        "service_state": "stopped",
        "service_start_type": "manual",
        "child_enabled": False,
        "child_session_id": None,
        "elevated": False,
        "interactive_session": True,
        "prerequisites_ready": False,
        "reason": "TermService is stopped (start=manual).",
    }
    base.update(overrides)
    return iso.IsolationStatus(**base)  # type: ignore[arg-type]


def test_supported_edition_policy_excludes_home_core_cloud_and_unknown() -> None:
    for blocked in (
        "",
        "Core",
        "CoreSingleLanguage",
        "CoreCountrySpecific",
        "Home",
        "Cloud",
        "UnknownEdition",
        "ProfessionalUnknown",
        "EnterpriseBogus",
    ):
        assert not iso.is_supported_windows_edition(blocked)
    for allowed in (
        "Professional",
        "ProfessionalN",
        "ProfessionalWorkstation",
        "Enterprise",
        "EnterpriseS",
        "IoTEnterprise",
        "IoTEnterpriseS",
        "Education",
        "ServerStandard",
    ):
        assert iso.is_supported_windows_edition(allowed)


def test_resolve_isolation_mode_enforces_auto_fallback_and_strict_explicit_child() -> None:
    not_ready = _status()
    ready = _status(
        service_state="running", child_enabled=True, child_session_id=2, prerequisites_ready=True, reason="ok"
    )
    home = _status(supported=False, edition="Core", reason="Home edition unsupported.")

    # local always resolves to local_cooperative on local:default.
    dec_local = iso.resolve_isolation_mode("local", ready, backend_available=True)
    assert dec_local.mode == "local_cooperative"
    assert dec_local.backend == "local"
    assert dec_local.resource_id == DEFAULT_LOCAL_RESOURCE_ID
    assert not dec_local.fallback

    # auto falls back cleanly to local_cooperative when unsupported, not ready, OR backend not yet attached.
    for snap, backend_ok in ((home, False), (not_ready, False), (ready, False)):
        dec = iso.resolve_isolation_mode("auto", snap, backend_available=backend_ok)
        assert dec.mode == "local_cooperative"
        assert dec.backend == "local"
        assert dec.resource_id == DEFAULT_LOCAL_RESOURCE_ID
        assert dec.fallback
        assert "Automatic fallback" in dec.reason

    # auto & child activate child_session only when BOTH prerequisites_ready and backend_available are true.
    for req in ("auto", "child"):
        dec = iso.resolve_isolation_mode(req, ready, backend_available=True)  # type: ignore[arg-type]
        assert dec.mode == "child_session"
        assert dec.backend == "child"
        assert dec.resource_id == "child:session:2"
        assert not dec.fallback

    # Explicit child NEVER silently downgrades to main desktop.
    for snap, backend_ok in ((home, False), (not_ready, False), (ready, False)):
        with pytest.raises(ComputerError) as err:
            iso.resolve_isolation_mode("child", snap, backend_available=backend_ok)
        assert err.value.code == "unavailable"

    # Concrete child_session_id is required (no placeholder "child:active" lease ID).
    ready_no_sid = _status(
        service_state="running", child_enabled=True, child_session_id=None, prerequisites_ready=True, reason="ok"
    )
    dec_no_sid = iso.resolve_isolation_mode("auto", ready_no_sid, backend_available=True)
    assert dec_no_sid.mode == "local_cooperative" and dec_no_sid.fallback
    with pytest.raises(ComputerError) as err_no_sid:
        iso.resolve_isolation_mode("child", ready_no_sid, backend_available=True)
    assert err_no_sid.value.code == "unavailable"

    # Unrecognized isolation values fail closed with unavailable.
    with pytest.raises(ComputerError) as bad_req:
        iso.resolve_isolation_mode("bogus", ready, backend_available=True)
    assert bad_req.value.code == "unavailable"

    # Explicit "local" never probes Windows when status is omitted.
    dec_local_fast = iso.resolve_isolation_mode("local")
    assert dec_local_fast.mode == "local_cooperative" and not dec_local_fast.fallback


def test_enable_child_session_elevated_guards_uac_cancel_disabled_ci_and_verifies_result(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    setup_exe = tmp_path / "icode-cua-isolation-setup.exe"
    setup_exe.write_bytes(_fake_pe64_bytes())
    uac_calls: list[tuple[Path, str]] = []

    def _fake_uac(binary: Path, params: str, timeout: float) -> tuple[bool, int | None, int]:
        uac_calls.append((binary, params))
        return True, 0, 0

    monkeypatch.setattr(iso, "_run_elevated_binary", _fake_uac)
    monkeypatch.setattr(iso, "locate_isolation_setup_binary", lambda: setup_exe)
    monkeypatch.delenv("CI", raising=False)

    # 1. Unsupported / Home edition: zero UAC calls.
    monkeypatch.setattr(iso, "probe_isolation_status", lambda: _status(supported=False, edition="Core"))
    ok, msg, _ = iso.enable_child_session_elevated(interactive=True)
    assert not ok and "unsupported" in msg.lower() and not uac_calls

    # 2. Already prerequisites_ready: idempotent success with zero UAC calls.
    ready = _status(service_state="running", child_enabled=True, prerequisites_ready=True)
    monkeypatch.setattr(iso, "probe_isolation_status", lambda: ready)
    ok, msg, _ = iso.enable_child_session_elevated(interactive=True)
    assert ok and "already ready" in msg and not uac_calls

    # 3. Disabled TermService without --allow-enable-service: refuses UAC cleanly.
    disabled = _status(service_state="stopped", service_start_type="disabled")
    monkeypatch.setattr(iso, "probe_isolation_status", lambda: disabled)
    ok, msg, _ = iso.enable_child_session_elevated(interactive=True)
    assert not ok and "--allow-enable-service" in msg and not uac_calls

    # 4. Non-interactive / Session 0 OR unknown interactive_session (None) fails closed with zero UAC calls,
    #    even if caller passes interactive=True; interactive=False acts strictly as an opt-out.
    for interactive_val in (False, None):
        monkeypatch.setattr(iso, "probe_isolation_status", lambda v=interactive_val: _status(interactive_session=v))
        ok, msg, _ = iso.enable_child_session_elevated()
        assert not ok and "Non-interactive" in msg and not uac_calls
        ok_override, msg_override, _ = iso.enable_child_session_elevated(interactive=True)
        assert not ok_override and "Non-interactive" in msg_override and not uac_calls

    monkeypatch.setattr(iso, "probe_isolation_status", lambda: _status(interactive_session=True))
    ok_optout, msg_optout, _ = iso.enable_child_session_elevated(interactive=False)
    assert not ok_optout and "Non-interactive" in msg_optout and not uac_calls

    # 5. Missing native setup binary: fails closed with zero UAC calls.
    monkeypatch.setattr(iso, "probe_isolation_status", lambda: _status())
    monkeypatch.setattr(iso, "locate_isolation_setup_binary", lambda: None)
    ok, msg, _ = iso.enable_child_session_elevated(interactive=True)
    assert not ok and "not found" in msg and not uac_calls

    # 5b. Untrusted / tampered / wrong-name / non-PE binary fails closed with zero UAC calls.
    bad_pe = tmp_path / "icode-cua-isolation-setup.exe"
    bad_pe.write_bytes(b"not-a-pe-executable")
    monkeypatch.setattr(iso, "locate_isolation_setup_binary", lambda: bad_pe)
    ok, msg, _ = iso.enable_child_session_elevated(interactive=True)
    assert not ok and "PE32+" in msg and not uac_calls
    wrong_name = tmp_path / "evil.exe"
    wrong_name.write_bytes(_fake_pe64_bytes())
    monkeypatch.setattr(iso, "locate_isolation_setup_binary", lambda: wrong_name)
    ok, msg, _ = iso.enable_child_session_elevated(interactive=True)
    assert not ok and "Unexpected setup utility name" in msg and not uac_calls

    # Restore valid setup binary.
    setup_exe.write_bytes(_fake_pe64_bytes())
    monkeypatch.setattr(iso, "locate_isolation_setup_binary", lambda: setup_exe)

    # 6. User cancels UAC (ERROR_CANCELLED=1223): graceful fallback message, zero retries.
    monkeypatch.setattr(iso, "probe_isolation_status", lambda: _status())
    monkeypatch.setattr(iso, "_run_elevated_binary", lambda b, p, t: (False, None, iso._ERROR_CANCELLED))
    ok, msg, _ = iso.enable_child_session_elevated(interactive=True)
    assert not ok and "cancelled" in msg.lower()

    # 7. Successful UAC runs dedicated native exe with fixed --apply flag and independently re-probes status.
    probes = iter([_status(), ready])
    monkeypatch.setattr(iso, "probe_isolation_status", lambda: next(probes))
    monkeypatch.setattr(iso, "_run_elevated_binary", _fake_uac)
    ok, msg, final_status = iso.enable_child_session_elevated(interactive=True)
    assert ok and final_status.prerequisites_ready and "verified" in msg
    assert uac_calls == [(setup_exe, "--apply")]

    # 8. With allow_enable_service=True on disabled service: passes explicit --allow-enable-service flag.
    uac_calls.clear()
    probes2 = iter([disabled, ready])
    monkeypatch.setattr(iso, "probe_isolation_status", lambda: next(probes2))
    ok, _, _ = iso.enable_child_session_elevated(allow_enable_service=True, interactive=True)
    assert ok and uac_calls == [(setup_exe, "--apply --allow-enable-service")]


def test_verify_trusted_setup_binary_checks_wheel_record_and_session_probe_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Simulate an installed wheel layout with .dist-info/RECORD.
    site_dir = tmp_path / "site"
    pkg_dir = site_dir / "icode_computer_use"
    sessions_dir = pkg_dir / "sessions"
    bin_dir = pkg_dir / "bin"
    dist_info = site_dir / "icode_computer_use-0.1.0.dist-info"
    sessions_dir.mkdir(parents=True)
    bin_dir.mkdir(parents=True)
    dist_info.mkdir(parents=True)

    pe_bytes = _fake_pe64_bytes()
    exe = bin_dir / "icode-cua-isolation-setup.exe"
    exe.write_bytes(pe_bytes)
    b64 = "sha256=" + base64.urlsafe_b64encode(hashlib.sha256(pe_bytes).digest()).rstrip(b"=").decode("ascii")
    record = dist_info / "RECORD"
    record.write_text(
        f"icode_computer_use/bin/icode-cua-isolation-setup.exe,{b64},{len(pe_bytes)}\n",
        encoding="utf-8",
    )

    monkeypatch.setattr(iso, "__file__", str(sessions_dir / "isolation.py"))
    ok, msg = iso._verify_trusted_setup_binary(exe)
    assert ok and msg == ""

    # Tampering with the binary fails wheel RECORD SHA-256 verification.
    exe.write_bytes(pe_bytes + b"\x00")
    ok_bad, msg_bad = iso._verify_trusted_setup_binary(exe)
    assert not ok_bad and "SHA-256 mismatch" in msg_bad

    # Missing entry in wheel RECORD also fails closed.
    exe.write_bytes(pe_bytes)
    record.write_text("icode_computer_use/__init__.py,sha256=abc,1\n", encoding="utf-8")
    ok_missing, msg_missing = iso._verify_trusted_setup_binary(exe)
    assert not ok_missing and "does not list" in msg_missing

    # Unreadable wheel RECORD fails closed.
    orig_read_text = Path.read_text

    def _deny_record(self: Path, *args: object, **kwargs: object) -> str:
        if self == record:
            raise PermissionError("record access denied")
        return orig_read_text(self, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(Path, "read_text", _deny_record)
    ok_unreadable, msg_unreadable = iso._verify_trusted_setup_binary(exe)
    assert not ok_unreadable and "Malformed or unreadable installed wheel RECORD" in msg_unreadable
    monkeypatch.setattr(Path, "read_text", orig_read_text)

    # Malformed RECORD metadata (invalid UTF-8, non-ASCII digest, oversized CSV field) returns structured refusal.
    record.write_bytes(b"\xff\xfe\x00invalid-utf8")
    ok_utf8, msg_utf8 = iso._verify_trusted_setup_binary(exe)
    assert not ok_utf8 and "Malformed or unreadable installed wheel RECORD" in msg_utf8

    record.write_text(
        f"icode_computer_use/bin/icode-cua-isolation-setup.exe,sha256=非ASCII,{len(pe_bytes)}\n",
        encoding="utf-8",
    )
    ok_nonascii, msg_nonascii = iso._verify_trusted_setup_binary(exe)
    assert not ok_nonascii and "SHA-256 mismatch" in msg_nonascii

    record.write_text(
        f"icode_computer_use/bin/icode-cua-isolation-setup.exe,{'A' * (131072 + 10)},{len(pe_bytes)}\n",
        encoding="utf-8",
    )
    ok_csv, msg_csv = iso._verify_trusted_setup_binary(exe)
    assert not ok_csv and "Malformed or unreadable installed wheel RECORD" in msg_csv

    # Missing wheel RECORD metadata completely in installed-wheel layout MUST fail closed!
    record.unlink()
    ok_no_rec, msg_no_rec = iso._verify_trusted_setup_binary(exe)
    assert not ok_no_rec and "RECORD metadata is missing" in msg_no_rec

    # Restore valid RECORD, then verify symlink / junction checks across bin_dir, pkg_dir, AND repo_root
    # BEFORE canonicalization (preserving uncanonicalized __file__ roots!).
    record.write_text(
        f"icode_computer_use/bin/icode-cua-isolation-setup.exe,{b64},{len(pe_bytes)}\n",
        encoding="utf-8",
    )
    orig_is_reparse = iso._is_reparse_or_link
    monkeypatch.setattr(iso.sys, "platform", "win32")
    for linked_node in (bin_dir, pkg_dir, site_dir):
        monkeypatch.setattr(iso, "_is_reparse_or_link", lambda p, bad=linked_node: p == bad or orig_is_reparse(p))
        assert iso.locate_isolation_setup_binary() is None
        ok_link, msg_link = iso._verify_trusted_setup_binary(exe)
        assert not ok_link and "reparse point" in msg_link
    monkeypatch.setattr(iso, "_is_reparse_or_link", orig_is_reparse)

    # Plugin layout (repo_root/bin/win-amd64) passes without wheel RECORD when directory chain is unlinked,
    # and rejects a linked repo_root even if __file__ traverses it.
    plugin_exe = site_dir / "bin" / "win-amd64" / "icode-cua-isolation-setup.exe"
    plugin_exe.parent.mkdir(parents=True)
    plugin_exe.write_bytes(pe_bytes)
    ok_plugin, msg_plugin = iso._verify_trusted_setup_binary(plugin_exe)
    assert ok_plugin and msg_plugin == ""

    monkeypatch.setattr(iso, "_is_reparse_or_link", lambda p: p == site_dir or orig_is_reparse(p))
    assert iso.locate_isolation_setup_binary() is None
    ok_plugin_link, msg_plugin_link = iso._verify_trusted_setup_binary(plugin_exe)
    assert not ok_plugin_link and "reparse point" in msg_plugin_link
    monkeypatch.setattr(iso, "_is_reparse_or_link", orig_is_reparse)

    # Real Windows directory junction tests (no monkeypatching of _is_reparse_or_link!):
    # prove _package_roots() preserves uncanonicalized junctioned repo_root AND pkg_dir and refuses both layouts.
    if os.name == "nt":
        import subprocess

        junc_root = tmp_path / "junction_site"
        mk = subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(junc_root), str(site_dir)],
            capture_output=True,
            text=True,
            check=False,
        )
        assert mk.returncode == 0 and junc_root.exists()
        try:
            junc_iso_file = junc_root / "icode_computer_use" / "sessions" / "isolation.py"
            monkeypatch.setattr(iso, "__file__", str(junc_iso_file))
            assert iso.locate_isolation_setup_binary() is None
            junc_wheel_exe = junc_root / "icode_computer_use" / "bin" / "icode-cua-isolation-setup.exe"
            junc_plugin_exe = junc_root / "bin" / "win-amd64" / "icode-cua-isolation-setup.exe"
            ok_jw, msg_jw = iso._verify_trusted_setup_binary(junc_wheel_exe)
            ok_jp, msg_jp = iso._verify_trusted_setup_binary(junc_plugin_exe)
            assert not ok_jw and "reparse point" in msg_jw
            assert not ok_jp and "reparse point" in msg_jp
        finally:
            junc_root.rmdir()

        # Also test a junction specifically at pkg_dir (site2/icode_computer_use -> pkg_dir).
        site2 = tmp_path / "site_with_linked_pkg"
        site2.mkdir()
        junc_pkg = site2 / "icode_computer_use"
        mk2 = subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(junc_pkg), str(pkg_dir)],
            capture_output=True,
            text=True,
            check=False,
        )
        assert mk2.returncode == 0 and junc_pkg.exists()
        try:
            monkeypatch.setattr(iso, "__file__", str(junc_pkg / "sessions" / "isolation.py"))
            assert iso.locate_isolation_setup_binary() is None
            ok_jpkg, msg_jpkg = iso._verify_trusted_setup_binary(junc_pkg / "bin" / "icode-cua-isolation-setup.exe")
            assert not ok_jpkg and "reparse point" in msg_jpkg
        finally:
            junc_pkg.rmdir()
            monkeypatch.setattr(iso, "__file__", str(sessions_dir / "isolation.py"))

    # current_session_id() error during probe_isolation_status fails closed to interactive_session=None.
    monkeypatch.setattr(iso.sys, "platform", "win32")
    monkeypatch.setattr(iso._win, "read_windows_edition", lambda: "Professional")
    monkeypatch.setattr(iso._win, "mstscax_present", lambda: True)
    monkeypatch.setattr(iso._win, "query_termservice", lambda: ("stopped", "manual"))
    monkeypatch.setattr(iso._win, "query_wts_child_sessions", lambda: (False, None))
    monkeypatch.setattr(iso._win, "query_token_elevated", lambda: False)
    monkeypatch.setattr(
        iso,
        "current_session_id",
        lambda: (_ for _ in ()).throw(ComputerError("unavailable", "ProcessIdToSessionId failed")),
    )
    snap = iso.probe_isolation_status()
    assert snap.interactive_session is None
    assert snap.supported and not snap.prerequisites_ready


def test_live_probe_isolation_status_is_read_only_and_never_crashes() -> None:
    snap = iso.probe_isolation_status()
    assert snap.platform
    assert isinstance(snap.supported, bool)
    assert isinstance(snap.prerequisites_ready, bool)
    assert isinstance(snap.reason, str) and snap.reason
