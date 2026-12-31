# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""Stdio <-> Named Pipe bridge allowing unmodified ``HelperDriver`` to talk to an isolated ``SessionWorker``."""

from __future__ import annotations

import argparse
import os
import sys
import threading
from pathlib import Path
from typing import BinaryIO, Final

from ..helper._wire import FrameTooLargeError, iter_jsonl_frames, write_framed_line
from ..helper.driver import MAX_RPC_LINE_BYTES, HelperDriver
from ..policy import ComputerConfig, Owner
from ..protocol import ComputerError
from .win_pipe import (
    Win32PipeConn,
    client_send_handshake,
    connect_pipe_client,
    pipe_full_path,
    read_private_token,
)

MAX_INBOUND_REQ_BYTES: Final = 1024 * 1024
_EOF_DRAIN_GRACE_SECONDS: Final = 5.0


_BRIDGE_BOOTSTRAP_CODE: Final = (
    "import runpy, sys; "
    "sys.path.insert(0, sys.argv.pop(1)); "
    "runpy.run_module('icode_computer_use.sessions.bridge', run_name='__main__', alter_sys=True)"
)


def bridge_helper_argv(
    pipe_id: str,
    token_file: Path,
    *,
    python_exe: str | None = None,
    expected_server_session_id: int | None = None,
) -> list[str]:
    """Build the ``helper_argv`` vector to run this bridge module reliably from any working directory."""
    pipe_full_path(pipe_id)  # Validate early before spawning.
    pkg_root = str(Path(os.path.abspath(__file__)).parents[2])
    argv = [
        python_exe or sys.executable,
        "-u",
        "-c",
        _BRIDGE_BOOTSTRAP_CODE,
        pkg_root,
        "--pipe",
        pipe_id,
        "--token-file",
        str(token_file),
    ]
    if expected_server_session_id is not None:
        argv.extend(["--expected-server-session", str(int(expected_server_session_id))])
    return argv


def create_pipe_bridge_driver(
    owner: Owner,
    config: ComputerConfig,
    *,
    pipe_id: str,
    token_file: Path,
    python_exe: str | None = None,
    expected_server_session_id: int | None = None,
) -> HelperDriver:
    """Create a standard ``HelperDriver`` routed over an authenticated Named Pipe to a ``SessionWorker``."""
    return HelperDriver(
        owner,
        config,
        helper_argv=bridge_helper_argv(
            pipe_id,
            token_file,
            python_exe=python_exe,
            expected_server_session_id=expected_server_session_id,
        ),
    )


def run_stdio_bridge(
    pipe_id: str,
    token_file: Path,
    *,
    stdin: BinaryIO | None = None,
    stdout: BinaryIO | None = None,
    drain_grace_s: float = _EOF_DRAIN_GRACE_SECONDS,
    expected_server_session_id: int | None = None,
) -> int:
    """Connect to *pipe_id*, authenticate using *token_file*, and relay bounded JSONL frames on stdio.

    On clean local stdin EOF, keeps the outbound pipe reader draining up to *drain_grace_s* so final
    replies (such as ``shutdown`` confirmation) are never truncated before reaching ``HelperDriver``.
    """
    in_stream = sys.stdin.buffer if stdin is None else stdin
    out_stream = sys.stdout.buffer if stdout is None else stdout
    token = read_private_token(token_file)
    conn: Win32PipeConn = connect_pipe_client(pipe_id)
    stdin_eof = threading.Event()
    exit_code = 0
    try:
        if expected_server_session_id is not None:
            server_sid = conn.server_session_id()
            if server_sid != expected_server_session_id:
                raise ComputerError(
                    "permission_denied",
                    f"Refused pipe server in Windows session {server_sid} (expected {expected_server_session_id}).",
                )
        client_send_handshake(conn, token)

        def _stdin_to_pipe() -> None:
            nonlocal exit_code
            try:
                for line, _eof_after in iter_jsonl_frames(in_stream, max_line_bytes=MAX_INBOUND_REQ_BYTES):
                    if conn.closed:
                        break
                    conn.write_all(line)
            except OSError, FrameTooLargeError, ComputerError:
                exit_code = 1
                conn.close()
            finally:
                stdin_eof.set()

        def _pipe_to_stdout() -> None:
            nonlocal exit_code
            try:
                while not conn.closed:
                    line = conn.read_line(max_bytes=MAX_RPC_LINE_BYTES)
                    if line is None:
                        break
                    write_framed_line(out_stream, line)
            except OSError, ComputerError:
                exit_code = 1
            finally:
                conn.close()

        t_in = threading.Thread(target=_stdin_to_pipe, name="cua-bridge-in", daemon=True)
        t_out = threading.Thread(target=_pipe_to_stdout, name="cua-bridge-out", daemon=True)
        t_in.start()
        t_out.start()

        # Wait until either remote closes cleanly (t_out finishes) or stdin hits EOF.
        while t_out.is_alive():
            if stdin_eof.wait(timeout=0.05):
                # Allow bounded drain of any final response frames still arriving from the worker.
                t_out.join(timeout=max(0.05, drain_grace_s))
                break
        conn.close()
        t_out.join(timeout=1.0)
        t_in.join(timeout=0.2)
        return exit_code
    finally:
        conn.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Authenticated stdio <-> Win32 Named Pipe bridge for CUA.")
    parser.add_argument("--pipe", required=True, help="Named pipe identifier (without \\\\.\\pipe\\icode-cua- prefix).")
    parser.add_argument("--token-file", required=True, type=Path, help="Owner-only file containing handshake token.")
    parser.add_argument(
        "--expected-server-session",
        type=int,
        default=None,
        help="Optional Windows Session ID that the Named Pipe server MUST run in (verified via GetNamedPipeServerSessionId).",
    )
    args = parser.parse_args(argv)
    try:
        return run_stdio_bridge(
            args.pipe,
            args.token_file,
            expected_server_session_id=args.expected_server_session,
        )
    except ComputerError as exc:
        sys.stderr.write(f"cua-bridge error ({exc.code}): {exc.message}\n")
        sys.stderr.flush()
        return 2
    except BaseException as exc:  # noqa: BLE001
        sys.stderr.write(f"cua-bridge fatal: {exc}\n")
        sys.stderr.flush()
        return 1


if __name__ == "__main__":
    os._exit(main())


__all__ = ["bridge_helper_argv", "create_pipe_bridge_driver", "run_stdio_bridge"]
