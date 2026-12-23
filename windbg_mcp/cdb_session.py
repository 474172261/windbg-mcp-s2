"""User-mode debugging session driven by ``cdb.exe``."""

from __future__ import annotations

import os
import threading
import time
from typing import Callable, List, Optional

from .debug_session import (
    DebuggerError,
    DebuggerExitedError,
    DebuggerSession,
    build_debugger_args,
    find_executable,
)
from .history_buffer import SessionHistoryBuffer
from .session_logger import SessionLogger
from .symbol_path import resolve_session_symbols

REMOTE_CONNECTED_BANNER = "Connected to server with"
REMOTE_PROMPT_PROBE_TIMEOUT = 2.0

DEFAULT_CDB_PATHS = [
    r"C:\test\x64\cdb.exe",
    r"C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\cdb.exe",
    r"C:\Program Files (x86)\Windows Kits\10\Debuggers\x86\cdb.exe",
    r"C:\Program Files\Debugging Tools for Windows (x64)\cdb.exe",
    r"C:\Program Files\Debugging Tools for Windows (x86)\cdb.exe",
    os.path.expandvars(r"%LOCALAPPDATA%\Microsoft\WindowsApps\cdbX64.exe"),
    os.path.expandvars(r"%LOCALAPPDATA%\Microsoft\WindowsApps\cdbX86.exe"),
    os.path.expandvars(r"%LOCALAPPDATA%\Microsoft\WindowsApps\cdbARM64.exe"),
]


class CDBSession(DebuggerSession):
    """A user-mode ``cdb.exe`` session over a crash dump (``-z``) or remote server (``-remote``)."""

    def __init__(
        self,
        *,
        session_id: str,
        dump_path: Optional[str] = None,
        remote_connection: Optional[str] = None,
        cdb_path: Optional[str] = None,
        sympath: Optional[str] = None,
        timeout: int = 60,
        verbose: bool = False,
        additional_args: Optional[List[str]] = None,
        auto_dump_dir_symbols: bool = True,
        local_symbol: bool = False,
        session_logger: Optional[SessionLogger] = None,
        history_buffer: Optional[SessionHistoryBuffer] = None,
        on_exit_callback: Optional[Callable[[str], None]] = None,
    ):
        provided = [c for c in (dump_path, remote_connection) if c]
        if not provided:
            raise ValueError("Either dump_path or remote_connection must be provided")
        if len(provided) > 1:
            raise ValueError("dump_path and remote_connection are mutually exclusive")
        if dump_path and not os.path.isfile(dump_path):
            raise FileNotFoundError(f"Dump file not found: {dump_path}")

        self.dump_path = dump_path
        self.remote_connection = remote_connection
        self._init_cdb_path = cdb_path
        self._init_sympath = sympath
        self._init_additional_args = additional_args
        self._init_auto_dump_dir_symbols = auto_dump_dir_symbols
        self._init_local_symbol = local_symbol

        self.is_live_session = bool(remote_connection)
        self._engine_is_local = remote_connection is None
        self._connected_event = threading.Event()

        resolved_cdb = find_executable(DEFAULT_CDB_PATHS, cdb_path)
        if not resolved_cdb:
            raise DebuggerError("Could not find cdb.exe. Please provide a valid --cdb-path.")
        self.cdb_path = resolved_cdb

        resolved_symbols, session_explicit = resolve_session_symbols(
            sympath, local_symbol=local_symbol
        )
        effective_symbols = resolved_symbols
        if auto_dump_dir_symbols and dump_path:
            dump_dir = os.path.dirname(os.path.abspath(dump_path))
            if effective_symbols:
                effective_symbols = f"{dump_dir};{effective_symbols}"
            elif not session_explicit:
                env_sym = (os.environ.get("_NT_SYMBOL_PATH") or "").strip()
                effective_symbols = f"{dump_dir};{env_sym}" if env_sym else dump_dir
            else:
                effective_symbols = dump_dir

        launch_args = build_debugger_args(
            resolved_cdb,
            dump_path=dump_path,
            remote_connection=remote_connection,
            symbols_path=effective_symbols,
            ignore_env_sympath=session_explicit,
            additional_args=additional_args,
        )

        super().__init__(
            session_id=session_id,
            debugger_path=resolved_cdb,
            launch_args=launch_args,
            timeout=timeout,
            verbose=verbose,
            session_logger=session_logger,
            history_buffer=history_buffer,
            explicit_sympath=effective_symbols if session_explicit else None,
            local_symbol=local_symbol,
            on_exit_callback=on_exit_callback,
        )
        if local_symbol:
            self.logger.log_lifecycle(
                "LOCAL_SYM",
                f"local_symbol=True -> sympath={effective_symbols!r} (offline symbols only)",
            )

    def respawn(self) -> "CDBSession":
        """Create a fresh CDBSession attached to the same target, sharing logger and 10 MiB history."""
        return CDBSession(
            session_id=self.session_id,
            dump_path=self.dump_path,
            remote_connection=self.remote_connection,
            cdb_path=self._init_cdb_path,
            sympath=self._init_sympath,
            timeout=self.timeout,
            verbose=self.verbose,
            additional_args=self._init_additional_args,
            auto_dump_dir_symbols=self._init_auto_dump_dir_symbols,
            local_symbol=self._init_local_symbol,
            session_logger=self.logger,
            history_buffer=self.history,
            on_exit_callback=self._on_exit_callback,
        )

    def _on_output_line(self, line: str) -> None:
        if REMOTE_CONNECTED_BANNER in line:
            self._connected_event.set()

    def _on_debugger_exit(self) -> None:
        self._connected_event.set()

    def _startup(self) -> None:
        if not self.is_live_session:
            super()._startup()
            return

        t_conn = time.perf_counter()
        if not self._connected_event.wait(self.timeout):
            self.shutdown()
            raise DebuggerError("Timed out connecting to the remote debug server")
        self.startup_timings_ms["connect_banner_ms"] = round(
            (time.perf_counter() - t_conn) * 1000.0, 2
        )

        if self._debugger_exited:
            message = self._exited_message(
                "while connecting to the debug server", self._take_output()
            )
            self.shutdown()
            raise DebuggerExitedError(message)

        t_probe = time.perf_counter()
        try:
            self._wait_for_prompt(REMOTE_PROMPT_PROBE_TIMEOUT)
        except DebuggerExitedError:
            self.shutdown()
            raise
        except DebuggerError:
            if not self._abandon_marker():
                self._target_running = True
                self._found_running = True
                with self.lock:
                    if self._reader_buffer is not None:
                        self._reader_buffer.clear()
        self.startup_timings_ms["prompt_probe_ms"] = round(
            (time.perf_counter() - t_probe) * 1000.0, 2
        )
