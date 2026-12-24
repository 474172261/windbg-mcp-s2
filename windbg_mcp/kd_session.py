"""Kernel debugging session driven by ``kd.exe``.

Capabilities:
- Startup phase timing breakdown + prompt probe before firing CTRL+BREAK
- Scheme 1B transparent Data Model (`dx`) acceleration for slow `!process` summary
  commands, guarded by static `kd.exe` version/DLL checks and dynamic fallback
- Pipe `<Ctrl-F><Enter>` (`\\x06\\n`) dual-channel break-in support
- Dynamic close confirmation window (`0.45s` fast close on clean sessions vs `2.2s`
  tickless-idle queued-break drain when `CTRL+BREAK` was used)
- In-place `respawn()` for `reset_session(mode='hard')` preserving 10 MiB history
"""

from __future__ import annotations

import os
import re
import signal
import threading
import time
from typing import Callable, List, Optional

from .debug_session import (
    DebuggerError,
    DebuggerExitedError,
    DebuggerSession,
    MARKER_BASE,
    build_debugger_args,
    find_executable,
)
from .history_buffer import EntryKind, SessionHistoryBuffer
from .kd_fast_commands import (
    dx_output_looks_failed,
    filter_and_format_dx_process_grid,
    plan_fast_process_rewrite,
    probe_kd_dx_capability,
)
from .session_logger import SessionLogger
from .symbol_path import resolve_session_symbols

KERNEL_CONNECTED_BANNERS = (
    "Connected to target",
    "Kernel Debugger connection established",
)

_STARTUP_SUMMARY_PREFIXES = (
    "connected to target ",
    "symbol search path is:",
    "product:",
    "edition build lab:",
    "kernel base =",
    "system uptime:",
    "*** fatal system error:",
    "bugcheck ",
    "bugcheck code ",
)


def extract_kd_startup_summary(lines: List[str]) -> List[str]:
    """Extract concise kernel target info already printed by ``kd.exe`` during connect/break-in.

    Avoids running redundant ``vertarget`` after attaching while filtering out verbose
    ExtensionGallery, Path validation, HSP, and CTRL+C notice boxes.
    """
    summary: List[str] = []
    seen: set[str] = set()
    for raw in lines or []:
        s = raw.strip()
        if not s:
            continue
        low = s.lower()
        keep = low.startswith(_STARTUP_SUMMARY_PREFIXES) or (
            low.startswith("windows ") and "kernel version" in low
        )
        if keep and s not in seen:
            seen.add(s)
            summary.append(s)
    return summary

DEFAULT_KD_PATHS = [
    r"C:\test\x64\kd.exe",
    r"C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\kd.exe",
    r"C:\Program Files (x86)\Windows Kits\10\Debuggers\x86\kd.exe",
    r"C:\Program Files\Debugging Tools for Windows (x64)\kd.exe",
    r"C:\Program Files\Debugging Tools for Windows (x86)\kd.exe",
    os.path.expandvars(r"%LOCALAPPDATA%\Microsoft\WindowsApps\kdX64.exe"),
    os.path.expandvars(r"%LOCALAPPDATA%\Microsoft\WindowsApps\kdX86.exe"),
    os.path.expandvars(r"%LOCALAPPDATA%\Microsoft\WindowsApps\kdARM64.exe"),
]


class KDSession(DebuggerSession):
    """A kernel ``kd.exe`` session attached with ``-k``, or over a kernel dump with ``-z``."""

    is_live_session = True
    resume_on_close = True
    _supports_pipe_ctrl_f_break = True

    def __init__(
        self,
        *,
        session_id: str,
        kernel_connection: Optional[str] = None,
        dump_path: Optional[str] = None,
        kd_path: Optional[str] = None,
        sympath: Optional[str] = None,
        timeout: int = 60,
        verbose: bool = False,
        auto_dump_dir_symbols: bool = True,
        local_symbol: bool = False,
        session_logger: Optional[SessionLogger] = None,
        history_buffer: Optional[SessionHistoryBuffer] = None,
        on_exit_callback: Optional[Callable[[str], None]] = None,
    ):
        if not kernel_connection and not dump_path:
            raise ValueError("Either kernel_connection or dump_path must be provided")
        if kernel_connection and dump_path:
            raise ValueError("kernel_connection and dump_path are mutually exclusive")
        if dump_path and not os.path.isfile(dump_path):
            raise FileNotFoundError(f"Dump file not found: {dump_path}")

        self.kernel_connection = kernel_connection
        self.dump_path = dump_path
        self._init_kd_path = kd_path
        self._init_sympath = sympath
        self._init_auto_dump_dir_symbols = auto_dump_dir_symbols
        self._init_local_symbol = local_symbol

        self.is_live_session = not dump_path
        self._supports_pipe_ctrl_f_break = self.is_live_session
        self._connected_event = threading.Event()
        self._capturing_startup_banner = True
        self._startup_banner_lines: List[str] = []
        self.startup_summary_lines: List[str] = []

        resolved_kd = find_executable(DEFAULT_KD_PATHS, kd_path)
        if not resolved_kd:
            raise DebuggerError("Could not find kd.exe. Please provide a valid --kd-path.")
        self.kd_path = resolved_kd

        dx_ok, kd_ver, dx_reason = probe_kd_dx_capability(resolved_kd)
        self.kd_version = kd_ver
        self._dx_processes_supported: bool = dx_ok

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
            resolved_kd,
            dump_path=dump_path,
            kernel_connection=kernel_connection,
            symbols_path=effective_symbols,
            ignore_env_sympath=session_explicit,
        )

        super().__init__(
            session_id=session_id,
            debugger_path=resolved_kd,
            launch_args=launch_args,
            timeout=timeout,
            verbose=verbose,
            session_logger=session_logger,
            history_buffer=history_buffer,
            explicit_sympath=effective_symbols if session_explicit else None,
            local_symbol=local_symbol,
            on_exit_callback=on_exit_callback,
        )
        self.logger.log_lifecycle(
            "DX_CAP", f"fast_process_1b={self._dx_processes_supported} ({dx_reason})"
        )
        if local_symbol:
            self.logger.log_lifecycle(
                "LOCAL_SYM", f"local_symbol=True -> sympath={effective_symbols!r} (offline symbols only)"
            )

    def respawn(self) -> "KDSession":
        """Create a fresh KDSession attached to the same target, sharing logger and 10 MiB history."""
        return KDSession(
            session_id=self.session_id,
            kernel_connection=self.kernel_connection,
            dump_path=self.dump_path,
            kd_path=self._init_kd_path,
            sympath=self._init_sympath,
            timeout=self.timeout,
            verbose=self.verbose,
            auto_dump_dir_symbols=self._init_auto_dump_dir_symbols,
            local_symbol=self._init_local_symbol,
            session_logger=self.logger,
            history_buffer=self.history,
            on_exit_callback=self._on_exit_callback,
        )

    def _on_output_line(self, line: str) -> None:
        if (
            getattr(self, "_capturing_startup_banner", False)
            and MARKER_BASE not in line
            and len(self._startup_banner_lines) < 200
        ):
            self._startup_banner_lines.append(line)
        if any(banner in line for banner in KERNEL_CONNECTED_BANNERS):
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
            raise DebuggerError(
                "Timed out waiting for the kernel target to connect. "
                "Verify the target has kernel debugging enabled and no other kd.exe holds the port."
            )
        self.startup_timings_ms["connect_banner_ms"] = round(
            (time.perf_counter() - t_conn) * 1000.0, 2
        )

        if self._debugger_exited:
            message = self._exited_message(
                "before the kernel target connected", self._take_output()
            )
            self.shutdown()
            raise DebuggerExitedError(message)

        t_brk = time.perf_counter()
        # Probe briefly first: if the target was already halted, do not send a redundant CTRL+BREAK.
        already_at_prompt = False
        try:
            self._wait_for_prompt(0.4)
            already_at_prompt = True
        except DebuggerExitedError:
            self.shutdown()
            raise
        except DebuggerError:
            already_at_prompt = self._abandon_marker()

        if not already_at_prompt:
            try:
                if self.process:
                    self.process.send_signal(signal.CTRL_BREAK_EVENT)
            except Exception as e:
                self.shutdown()
                raise DebuggerError(f"Failed to break into the kernel target: {e}")

            try:
                self._wait_for_prompt(self.timeout)
            except DebuggerExitedError:
                self.shutdown()
                raise
            except DebuggerError:
                self.shutdown()
                raise DebuggerError("Kernel debugger did not reach a prompt after break-in")

        lock = getattr(self, "lock", None)
        if lock is not None:
            with lock:
                self._capturing_startup_banner = False
                banner_copy = list(getattr(self, "_startup_banner_lines", []))
        else:
            self._capturing_startup_banner = False
            banner_copy = list(getattr(self, "_startup_banner_lines", []))
        self.startup_summary_lines = extract_kd_startup_summary(banner_copy)
        self.startup_timings_ms["initial_break_in_ms"] = round(
            (time.perf_counter() - t_brk) * 1000.0, 2
        )
        self.startup_timings_ms["attached_already_stopped"] = 1.0 if already_at_prompt else 0.0

        # Only probe `.bugcheck` when the target was ALREADY stopped at attach time (e.g.
        # attaching to an already-crashed host or hard-resetting onto one) and the banner
        # did not already reveal a Fatal System Error. Normal live attaches broken in via
        # CTRL+BREAK execute zero extra commands on startup.
        if already_at_prompt and not getattr(self, "_bugcheck_detected", False):
            try:
                bc_lines = self._send_marked(".bugcheck", min(5, max(2, self.timeout)), [])
                m = re.search(r"bugcheck code\s+([0-9a-f`]+)", "\n".join(bc_lines).lower())
                if m and int(m.group(1).replace("`", ""), 16) != 0:
                    self._bugcheck_detected = True
                    self.logger.log_lifecycle(
                        "BUGCHECK_STATE",
                        "Non-zero bugcheck code detected on attach/startup; bugcheck-safe close enabled",
                    )
            except DebuggerError as exc:
                self.logger.log_warning("BUGCHECK_PROBE_SKIP", f"Startup .bugcheck probe failed: {exc}")

    def send_command(
        self,
        command: str,
        timeout: Optional[int] = None,
        *,
        history_kind: EntryKind = "command",
        record_history: bool = True,
    ) -> List[str]:
        """Execute a KD command, transparently accelerating slow `!process` summary queries
        via Data Model `dx` when supported, with automatic fallback on legacy/broken setups."""
        if self.is_live_session and self._dx_processes_supported and history_kind == "command":
            plan = plan_fast_process_rewrite(command)
            if plan is not None:
                t_fast = time.perf_counter()
                try:
                    dx_lines = super().send_command(
                        plan.dx_command,
                        timeout=timeout,
                        history_kind="command",
                        record_history=False,
                    )
                except DebuggerError as exc:
                    msg_low = str(exc).lower()
                    if (
                        isinstance(exc, DebuggerExitedError)
                        or getattr(self, "_desynced", False)
                        or self._closing
                        or self._cancel_requested
                        or "timed out" in msg_low
                        or "closed" in msg_low
                        or "aborted" in msg_low
                    ):
                        if record_history:
                            self.history.record(
                                kind=history_kind,
                                command=command,
                                output_lines=exc.partial_output or [str(exc)],
                                status="timeout" if "timed out" in msg_low else "error",
                                duration_ms=(time.perf_counter() - t_fast) * 1000.0,
                            )
                        raise
                    dx_lines = []

                if not dx_output_looks_failed(dx_lines):
                    formatted = filter_and_format_dx_process_grid(dx_lines, plan)
                    dt_ms = (time.perf_counter() - t_fast) * 1000.0
                    self.last_command_timings_ms["fast_1b_total_ms"] = round(dt_ms, 2)
                    if record_history:
                        self.history.record(
                            kind=history_kind,
                            command=command,
                            output_lines=formatted,
                            status="ok",
                            duration_ms=dt_ms,
                        )
                    self.logger.log_lifecycle(
                        "FAST_1B",
                        f"Accelerated {command!r} via dx in {dt_ms:.1f}ms ({len(formatted)} lines)",
                    )
                    return formatted

                # Runtime fallback: disable 1B rewrite for this session and run original command!
                self._dx_processes_supported = False
                self.logger.log_warning(
                    "DX_FALLBACK",
                    f"dx rewrite failed for {command!r}; disabling 1B rewrite and running native !process",
                )

        return super().send_command(
            command,
            timeout=timeout,
            history_kind=history_kind,
            record_history=record_history,
        )

    def _release_target(self) -> None:
        """Verify the kernel target is truly running, dynamically adjusting the confirmation
        window based on ``_queued_break_risk`` (~600ms clean close vs ~2.4s break-drain close)."""
        if not self.is_live_session:
            super()._release_target()
            return

        if not self.resume_on_close:
            self._write_raw_stdin("\x02\n")
            return

        if self._bugcheck_detected:
            self._release_bugcheck_target()
            return

        # Fast window (0.45s) when no extra CTRL+BREAK occurred during the session;
        # full tickless-idle window (2.2s) when a queued break-in could fire ~1.1-1.5s after 'g'.
        has_risk = self._queued_break_risk
        confirm_window = 2.2 if has_risk else 0.45
        settle_delay = 0.2 if has_risk else 0.12

        confirmed_running = False
        if self._target_running:
            try:
                probe_win = 0.8 if has_risk else 0.35
                if self._still_running(probe_timeout=probe_win):
                    confirmed_running = True
                else:
                    self._target_running = False
            except DebuggerError:
                pass

        if not confirmed_running:
            max_attempts = 4 if has_risk else 2
            for attempt in range(max_attempts):
                self._abandon_marker()
                self._write_raw_stdin("g\n")
                try:
                    if self._resume_took_effect(confirm_timeout=confirm_window):
                        confirmed_running = True
                        self._target_running = True
                        break
                except DebuggerExitedError:
                    return
                except DebuggerError:
                    break
                # If it re-broke even when we thought has_risk was False, escalate to 2.2s window!
                confirm_window = 2.2
                settle_delay = 0.2
                self.logger.log_warning(
                    "RESUME_RETRY",
                    f"Target re-broke after 'g' (attempt {attempt + 1}/{max_attempts}); draining queued break",
                )

        time.sleep(settle_delay)
        self._write_raw_stdin("\x02\n")
