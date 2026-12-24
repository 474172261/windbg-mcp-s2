"""Shared machinery for driving a CDB/KD debugger subprocess.

Integrates:
- Per-command nonce+sequence completion markers
- UTF-16 ``.ulog`` dual-channel output extraction on multibyte Windows code pages
- Go/Break live-target state machine and cancel-on-timeout resynchronization
- Real-time fine-grained ``busy`` vs ``idle`` progress telemetry (``get_execution_status``)
- Dual-channel break-in (``CTRL_BREAK_EVENT`` + ``<Ctrl-F><Enter>`` ``\\x06\\n`` pipe fallback)
- Soft prompt reset & resynchronization (``soft_reset``)
- Queued break-in risk tracking (``_queued_break_risk``) for fast vs safe KD close
- Thread-safe ``_stdin_lock`` and preemptive shutdown
- Automatic recording into the per-session 10 MiB ``SessionHistoryBuffer``
- Per-``session_id`` structured logging via ``SessionLogger``
- Explicit ``--sympath`` isolation (``-sins`` + ``-y`` + ``_NT_SYMBOL_PATH`` override)
- Debugger-issued memory/register write tracking and safe ``try_auto_resume_clean`` gate
- Per-session ``local_symbol`` offline symbol mode and ``unresponsive`` post-timeout phase
- Uninterrupted bugcheck release (``g`` without Ctrl-B ``\x02``) on close
"""

from __future__ import annotations

import locale
import os
import re
import signal
import subprocess
import tempfile
import threading
import time
import uuid
from typing import Callable, Dict, List, Optional

from .history_buffer import DEFAULT_HISTORY_MAX_BYTES, EntryKind, SessionHistoryBuffer
from .session_logger import SessionLogger, clean_debugger_output

MARKER_BASE = "COMMAND_COMPLETED_MARKER"
TERMINATE_TIMEOUT = 10

MAX_RETAINED_LINE_CHARS = 16384
DEFAULT_TOOL_RETURN_MAX_LINES = 2000

MAX_ABANDONED_LOG_MARKERS = 32
MAX_PARTIAL_OUTPUT_LINES = 2000
MAX_PARTIAL_OUTPUT_CHARS = 64 * 1024

DEFAULT_WAIT_FOR_BREAK_TIMEOUT = 300
BREAK_IN_PROBE_TIMEOUT = 2.0
ABORT_RESYNC_TIMEOUT = 2.0
RESUME_CONFIRM_TIMEOUT = 0.5
REMOTE_RESUME_SETTLE = 1.0
BUGCHECK_RESUME_WINDOW_S = 6.0
_EXIT_TAIL_LINES = 20

_LOGGED_PROMPT = re.compile(r"^(?:\[.*\]\s*)?(?:\d+:[^>]*|l?kd)>")
_PROMPT_PREFIX_RE = re.compile(r"^(?:\[.*\]\s*)?(?:\d+:[^>]*|l?kd)>\s*")
_LEADING_TARGET_QUALIFIER_RE = re.compile(r"^(?:[~|][0-9*.#]*\s*)+")

# WinDbg target-writing verbs: e-family virtual/physical memory writes, fill, assemble,
# I/O port / MSR writes, physical !e* extensions, and .readmem (file -> target memory).
_MEM_WRITE_HEADS = frozenset(
    {
        "e", "ea", "eb", "ed", "ef", "ep", "epb", "epd", "epq", "epw",
        "eq", "eu", "ew", "eza", "ezu",
        "f", "fp", "a",
        "ob", "ow", "od", "wrmsr",
        "!eb", "!ew", "!ed", "!eq",
        ".readmem",
    }
)
# Debugger-local scratch pseudo-registers ($t0..$t19) do NOT alter target CPU state.
_LOCAL_PSEUDO_REG_RE = re.compile(r"^@?\$t(?:1?\d)$", re.IGNORECASE)
# C++ evaluator (`??`) assignment or increment/decrement operators (excludes ==, !=, <=, >=).
_CPP_WRITE_OP_RE = re.compile(r"(?<![=!<>])=(?!=)|\+\+|--")


def command_modifies_target_memory_or_regs(command: str) -> bool:
    """Conservatively detect commands that write target memory or registers.

    Used by ``--auto-resume-on-idle`` to avoid resuming a target whose memory/register
    state was altered via the debugger (where we cannot prove the original bytes were
    restored). Debugger-local scratch pseudo-registers (``r $t0 = ...``) are exempted.
    Breakpoints are checked separately via live ``bl`` output.
    """
    if not command or not command.strip():
        return False
    for raw in re.split(r"[;{}\r\n]+", command):
        clause = _LEADING_TARGET_QUALIFIER_RE.sub("", raw.strip()).strip("\"' ").strip()
        if not clause:
            continue
        tokens = clause.split(None, 1)
        head = tokens[0].lower()
        rest = tokens[1] if len(tokens) > 1 else ""
        if head in _MEM_WRITE_HEADS:
            return True
        if head == "r" and "=" in rest:
            # Exempt assignments that ONLY touch debugger-local scratch $t0..$t19.
            for assign in rest.split(","):
                if "=" not in assign:
                    continue
                lhs = assign.split("=", 1)[0].strip()
                # Strip optional type/mask qualifiers like `@$t0` or `rax`
                if not _LOCAL_PSEUDO_REG_RE.fullmatch(lhs):
                    return True
        if head == "??" and _CPP_WRITE_OP_RE.search(rest):
            return True
    return False


def breakpoint_list_has_entries(lines: List[str]) -> bool:
    """Return True if ``bl`` output contains any breakpoint line (fail-safe on unknown text)."""
    for raw in lines or []:
        s = _PROMPT_PREFIX_RE.sub("", (raw or "").rstrip("\r")).strip()
        if not s or s.lower() == "bl":
            continue
        return True
    return False


class DebuggerError(Exception):
    """Raised for any debugger session failure (launch, timeout, I/O)."""

    def __init__(self, message: str, *, partial_output: Optional[List[str]] = None):
        super().__init__(message)
        self.partial_output = list(partial_output or [])


class DebuggerExitedError(DebuggerError):
    """The debugger process exited; the session cannot be used again."""


class _ReleaseOnExit:
    """Context manager that releases an already-acquired lock on exit."""

    def __init__(self, lock: threading.RLock):
        self._lock = lock

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        self._lock.release()
        return False


def build_debugger_args(
    debugger_path: str,
    dump_path: Optional[str] = None,
    remote_connection: Optional[str] = None,
    kernel_connection: Optional[str] = None,
    symbols_path: Optional[str] = None,
    ignore_env_sympath: bool = False,
    additional_args: Optional[List[str]] = None,
) -> List[str]:
    """Assemble the debugger command line for a session.

    Note: ``-remote`` MUST be the first option after the executable name per
    ``cdb -?`` / ``kd -?``.
    """
    args = [debugger_path]

    if remote_connection:
        args.extend(["-remote", remote_connection])
    elif dump_path:
        args.extend(["-z", dump_path])
    elif kernel_connection:
        args.extend(["-k", kernel_connection])

    if ignore_env_sympath:
        args.append("-sins")

    if symbols_path is not None:
        args.extend(["-y", symbols_path])

    if additional_args:
        args.extend(additional_args)

    return args


def find_executable(paths: List[str], custom_path: Optional[str] = None) -> Optional[str]:
    """Return the first existing path (custom first, then defaults)."""
    if custom_path and os.path.isfile(custom_path):
        return custom_path
    for path in paths:
        if os.path.isfile(path):
            return path
    return None


def _debugger_output_encoding() -> str:
    if hasattr(locale, "getencoding"):
        return locale.getencoding()
    return locale.getpreferredencoding(False)


def _acp_is_multibyte() -> bool:
    """True when this machine's ANSI code page is multibyte (DBCS or UTF-8)."""
    try:
        import ctypes

        class _CPINFO(ctypes.Structure):
            _fields_ = [
                ("MaxCharSize", ctypes.c_uint),
                ("DefaultChar", ctypes.c_char * 2),
                ("LeadByte", ctypes.c_char * 12),
            ]

        kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        info = _CPINFO()
        if kernel32.GetCPInfo(kernel32.GetACP(), ctypes.byref(info)):
            return info.MaxCharSize > 1
    except Exception:
        pass
    return False


def _extract_log_output(segment: str) -> List[str]:
    lines = [ln.rstrip("\r") for ln in segment.split("\n")]
    kept = [ln for ln in lines if not _LOGGED_PROMPT.match(ln)]
    while kept and kept[0] == "":
        kept.pop(0)
    while kept and kept[-1] == "":
        kept.pop()
    return kept


class DebuggerSession:
    """A debugger subprocess plus marker sync, live telemetry, reset, logger, and 10 MiB history."""

    is_live_session: bool = False
    resume_on_close: Optional[bool] = None
    _engine_is_local: bool = True
    _supports_pipe_ctrl_f_break: bool = False  # True on kd.exe (<Ctrl-F><Enter> force break)

    _GO_COMMANDS = frozenset({"g", "gh", "gn", "gN", "gc", "gu"})
    _THREAD_QUALIFIER = re.compile(r"^[~|][0-9*.#]*\s*")

    def __init__(
        self,
        *,
        session_id: str,
        debugger_path: str,
        launch_args: List[str],
        timeout: int,
        verbose: bool = False,
        session_logger: Optional[SessionLogger] = None,
        history_buffer: Optional[SessionHistoryBuffer] = None,
        explicit_sympath: Optional[str] = None,
        local_symbol: bool = False,
        on_exit_callback: Optional[Callable[[str], None]] = None,
    ):
        self.session_id = session_id
        self._local_symbol = local_symbol
        self.debugger_path = debugger_path
        self.launch_args = list(launch_args)
        self.timeout = timeout
        self.verbose = verbose
        self.logger = session_logger or SessionLogger(session_id, log_dir=None, verbose=verbose)
        self.history = history_buffer or SessionHistoryBuffer(DEFAULT_HISTORY_MAX_BYTES)
        self._max_capture_bytes = self.history.max_bytes + (512 * 1024)
        self._on_exit_callback = on_exit_callback
        self._explicit_sympath = explicit_sympath

        # High-resolution phase timings (milliseconds)
        self.startup_timings_ms: Dict[str, float] = {}
        self.last_command_timings_ms: Dict[str, float] = {}
        self.close_timings_ms: Dict[str, float] = {}

        self.output_lines: List[str] = []
        self._reader_buffer: Optional[List[str]] = None
        self._reader_buffer_bytes = 0
        self.lock = threading.Lock()
        self._io_lock = threading.RLock()
        self._stdin_lock = threading.Lock()
        self.ready_event = threading.Event()
        self._marker_seq = 0
        self._marker_nonce = uuid.uuid4().hex
        self._expected_marker: Optional[str] = None
        self._target_running = False
        self._found_running = False
        self._closing = False
        self._cancel_requested = False
        self._debugger_exited = False

        # Tracks whether any extra CTRL_BREAK / timeout abort occurred since last confirmed
        # tickless-idle free run, allowing KDSession to fast-close (~630ms) on clean sessions.
        self._queued_break_risk = False

        # Tracks whether any debugger command on this session may have written target
        # memory or registers (used by --auto-resume-on-idle safety gate).
        self._target_memory_modified = False
        self._last_memory_modify_command: Optional[str] = None

        # True when a timed-out command could not be resynchronized back to a prompt.
        self._desynced = False
        self._desync_reason: Optional[str] = None
        # True once the reader sees a kernel Fatal System Error banner in the stream.
        self._bugcheck_detected = False
        # Set by _release_bugcheck_target() when the 6s release window completes without
        # sending \x02, so shutdown() skips an unnecessary extra 1.5s process.wait().
        self._skip_graceful_wait = False

        # Real-time fine-grained busy/idle progress telemetry
        self._op_phase: str = "initializing"
        self._active_command: Optional[str] = None
        self._active_op_started_at: Optional[float] = None
        self._last_output_at: Optional[float] = None
        self._last_output_line: str = ""

        child_env = None
        if explicit_sympath is not None:
            child_env = os.environ.copy()
            child_env["_NT_SYMBOL_PATH"] = explicit_sympath
            child_env["_NT_ALT_SYMBOL_PATH"] = ""

        t_total_start = time.perf_counter()
        t_popen_start = time.perf_counter()
        try:
            creationflags = subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0
            self.process: Optional[subprocess.Popen] = subprocess.Popen(
                launch_args,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding=_debugger_output_encoding(),
                errors="replace",
                bufsize=1,
                creationflags=creationflags,
                env=child_env,
            )
        except Exception as e:
            raise DebuggerError(f"Failed to start debugger process: {e}")
        self.startup_timings_ms["popen_ms"] = round((time.perf_counter() - t_popen_start) * 1000.0, 2)

        self.pid: Optional[int] = self.process.pid if self.process else None
        self.logger.log_lifecycle(
            "SPAWN",
            f"pid={self.pid} args={launch_args!r} popen={self.startup_timings_ms['popen_ms']}ms",
        )

        self._log_path: Optional[str] = None
        self._log_offset = 0
        self._log_active = False
        self._abandoned_log_markers: List[str] = []

        self.reader_thread = threading.Thread(
            target=self._read_output,
            name=f"dbg-reader-{self.session_id}",
            daemon=True,
        )
        self.reader_thread.start()

        t_startup_hook = time.perf_counter()
        self._startup()
        self.startup_timings_ms["reach_prompt_ms"] = round(
            (time.perf_counter() - t_startup_hook) * 1000.0, 2
        )

        t_ulog_start = time.perf_counter()
        self._enable_unicode_log()
        self.startup_timings_ms["unicode_logopen_ms"] = round(
            (time.perf_counter() - t_ulog_start) * 1000.0, 2
        )
        self.startup_timings_ms["engine_init_total_ms"] = round(
            (time.perf_counter() - t_total_start) * 1000.0, 2
        )
        self._op_phase = "target_running" if self._target_running else "idle_at_prompt"
        self.logger.log_lifecycle("READY", f"timings={self.startup_timings_ms}")

    @property
    def target_running(self) -> bool:
        return self._target_running

    @property
    def is_exited(self) -> bool:
        return self._debugger_exited or self.process is None

    # -- Subclass hooks ---------------------------------------------------

    def _startup(self) -> None:
        try:
            self._wait_for_prompt(self.timeout)
        except DebuggerExitedError:
            self.shutdown()
            raise
        except DebuggerError:
            self.shutdown()
            raise DebuggerError("Debugger initialization timed out")

    def _on_output_line(self, line: str) -> None:
        pass

    def _on_debugger_exit(self) -> None:
        pass

    # -- Reader thread ----------------------------------------------------

    def _read_output(self) -> None:
        if not self.process or not self.process.stdout:
            return

        buffer: List[str] = []
        buffer_bytes = 0
        overflow_noted = False
        with self.lock:
            self._reader_buffer = buffer
            self._reader_buffer_bytes = 0

        try:
            for raw_line in self.process.stdout:
                line = raw_line.rstrip("\r\n")
                is_marker = MARKER_BASE in line
                now_ts = time.time()

                if not is_marker:
                    stream_to_file = (self._expected_marker is None) or (not self._log_active)
                    self.logger.log_raw_pipe_line(line, also_file=stream_to_file)

                with self.lock:
                    if is_marker:
                        self._on_output_line(line)
                        if self._expected_marker and line.rstrip().endswith(self._expected_marker):
                            self.output_lines = buffer
                            buffer = []
                            buffer_bytes = 0
                            overflow_noted = False
                            self._reader_buffer = buffer
                            self._reader_buffer_bytes = 0
                            self._expected_marker = None
                            self.ready_event.set()
                        elif not self.is_live_session:
                            buffer = []
                            buffer_bytes = 0
                            overflow_noted = False
                            self._reader_buffer = buffer
                            self._reader_buffer_bytes = 0
                        continue

                    self._track_line_state(line)
                    self._last_output_at = now_ts
                    if line.strip():
                        self._last_output_line = line[:240]

                    if len(line) > MAX_RETAINED_LINE_CHARS:
                        line = (
                            line[:MAX_RETAINED_LINE_CHARS]
                            + f" ... [line truncated at {MAX_RETAINED_LINE_CHARS} chars] ..."
                        )

                    line_bytes = len(line.encode("utf-8", errors="replace")) + 1
                    if buffer_bytes + line_bytes <= self._max_capture_bytes:
                        buffer.append(line)
                        buffer_bytes += line_bytes
                        self._reader_buffer_bytes = buffer_bytes
                    elif not overflow_noted:
                        overflow_noted = True
                        note = (
                            f"... [pipe capture reached {self._max_capture_bytes} bytes cap; "
                            f"draining remaining output to completion marker] ..."
                        )
                        buffer.append(note)

                    self._on_output_line(line)
        except (IOError, ValueError, AttributeError) as e:
            self.logger.log_warning("READER_ERR", f"Debugger stdout reader stopped: {e}")
        finally:
            with self.lock:
                self._debugger_exited = True
                self._op_phase = "exited"
                if buffer:
                    self.output_lines.extend(buffer)
            self._on_debugger_exit()
            self.ready_event.set()
            if not self._closing:
                self.logger.log_warning("EXITED", "Debugger subprocess exited")
                if self._on_exit_callback is not None:
                    try:
                        self._on_exit_callback(self.session_id)
                    except Exception:
                        pass

    def _exited_message(self, doing: str, tail: List[str]) -> str:
        process = self.process
        code = None
        if process is not None:
            try:
                code = process.wait(timeout=2)
            except Exception:
                code = process.poll()
        if code is None:
            status = ""
        elif code == 0:
            status = " (exit code 0)"
        else:
            status = f" (exit code 0x{code & 0xFFFFFFFF:08X})"
        message = f"Debugger process exited{status} {doing}."
        if tail:
            message += "\nLast debugger output:\n" + "\n".join(tail[-_EXIT_TAIL_LINES:])
        return message

    def _raise_if_exited(self, doing: str) -> None:
        with self.lock:
            if not self._debugger_exited or self._expected_marker is None:
                return
            self._expected_marker = None
            tail, self.output_lines = self.output_lines, []
        raise DebuggerExitedError(self._exited_message(doing, tail))

    def _write_input(self, text: str, doing: str, failure: str) -> None:
        try:
            with self._stdin_lock:
                if not self.process or not self.process.stdin:
                    raise DebuggerError(f"{failure}: stdin closed")
                self.process.stdin.write(text)
                self.process.stdin.flush()
        except DebuggerError:
            raise
        except (IOError, ValueError, AttributeError) as e:
            self.reader_thread.join(timeout=1)
            self._raise_if_exited(doing)
            raise DebuggerError(f"{failure}: {e}")

    def _track_line_state(self, line: str) -> None:
        low = line.lower()
        if "*** fatal system error:" in low:
            if not getattr(self, "_bugcheck_detected", False):
                self._bugcheck_detected = True
        elif "kernel debugger connection established" in low:
            if getattr(self, "_bugcheck_detected", False):
                self._bugcheck_detected = False
                if hasattr(self, "logger") and self.logger is not None:
                    self.logger.log_lifecycle(
                        "BUGCHECK_CLEARED",
                        "Kernel debugger reconnected after reboot; cleared bugcheck state",
                    )
        elif "bugcheck code 00000000" in low:
            if getattr(self, "_bugcheck_detected", False):
                self._bugcheck_detected = False

    def _phase_after_finally(self) -> str:
        if getattr(self, "_desynced", False):
            return "unresponsive"
        return "target_running" if self._target_running else "idle_at_prompt"

    # -- Live status telemetry & soft reset -------------------------------

    def get_execution_status(self, *, probe_prompt: bool = False) -> dict:
        """Inspect fine-grained busy vs idle execution state and active command progress."""
        now = time.time()

        # Optional ground-truth prompt probe when session is not actively running an operation.
        probe_performed = False
        if (
            probe_prompt
            and not self.is_exited
            and not self._closing
            and self._io_lock.acquire(blocking=False)
        ):
            try:
                probe_performed = True
                with self.lock:
                    expected_running = bool(self._target_running) and not getattr(
                        self, "_desynced", False
                    )
                prompt_responded = not self._still_running(probe_timeout=0.5)
                with self.lock:
                    if prompt_responded:
                        self._desynced = False
                        self._desync_reason = None
                        self._target_running = False
                        self._op_phase = "idle_at_prompt"
                    elif expected_running:
                        self._target_running = True
                        self._op_phase = "target_running"
                    else:
                        # Target was expected to be halted, yet debugger did not answer prompt:
                        # the kd/cdb process itself is stuck in a command/symbol load, not the target.
                        self._desynced = True
                        self._desync_reason = (
                            "prompt probe timed out while target was not expected to be running"
                        )
                        self._target_running = False
                        self._op_phase = "unresponsive"
            except Exception:
                pass
            finally:
                self._io_lock.release()

        with self.lock:
            exited = self.is_exited
            desynced = bool(getattr(self, "_desynced", False))
            phase = "exited" if exited else (
                "closing" if self._closing else self._op_phase
            )
            if desynced and phase not in ("exited", "closing"):
                phase = "unresponsive"
            active_cmd = self._active_command
            op_started = self._active_op_started_at
            last_out_at = self._last_output_at
            last_line = self._last_output_line
            buf_lines = len(self._reader_buffer) if self._reader_buffer is not None else 0
            buf_bytes = self._reader_buffer_bytes
            target_run = self._target_running
            break_risk = self._queued_break_risk
            mem_modified = self._target_memory_modified
            last_mem_cmd = self._last_memory_modify_command
            local_sym = bool(getattr(self, "_local_symbol", False))
            bugcheck_seen = bool(getattr(self, "_bugcheck_detected", False))
            desync_reason = getattr(self, "_desync_reason", None)

        elapsed_s = round(max(0.0, now - op_started), 2) if op_started else None
        since_out_s = round(max(0.0, now - last_out_at), 2) if last_out_at else None
        is_busy = phase in (
            "busy_command", "waiting_for_break", "resetting", "initializing", "unresponsive"
        )

        if phase == "exited":
            diagnosis = "Exited; close or reset(hard)."
        elif phase == "unresponsive":
            diagnosis = "Debugger unresponsive (no prompt); call reset_session."
        elif phase == "idle_at_prompt":
            diagnosis = "Ready at prompt."
        elif phase == "target_running":
            diagnosis = "Running; wait_for_break or any command breaks in."
        elif phase == "waiting_for_break":
            diagnosis = f"Waiting for break ({elapsed_s}s); send_ctrl_break halts."
        elif phase == "busy_command":
            quiet_s = since_out_s if since_out_s is not None else (elapsed_s or 0.0)
            if "[no_debuggee]" in last_line.lower():
                diagnosis = "KD link lost target; consider reset_session."
            elif buf_lines > 0 and quiet_s < 3.0:
                diagnosis = f"Busy streaming ({buf_lines}L, {elapsed_s}s, last {quiet_s}s ago)."
            elif quiet_s >= 15.0:
                diagnosis = f"Quiet {quiet_s}s (likely stalled); call reset_session."
            else:
                diagnosis = f"Busy ({elapsed_s}s, {buf_lines}L)."
        else:
            diagnosis = f"State: {phase}."

        return {
            "session_id": self.session_id,
            "pid": self.pid,
            "phase": phase,
            "is_busy": is_busy,
            "target_running": target_run,
            "queued_break_risk": break_risk,
            "target_memory_modified": mem_modified,
            "last_memory_modify_command": last_mem_cmd,
            "unresponsive_reason": desync_reason if phase == "unresponsive" else None,
            "local_symbol": local_sym,
            "bugcheck_detected": bugcheck_seen,
            "probe_performed": probe_performed,
            "active_command": active_cmd,
            "command_elapsed_seconds": elapsed_s,
            "lines_captured_so_far": buf_lines,
            "bytes_captured_so_far": buf_bytes,
            "seconds_since_last_output": since_out_s,
            "last_output_line": last_line,
            "diagnosis": diagnosis,
        }

    def _deliver_break_signal(self, *, use_pipe_fallback: bool = True) -> List[str]:
        """Deliver break-in across console signal and optional pipe Ctrl-F channel."""
        if not self.process or self.process.poll() is not None:
            raise DebuggerError("Debugger process is not running")

        self._queued_break_risk = True
        channels: List[str] = []
        sig_err: Optional[Exception] = None

        try:
            self.process.send_signal(signal.CTRL_BREAK_EVENT)
            channels.append("CTRL_BREAK_EVENT")
        except Exception as e:
            sig_err = e

        # On kd.exe while target is running (or if console signal failed in a headless
        # service/no-console environment), `<Ctrl-F><Enter>` (`\x06\n`) breaks in via stdin pipe.
        if use_pipe_fallback and self._supports_pipe_ctrl_f_break and (
            self._target_running or sig_err is not None
        ):
            try:
                self._write_raw_stdin("\x06\n")
                channels.append("PIPE_CTRL_F")
            except Exception as e:
                if sig_err is not None:
                    raise DebuggerError(
                        f"Both CTRL_BREAK_EVENT ({sig_err}) and pipe Ctrl-F ({e}) failed"
                    )

        if not channels and sig_err is not None:
            raise DebuggerError(f"Failed to deliver CTRL+BREAK: {sig_err}")
        return channels

    def soft_reset(self, timeout: float = 6.0) -> tuple[bool, List[str], float]:
        """Interrupt any stuck command / running target and resynchronize the debugger prompt.

        Returns ``(resynced_ok, diagnostic_lines, duration_ms)``.
        """
        if self.is_exited:
            return False, ["Debugger process has already exited."], 0.0

        t0 = time.perf_counter()
        self.logger.log_warning("RESET_SOFT", f"Starting soft reset (timeout={timeout}s)")
        self._cancel_requested = True

        # Step 1: Interrupt engine / target and wake any worker thread parked on ready_event.
        try:
            channels = self._deliver_break_signal(use_pipe_fallback=True)
        except Exception as exc:
            self._cancel_requested = False
            dt_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            msg = f"Soft reset failed to deliver break signal: {exc}"
            self.logger.log_error("RESET_FAIL", msg)
            return False, [msg], dt_ms
        self.ready_event.set()

        # Step 2: Acquire _io_lock (wait up to 2.5s for preempted worker thread to unwind).
        if not self._io_lock.acquire(timeout=2.5):
            self._cancel_requested = False
            dt_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            msg = (
                "Soft reset could not reclaim _io_lock within 2.5s (engine thread wedged "
                "inside uninterruptible I/O); escalate to hard reset."
            )
            self.logger.log_error("RESET_FAIL", msg)
            return False, [msg], dt_ms

        try:
            self._cancel_requested = False
            self._op_phase = "resetting"
            self._active_command = "reset_session(soft)"
            self._active_op_started_at = time.time()

            # Drain any leftover lines buffered before our resync marker.
            self._abandon_marker()
            per_try = max(1.5, timeout / 2.0)

            for attempt in range(2):
                try:
                    self._wait_for_prompt(timeout=per_try)
                    drained = self._take_output()
                    self._target_running = False
                    self._desynced = False
                    self._desync_reason = None
                    self._op_phase = "idle_at_prompt"
                    dt_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                    summary = [
                        f"Soft reset succeeded in {dt_ms}ms via {','.join(channels)} "
                        f"(attempt {attempt + 1}/2). Debugger is back at an idle prompt.",
                    ]
                    if drained:
                        summary.append("--- Drained output during reset ---")
                        summary.extend(drained[-30:])
                    self.history.record(
                        kind="control",
                        command="reset_session (soft)",
                        output_lines=summary,
                        status="ok",
                        duration_ms=dt_ms,
                    )
                    self.logger.log_lifecycle("RESET_OK", f"soft reset resynced in {dt_ms}ms")
                    return True, summary, dt_ms
                except DebuggerExitedError as exc:
                    dt_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                    return False, [str(exc)], dt_ms
                except DebuggerError:
                    self._abandon_marker()
                    if attempt == 0:
                        self._deliver_break_signal(use_pipe_fallback=True)

            dt_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            fail_msg = f"Soft reset did not reach a prompt within {timeout}s."
            self.logger.log_warning("RESET_TIMEOUT", fail_msg)
            return False, [fail_msg], dt_ms
        finally:
            self._active_command = None
            self._active_op_started_at = None
            if not self.is_exited and self._op_phase == "resetting":
                self._op_phase = self._phase_after_finally()
            self._io_lock.release()

    # -- Command protocol -------------------------------------------------

    def _next_marker(self) -> str:
        self._marker_seq += 1
        return f"{MARKER_BASE}_{self._marker_nonce}_{self._marker_seq}"

    def _take_output(self) -> List[str]:
        with self.lock:
            result = self.output_lines.copy()
            self.output_lines = []
        return result

    def _snapshot_partial_output(self) -> List[str]:
        with self.lock:
            lines = list(self._reader_buffer or [])

        bounded: List[str] = []
        char_count = 0
        truncated = False
        for line in lines:
            if len(bounded) >= MAX_PARTIAL_OUTPUT_LINES:
                truncated = True
                break
            remaining = MAX_PARTIAL_OUTPUT_CHARS - char_count
            if remaining <= 0:
                truncated = True
                break
            if len(line) + 1 > remaining:
                bounded.append(line[: max(0, remaining - 1)])
                truncated = True
                break
            bounded.append(line)
            char_count += len(line) + 1

        if truncated:
            bounded.append(
                "[partial output truncated; increase timeout_seconds or inspect session history]"
            )
        return bounded

    def _abandon_marker(self) -> bool:
        with self.lock:
            if self._expected_marker is None and self.ready_event.is_set():
                return True
            self._expected_marker = None
            self.output_lines = []
        self.ready_event.clear()
        return False

    def _exclusive(self) -> _ReleaseOnExit:
        if not self._io_lock.acquire(blocking=False):
            status = self.get_execution_status(probe_prompt=False)
            raise DebuggerError(
                f"Session {self.session_id} is currently busy ({status['phase']}): "
                f"{status['diagnosis']} Use get_session_status to monitor progress, "
                f"send_ctrl_break to halt a running target, or reset_session to abort a stuck command."
            )
        return _ReleaseOnExit(self._io_lock)

    def _record_abandoned_log_marker(self, marker: str) -> None:
        if self._log_active:
            self._abandoned_log_markers.append(marker)
            if len(self._abandoned_log_markers) > MAX_ABANDONED_LOG_MARKERS:
                del self._abandoned_log_markers[:-MAX_ABANDONED_LOG_MARKERS]

    def _wait_for_prompt(self, timeout: Optional[float] = None) -> None:
        marker = self._next_marker()
        self.ready_event.clear()
        with self.lock:
            self._expected_marker = marker
        doing = "before reaching a prompt"
        self._raise_if_exited(doing)
        self._write_input(f".echo {marker}\n", doing, "Failed to communicate with debugger")
        self._record_abandoned_log_marker(marker)

        landed = self.ready_event.wait(timeout if timeout is not None else self.timeout)
        self._raise_if_exited(doing)
        if not landed:
            raise DebuggerError("Timed out waiting for debugger prompt")

    @staticmethod
    def _split_segments(command: str) -> List[str]:
        segments, current, in_quotes = [], [], False
        for char in command:
            if char == '"':
                in_quotes = not in_quotes
                current.append(char)
            elif char == ";" and not in_quotes:
                segments.append("".join(current))
                current = []
            else:
                current.append(char)
        segments.append("".join(current))
        return segments

    @classmethod
    def _go_segment_index(cls, command: str) -> Optional[int]:
        for index, segment in enumerate(cls._split_segments(command)):
            segment = cls._THREAD_QUALIFIER.sub("", segment.strip())
            head = segment.split()[:1]
            if head and head[0] in cls._GO_COMMANDS:
                return index
        return None

    def send_command(
        self,
        command: str,
        timeout: Optional[int] = None,
        *,
        history_kind: EntryKind = "command",
        record_history: bool = True,
    ) -> List[str]:
        """Send a command, record it in the 10 MiB history ring buffer, and return captured lines."""
        if not self.process:
            raise DebuggerError("Debugger process is not running")
        if self._debugger_exited:
            raise DebuggerExitedError(
                "Debugger process has exited; this session can no longer be used. "
                "Use reset_session(mode='hard') or close_session and open a new one."
            )

        cmd_timeout = timeout or self.timeout
        t_start = time.perf_counter()
        timings: Dict[str, float] = {}
        seq_hint = f"#{self.history.next_seq:04d}"

        with self._exclusive():
            with self.lock:
                if self.is_live_session and command_modifies_target_memory_or_regs(command):
                    self._target_memory_modified = True
                    self._last_memory_modify_command = command
                self._op_phase = "busy_command"
                self._active_command = command
                self._active_op_started_at = time.time()
                self._last_output_at = None

            self.logger.log_command_start(seq_hint, command)
            try:
                if self.is_live_session:
                    go_at = self._go_segment_index(command)
                    if go_at is not None:
                        lines = self._run_then_resume(command, go_at, cmd_timeout, timings)
                        duration_ms = (time.perf_counter() - t_start) * 1000.0
                        timings["total_ms"] = round(duration_ms, 2)
                        self.last_command_timings_ms = timings
                        status = "running" if self._target_running else "ok"
                        if record_history:
                            entry = self.history.record(
                                kind=history_kind,
                                command=command,
                                output_lines=lines,
                                status=status,
                                duration_ms=duration_ms,
                            )
                            if entry is not None:
                                seq_hint = f"#{entry.seq:04d}"
                        if self._log_active:
                            self.logger.log_output_lines(f"OUT {seq_hint}", lines)
                        self.logger.log_command_done(seq_hint, status, duration_ms, len(lines))
                        return lines

                t_break = time.perf_counter()
                preamble = self._break_in_and_resync() if self._target_running else []
                timings["break_in_resync_ms"] = round((time.perf_counter() - t_break) * 1000.0, 2)
                if preamble and record_history:
                    self.history.record(
                        kind="async_break",
                        command=None,
                        output_lines=preamble,
                        status="ok",
                        duration_ms=timings["break_in_resync_ms"],
                    )

                cmd_output = self._send_marked(command, cmd_timeout, preamble, timings=timings)
                full_lines = preamble + cmd_output
                duration_ms = (time.perf_counter() - t_start) * 1000.0
                timings["total_ms"] = round(duration_ms, 2)
                self.last_command_timings_ms = timings

                if record_history:
                    entry = self.history.record(
                        kind=history_kind,
                        command=command,
                        output_lines=full_lines,
                        status="ok",
                        duration_ms=duration_ms,
                    )
                    if entry is not None:
                        seq_hint = f"#{entry.seq:04d}"

                if self._log_active:
                    self.logger.log_output_lines(f"OUT {seq_hint}", full_lines)
                self.logger.log_command_done(seq_hint, "ok", duration_ms, len(full_lines))
                return full_lines

            except DebuggerError as exc:
                duration_ms = (time.perf_counter() - t_start) * 1000.0
                timings["total_ms"] = round(duration_ms, 2)
                self.last_command_timings_ms = timings
                err_status = "timeout" if "timed out" in str(exc).lower() else "error"
                err_lines = exc.partial_output or [str(exc)]
                if record_history:
                    entry = self.history.record(
                        kind=history_kind,
                        command=command,
                        output_lines=err_lines,
                        status=err_status,
                        duration_ms=duration_ms,
                    )
                    if entry is not None:
                        seq_hint = f"#{entry.seq:04d}"
                self.logger.log_error(
                    f"ERR {seq_hint}",
                    f"status={err_status} duration={duration_ms:.1f}ms error={exc}",
                )
                raise
            finally:
                with self.lock:
                    self._active_command = None
                    self._active_op_started_at = None
                    if not self._debugger_exited and not self._closing:
                        self._op_phase = self._phase_after_finally()

    def _send_marked(
        self,
        command: str,
        cmd_timeout: int,
        preamble: Optional[List[str]] = None,
        *,
        timings: Optional[Dict[str, float]] = None,
    ) -> List[str]:
        marker = self._next_marker()
        self.ready_event.clear()
        with self.lock:
            self.output_lines = []
            self._expected_marker = marker
        doing = f"while running '{command}'"
        self._raise_if_exited(doing)

        t_exec = time.perf_counter()
        self._write_input(f"{command}\n.echo {marker}\n", doing, "Failed to send command")

        landed = self.ready_event.wait(cmd_timeout)
        if timings is not None:
            timings["engine_wait_ms"] = round((time.perf_counter() - t_exec) * 1000.0, 2)

        if self._closing:
            raise DebuggerError("Session was closed while the command was running")
        if self._cancel_requested:
            partial_cancel = self._snapshot_partial_output()
            self._record_abandoned_log_marker(marker)
            self._abandon_marker()
            raise DebuggerError(
                f"Command '{command}' was aborted by reset_session.",
                partial_output=partial_cancel,
            )
        self._raise_if_exited(doing)

        if not landed and not self._marker_landed():
            partial_output = self._snapshot_partial_output()
            self._record_abandoned_log_marker(marker)
            resynced = self._abort_running_command()
            if resynced:
                detail = ""
            elif self.is_live_session:
                detail = " (session may need reset_session or send_ctrl_break)"
            else:
                detail = " (the session lost synchronization and was closed; open a new one)"
                self.shutdown()
            lost = "\nThe target had stopped with:\n" + "\n".join(preamble) if preamble else ""
            partial = (
                "\nPartial output before timeout:\n" + "\n".join(partial_output)
                if partial_output
                else ""
            )
            raise DebuggerError(
                f"Command timed out after {cmd_timeout} seconds: {command}{detail}{lost}{partial}",
                partial_output=partial_output,
            )

        with self.lock:
            self._desynced = False
            self._desync_reason = None
        pipe_output = self._take_output()
        if self._log_active:
            t_ulog = time.perf_counter()
            logged = self._read_log_segment(marker)
            if timings is not None:
                timings["ulog_read_ms"] = round((time.perf_counter() - t_ulog) * 1000.0, 2)
            if logged is not None:
                return clean_debugger_output(logged)
            self._record_abandoned_log_marker(marker)
        return clean_debugger_output(pipe_output)

    # -- Unicode log content channel --------------------------------------

    def _enable_unicode_log(self) -> None:
        if not _acp_is_multibyte() or not self._engine_is_local:
            return
        try:
            fd, path = tempfile.mkstemp(prefix=f"windbg_mcp_{self.session_id}_", suffix=".ulog")
            os.close(fd)
            os.remove(path)
            self._send_marked(f'.logopen /u "{path}"', self.timeout)
            if not os.path.exists(path):
                return
            self._log_path = path
            self._log_offset = 0
            self._log_active = True
            self._send_marked(".echo", self.timeout)
        except Exception:
            self._cleanup_log()

    def _read_log_segment(self, marker: str) -> Optional[List[str]]:
        deadline = time.time() + max(2.0, self.timeout / 10)
        while True:
            try:
                if not self._log_path:
                    return None
                with open(self._log_path, "rb") as handle:
                    handle.seek(self._log_offset)
                    raw = handle.read()
                if len(raw) % 2:
                    raw = raw[:-1]
                text = raw.decode("utf-16-le", errors="replace")
            except OSError:
                return None

            # Skip past the latest abandoned marker (from timeouts, prompt probes, or g)
            # that actually appeared in the log — avoids head-of-line blocking when an
            # earlier aborted marker was dropped by kd/cdb and never echoed to disk.
            if self._abandoned_log_markers:
                latest_idx = -1
                latest_end = -1
                for idx, stale in enumerate(self._abandoned_log_markers):
                    stale_first = text.find(stale)
                    if stale_first == -1:
                        continue
                    stale_second = text.find(stale, stale_first + len(stale))
                    if stale_second == -1:
                        continue
                    stale_nl = text.find("\n", stale_second)
                    stale_end = len(text) if stale_nl == -1 else stale_nl + 1
                    if stale_end > latest_end:
                        latest_end = stale_end
                        latest_idx = idx
                if latest_idx != -1:
                    self._log_offset += len(text[:latest_end].encode("utf-16-le"))
                    text = text[latest_end:]
                    del self._abandoned_log_markers[: latest_idx + 1]

            first = text.find(marker)
            second = text.find(marker, first + len(marker)) if first != -1 else -1
            if first != -1 and second != -1:
                # Any earlier abandoned markers that never showed up before `marker`
                # were discarded by the debugger and can be cleared safely.
                self._abandoned_log_markers.clear()
                line_start = text.rfind("\n", 0, first) + 1
                end_nl = text.find("\n", second)
                end = len(text) if end_nl == -1 else end_nl + 1
                self._log_offset += len(text[:end].encode("utf-16-le"))
                return _extract_log_output(text[:line_start])
            if time.time() >= deadline:
                return None
            time.sleep(0.01)

    def _cleanup_log(self) -> None:
        self._log_active = False
        if not self._log_path:
            return
        for _ in range(20):
            try:
                os.remove(self._log_path)
                break
            except FileNotFoundError:
                break
            except OSError:
                time.sleep(0.05)
        self._log_path = None

    def _marker_landed(self) -> bool:
        with self.lock:
            return self._expected_marker is None and self.ready_event.is_set()

    def _run_then_resume(
        self,
        command: str,
        go_at: int,
        cmd_timeout: int,
        timings: Optional[Dict[str, float]] = None,
    ) -> List[str]:
        segments = self._split_segments(command)
        prefix = ";".join(segments[:go_at]).strip()
        rest = ";".join(segments[go_at:]).strip()

        output: List[str] = []
        if prefix:
            output.extend(self._break_in_and_resync() if self._target_running else [])
            output.extend(self._send_marked(prefix, cmd_timeout, output, timings=timings))
        output.extend(self._resume_target(rest))
        return output

    def _abort_running_command(self) -> bool:
        resynced = False
        self._queued_break_risk = True
        if self.process and self.process.poll() is None:
            try:
                self.process.send_signal(signal.CTRL_BREAK_EVENT)
                resynced = self.ready_event.wait(ABORT_RESYNC_TIMEOUT)
            except Exception:
                resynced = False
        with self.lock:
            self.output_lines = []
            self._expected_marker = None
            self._desynced = not resynced
            self._desync_reason = (
                None
                if resynced
                else f"no prompt marker received within {ABORT_RESYNC_TIMEOUT:.1f}s after CTRL_BREAK abort"
            )
        return resynced

    def _resume_target(self, command: str) -> List[str]:
        pending: List[str] = []
        if self._target_running:
            if self._still_running():
                return [
                    f"Already running ('{command}' not sent); use wait_for_break or send_ctrl_break."
                ]
            self._target_running = False
            pending = self._take_output()
        if self._abandon_marker():
            pending.extend(self._take_output())
        pending = clean_debugger_output(pending)
        self._write_input(f"{command}\n", f"while sending '{command}'", "Failed to send command")
        self._target_running = True

        # When _queued_break_risk is True, verify across a slightly wider confirm window if needed,
        # or keep standard fast 0.5s confirm on interactive `g` (any queued break will be caught by wait_for_break).
        if not self._resume_took_effect():
            self._target_running = False
            return clean_debugger_output(pending + self._take_output())

        return pending + [
            f"Target running ('{command}'); wait_for_break or any command to break."
        ]

    def _resume_took_effect(self, confirm_timeout: float = RESUME_CONFIRM_TIMEOUT) -> bool:
        try:
            self._wait_for_prompt(confirm_timeout)
        except DebuggerExitedError:
            raise
        except DebuggerError:
            took_effect = not self._abandon_marker()
            if took_effect and confirm_timeout >= 2.0:
                # Survived a full tickless-idle window without re-breaking!
                self._queued_break_risk = False
            return took_effect
        return False

    def _break_in_and_resync(self) -> List[str]:
        if not self._still_running():
            self._target_running = False
            return clean_debugger_output(self._take_output())

        self._deliver_break_signal(use_pipe_fallback=True)
        try:
            self._wait_for_prompt(min(10, max(3, self.timeout)))
        except DebuggerExitedError:
            raise
        except DebuggerError:
            if not self._abandon_marker():
                raise DebuggerError(
                    "Target did not stop after CTRL+BREAK and is still running; "
                    "it may be wedged below the debugger's reach."
                ) from None
        self._target_running = False
        return clean_debugger_output(self._take_output())

    def _still_running(self, probe_timeout: float = BREAK_IN_PROBE_TIMEOUT) -> bool:
        try:
            self._wait_for_prompt(probe_timeout)
        except DebuggerExitedError:
            raise
        except DebuggerError:
            return not self._abandon_marker()
        return False

    def wait_for_break(self, timeout: Optional[int] = None) -> List[str]:
        if not self.process or self.process.poll() is not None:
            raise DebuggerError("Debugger process is not running")

        t_start = time.perf_counter()
        with self._exclusive():
            with self.lock:
                self._op_phase = "waiting_for_break"
                self._active_command = "wait_for_break"
                self._active_op_started_at = time.time()
            try:
                self.logger.log_lifecycle(
                    "WAIT_BREAK", f"timeout={timeout or DEFAULT_WAIT_FOR_BREAK_TIMEOUT}s"
                )
                lines = self._wait_for_break_locked(timeout)
                duration_ms = (time.perf_counter() - t_start) * 1000.0
                self.history.record(
                    kind="async_break",
                    command="wait_for_break",
                    output_lines=lines,
                    status="ok",
                    duration_ms=duration_ms,
                )
                self.logger.log_output_lines("BREAK_OUT", lines)
                self.logger.log_lifecycle(
                    "BREAK_HIT", f"duration={duration_ms:.1f}ms lines={len(lines)}"
                )
                return lines
            finally:
                with self.lock:
                    self._active_command = None
                    self._active_op_started_at = None
                    if not self._debugger_exited and not self._closing:
                        self._op_phase = self._phase_after_finally()

    def _wait_for_break_locked(self, timeout: Optional[int]) -> List[str]:
        was_running = self._target_running
        marker = self._next_marker()
        self.ready_event.clear()
        with self.lock:
            self.output_lines = []
            self._expected_marker = marker
        doing = "while waiting for the target to stop"
        self._raise_if_exited(doing)
        self._write_input(f".echo {marker}\n", doing, "Failed to communicate with debugger")

        wait = timeout or DEFAULT_WAIT_FOR_BREAK_TIMEOUT
        landed = self.ready_event.wait(wait)
        if self._closing:
            self._record_abandoned_log_marker(marker)
            self._abandon_marker()
            raise DebuggerError("Session was closed while waiting for the target to stop")
        if self._cancel_requested:
            self._record_abandoned_log_marker(marker)
            self._abandon_marker()
            raise DebuggerError("wait_for_break was cancelled by reset_session")
        self._raise_if_exited(doing)
        if not landed and not self._abandon_marker():
            self._record_abandoned_log_marker(marker)
            raise DebuggerError(
                f"Target did not stop within {wait} seconds and is still running. "
                f"Wait again, or halt it with send_ctrl_break."
            )

        self._target_running = False
        self._desynced = False
        self._desync_reason = None
        pipe_result = self._take_output()
        if self._log_active:
            logged = self._read_log_segment(marker)
            if logged is not None:
                result = logged
            else:
                self._record_abandoned_log_marker(marker)
                result = pipe_result
        else:
            result = pipe_result
        result = clean_debugger_output(result)
        if not was_running and not result:
            return ["Target was already stopped; there was nothing to wait for."]
        return result

    def send_ctrl_break(self) -> List[str]:
        channels = self._deliver_break_signal(use_pipe_fallback=True)
        chan_str = "+".join(channels)
        self.logger.log_lifecycle("CTRL_BREAK", f"Delivered break-in via {chan_str}")
        self.history.record(
            kind="control",
            command="send_ctrl_break",
            output_lines=[f"Delivered break-in signal via {chan_str}."],
            status="ok",
            duration_ms=0.0,
        )
        return channels

    def try_auto_resume_clean(self, *, check_timeout: int = 5) -> tuple[bool, str]:
        """Atomically resume ('g') a halted live target only when it is at prompt, has no
        breakpoints ('bl' empty), and has no recorded debugger memory/register writes.

        Holds ``_io_lock`` across the check and ``g`` so no other agent command or close can
        interleave. Never clears breakpoints or alters memory itself. Returns ``(resumed, reason)``.
        """
        if not self.is_live_session:
            return False, "not a live session"
        if self.is_exited or self._closing:
            return False, "debugger is exited or closing"

        if not self._io_lock.acquire(timeout=1.0):
            return False, "session I/O lock is held by another operation"

        t_start = time.perf_counter()
        try:
            if self._closing or self.is_exited:
                return False, "session is closing or exited"

            with self.lock:
                if getattr(self, "_bugcheck_detected", False):
                    return False, "target is in bugcheck state (auto-resume never resumes a crashed kernel)"
                if getattr(self, "_desynced", False):
                    return False, "session is unresponsive/desynced (call reset_session first)"
                if self._target_memory_modified:
                    return False, (
                        "target memory/registers previously written via debugger command "
                        f"{self._last_memory_modify_command!r}"
                    )
                self._op_phase = "busy_command"
                self._active_command = "auto-resume-on-idle"
                self._active_op_started_at = time.time()

            try:
                with self.lock:
                    expected_running = bool(self._target_running) and not getattr(
                        self, "_desynced", False
                    )
                prompt_responded = not self._still_running(probe_timeout=0.5)
                if not prompt_responded:
                    with self.lock:
                        if expected_running:
                            self._target_running = True
                            return False, "target is already running (no resume needed)"
                        self._desynced = True
                        self._desync_reason = (
                            "auto-resume prompt probe timed out while target was expected to be halted"
                        )
                        self._target_running = False
                        return (
                            False,
                            "debugger prompt unresponsive (marked unresponsive; call reset_session)",
                        )
                with self.lock:
                    self._desynced = False
                    self._desync_reason = None
                    self._target_running = False

                bl_lines = self._send_marked("bl", max(2, int(check_timeout)), [])
                if breakpoint_list_has_entries(bl_lines):
                    bp_preview = next(
                        (
                            cleaned
                            for cleaned in (
                                _PROMPT_PREFIX_RE.sub("", ln).strip() for ln in bl_lines
                            )
                            if cleaned and cleaned.lower() != "bl"
                        ),
                        "",
                    )
                    return False, f"breakpoints still present (bl: {bp_preview[:120]!r})"

                with self.lock:
                    if self._target_memory_modified:
                        return False, (
                            "target memory/registers written during idle check "
                            f"({self._last_memory_modify_command!r})"
                        )

                resumed_lines = self._resume_target("g")
                duration_ms = (time.perf_counter() - t_start) * 1000.0
                if not self._target_running:
                    self.history.record(
                        kind="control",
                        command="auto-resume-on-idle: g",
                        output_lines=resumed_lines
                        or ["Target did not stay running after 'g'."],
                        status="error",
                        duration_ms=duration_ms,
                    )
                    self.logger.log_lifecycle(
                        "AUTO_RESUME_FAIL",
                        f"Idle checks passed but 'g' did not keep target running ({duration_ms:.1f}ms)",
                    )
                    return False, "issued 'g' but target did not stay running (may have re-broken)"

                self.history.record(
                    kind="control",
                    command="auto-resume-on-idle: g",
                    output_lines=[
                        *resumed_lines,
                        "Auto-resumed by --auto-resume-on-idle: idle timeout reached, 'bl' empty, no memory writes recorded.",
                    ],
                    status="running",
                    duration_ms=duration_ms,
                )
                self.logger.log_lifecycle(
                    "AUTO_RESUME",
                    f"Resumed target with 'g' after idle timeout (bl empty, no memory writes, {duration_ms:.1f}ms)",
                )
                return True, f"Resumed target with 'g' ({duration_ms:.1f}ms)"
            except DebuggerError as exc:
                duration_ms = (time.perf_counter() - t_start) * 1000.0
                self.logger.log_warning(
                    "AUTO_RESUME_ERR",
                    f"Auto-resume aborted with debugger error ({duration_ms:.1f}ms): {exc}",
                )
                return False, f"debugger error during auto-resume check: {exc}"
        finally:
            with self.lock:
                self._active_command = None
                self._active_op_started_at = None
                if not self._debugger_exited and not self._closing:
                    self._op_phase = self._phase_after_finally()
            self._io_lock.release()

    # -- Teardown ---------------------------------------------------------

    def _write_raw_stdin(self, data: str) -> None:
        with self._stdin_lock:
            if self.process and self.process.stdin and self.process.poll() is None:
                self.process.stdin.write(data)
                self.process.stdin.flush()

    def _release_target(self) -> None:
        """Release target cleanly before process exit (overridden by KDSession)."""
        if self.is_live_session:
            resume = self._found_running if self.resume_on_close is None else self.resume_on_close
            if resume and getattr(self, "_bugcheck_detected", False):
                self._release_bugcheck_target()
                return
            if resume and not self._target_running:
                self._write_raw_stdin("g\n")
                time.sleep(REMOTE_RESUME_SETTLE)
            self._write_raw_stdin("\x02")
        else:
            self._write_raw_stdin("q\n")

    def _release_bugcheck_target(self, *, window_s: float = BUGCHECK_RESUME_WINDOW_S) -> None:
        """Resume a bugchecked target with 'g' WITHOUT sending Ctrl-B (\x02) or marker probes.

        Sending \x02 or .echo probes right after 'g' on a bugchecked kernel breaks it back into
        KiBugCheck / IoWriteCrashDump and leaves it frozen once kd exits. Instead, send 'g' once
        and give the target an uninterrupted window to enter crash-dump write / reboot; return
        immediately if kd exits early because KDNET dropped during reboot.
        """
        self.logger.log_lifecycle(
            "BUGCHECK_RELEASE",
            f"Bugcheck state detected: sending 'g' without \\x02 and allowing up to {window_s:.1f}s for dump/reboot",
        )
        self._abandon_marker()
        self._write_raw_stdin("g\n")
        self._target_running = True
        deadline = time.perf_counter() + max(0.05, window_s)
        while True:
            remaining = deadline - time.perf_counter()
            if remaining <= 0:
                break
            if self.process is None or self.process.poll() is not None:
                self.logger.log_lifecycle(
                    "BUGCHECK_RELEASE_DONE",
                    "kd.exe exited early during release window (target left debugger / rebooted)",
                )
                return
            time.sleep(min(0.25, remaining))
        self.logger.log_lifecycle(
            "BUGCHECK_RELEASE_WINDOW_DONE",
            f"Completed uninterrupted {window_s:.1f}s window after 'g' on bugchecked target",
        )
        self._skip_graceful_wait = True

    def force_kill_only(self) -> None:
        """Hard-kill wedged debugger subprocess immediately without waiting on stdin release
        (used by ``reset_session(mode='hard')`` before re-attaching a fresh engine)."""
        self._closing = True
        self._cancel_requested = True
        self.ready_event.set()
        try:
            if self.process and self.process.poll() is None:
                self._terminate_process()
        finally:
            self.process = None
            self._cleanup_log()

    def shutdown(self) -> None:
        """Preemptively wake any blocked command, release target safely, and terminate."""
        if self._closing and self.process is None:
            return

        t_close_start = time.perf_counter()
        self._closing = True
        self._op_phase = "closing"
        self.ready_event.set()

        t_drain = time.perf_counter()
        acquired_io = self._io_lock.acquire(timeout=0.25)
        if not acquired_io and self.process and self.process.poll() is None:
            try:
                self.logger.log_warning(
                    "PREEMPT_IO",
                    "Session busy during shutdown; sending CTRL+BREAK to interrupt stuck command",
                )
                self._queued_break_risk = True
                self.process.send_signal(signal.CTRL_BREAK_EVENT)
            except Exception:
                pass
            acquired_io = self._io_lock.acquire(timeout=1.5)
        self.close_timings_ms["lock_drain_ms"] = round((time.perf_counter() - t_drain) * 1000.0, 2)

        try:
            if self.process and self.process.poll() is None:
                t_rel = time.perf_counter()
                try:
                    self._release_target()
                except Exception as e:
                    self.logger.log_warning("RELEASE_ERR", f"Error releasing target: {e}")
                self.close_timings_ms["release_target_ms"] = round(
                    (time.perf_counter() - t_rel) * 1000.0, 2
                )

                if not getattr(self, "_skip_graceful_wait", False):
                    t_wait = time.perf_counter()
                    try:
                        self.process.wait(timeout=1.5)
                    except Exception:
                        pass
                    self.close_timings_ms["graceful_wait_ms"] = round(
                        (time.perf_counter() - t_wait) * 1000.0, 2
                    )
                else:
                    self.close_timings_ms["graceful_wait_ms"] = 0.0

                if self.process.poll() is None:
                    t_kill = time.perf_counter()
                    self._terminate_process()
                    self.close_timings_ms["taskkill_ms"] = round(
                        (time.perf_counter() - t_kill) * 1000.0, 2
                    )
        finally:
            if acquired_io:
                try:
                    self._io_lock.release()
                except RuntimeError:
                    pass
            self.process = None
            self._op_phase = "exited"
            self._cleanup_log()
            self.close_timings_ms["total_close_ms"] = round(
                (time.perf_counter() - t_close_start) * 1000.0, 2
            )
            self.logger.log_lifecycle("CLOSED", f"timings={self.close_timings_ms}")

    def _terminate_process(self) -> None:
        if not self.process:
            return
        if os.name == "nt":
            try:
                subprocess.run(
                    ["taskkill", "/F", "/T", "/PID", str(self.process.pid)],
                    capture_output=True,
                    timeout=TERMINATE_TIMEOUT,
                )
            except subprocess.TimeoutExpired:
                pass
        else:
            self.process.terminate()
        try:
            self.process.wait(timeout=2)
        except Exception:
            pass

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.shutdown()
