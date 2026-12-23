"""Session registry, activity tracking, 5-minute idle preemption, status telemetry, and tiered reset.

Key guarantees:
1. Tracks ``last_request_at`` per session and ``owner_client_id`` per MCP client.
2. Enforces 5-minute idle preemption via explicit ``close_session(old_id)`` -> ``open_*()``
   to prevent old and new agents from competing over the same ``session_id``.
3. Supports ``get_status`` (fine-grained busy vs idle progress inspection) and
   ``reset_session`` (``soft`` prompt interrupt/resync and ``hard`` in-place engine
   respawn preserving the 10 MiB history buffer).
4. Immediately frees the 10 MiB in-memory history buffer on ``close_session``.
5. Optional ``--auto-resume-on-idle`` watchdog: resumes idle-halted live targets with ``g``
   only when ``bl`` shows zero breakpoints and no debugger memory/register writes were recorded.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import logging
import os
import re
import secrets
import threading
import time
from typing import Dict, List, Literal, Optional

from .debug_session import DebuggerSession
from .history_buffer import DEFAULT_HISTORY_MAX_BYTES, SessionHistoryBuffer
from .session_logger import SessionLogger, server_log

SessionKind = Literal["cdb", "kd"]
SessionMode = Literal["dump", "remote", "kernel"]
SessionState = Literal["active", "exited", "closing"]
ResetMode = Literal["auto", "soft", "hard"]

_NET_PORT_RE = re.compile(r"(?:^|,)port\s*=\s*(\d+)", re.IGNORECASE)


def normalize_target_key(kind: SessionKind, mode: SessionMode, target: str) -> str:
    """Build a canonical target identity key to detect conflicting opens on the same target."""
    raw = target.strip()
    if mode == "dump":
        return f"dump:{os.path.normcase(os.path.abspath(raw))}"

    lower = raw.lower()
    if mode == "kernel":
        if lower.startswith("net:"):
            m = _NET_PORT_RE.search(lower[4:])
            if m:
                return f"kd:net:port={m.group(1)}"
        return f"kd:{re.sub(r'\\s+', '', lower)}"

    return f"remote:{re.sub(r'\\s+', '', lower)}"


class SessionRegistryError(Exception):
    """Base error for session lookup, ownership, or preemption conflicts."""


class SessionNotFoundError(SessionRegistryError):
    """Unknown or already-closed session_id."""


class SessionAccessError(SessionRegistryError):
    """Active session owned by another client or preemption rule violation."""


class SessionConflictError(SessionRegistryError):
    """Target already occupied by an active or idle-preemptable session."""


@dataclass
class ManagedSession:
    """Full runtime record for one managed debugger session."""

    session_id: str
    kind: SessionKind
    mode: SessionMode
    target: str
    target_key: str
    label: str
    debugger: DebuggerSession
    history: SessionHistoryBuffer
    logger: SessionLogger
    owner_client_id: Optional[str] = None
    created_at: float = field(default_factory=time.time)
    last_request_at: float = field(default_factory=time.time)
    state: SessionState = "active"

    def touch(self, now: Optional[float] = None) -> None:
        self.last_request_at = now if now is not None else time.time()

    def idle_seconds(self, now: Optional[float] = None) -> float:
        ref = now if now is not None else time.time()
        return max(0.0, ref - self.last_request_at)

    @property
    def runtime_state_label(self) -> str:
        if self.state == "exited" or self.debugger.is_exited:
            return "exited"
        if self.state == "closing":
            return "closing"
        exec_fn = getattr(self.debugger, "get_execution_status", None)
        if callable(exec_fn):
            return exec_fn(probe_prompt=False).get("phase", "idle_at_prompt")
        if self.debugger.target_running:
            return "target_running"
        return "idle_at_prompt"

    def snapshot(self, idle_timeout: int, now: Optional[float] = None) -> dict:
        ts_now = now if now is not None else time.time()
        idle = self.idle_seconds(ts_now)
        is_exited = self.state == "exited" or self.debugger.is_exited
        preemptable = is_exited or (idle >= idle_timeout)
        hist = self.history.stats()
        exec_fn = getattr(self.debugger, "get_execution_status", None)
        exec_info = exec_fn(probe_prompt=False) if callable(exec_fn) else {}
        return {
            "session_id": self.session_id,
            "kind": self.kind,
            "mode": self.mode,
            "target": self.target,
            "target_key": self.target_key,
            "label": self.label,
            "pid": self.debugger.pid,
            "state": "exited" if is_exited else self.runtime_state_label,
            "is_busy": exec_info.get("is_busy", False),
            "active_command": exec_info.get("active_command"),
            "target_memory_modified": exec_info.get("target_memory_modified", False),
            "local_symbol": exec_info.get("local_symbol", False),
            "bugcheck_detected": exec_info.get("bugcheck_detected", False),
            "command_elapsed_seconds": exec_info.get("command_elapsed_seconds"),
            "diagnosis": exec_info.get("diagnosis", ""),
            "created_at": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(self.created_at)),
            "last_request_at": time.strftime(
                "%Y-%m-%d %H:%M:%S", time.localtime(self.last_request_at)
            ),
            "idle_seconds": round(idle, 1),
            "preempt_timeout_seconds": idle_timeout,
            "preemptable": preemptable,
            "history_entries": hist["retained_entries"],
            "history_used_bytes": hist["used_bytes"],
            "history_max_bytes": hist["max_bytes"],
            "log_path": self.logger.log_path,
        }


class SessionManager:
    """Central thread-safe manager for all CDB/KD sessions."""

    def __init__(
        self,
        *,
        session_idle_timeout: int = 300,
        history_max_bytes: int = DEFAULT_HISTORY_MAX_BYTES,
        log_dir: Optional[str] = None,
        verbose: bool = False,
        auto_resume_on_idle: bool = False,
        auto_resume_check_interval: Optional[float] = None,
    ) -> None:
        if session_idle_timeout < 1:
            raise ValueError("session_idle_timeout must be >= 1 second")
        self.session_idle_timeout = session_idle_timeout
        self.history_max_bytes = history_max_bytes
        self.log_dir = log_dir
        self.verbose = verbose
        self.auto_resume_on_idle = auto_resume_on_idle
        self._auto_resume_interval = (
            float(auto_resume_check_interval)
            if auto_resume_check_interval and auto_resume_check_interval > 0
            else max(1.0, min(30.0, session_idle_timeout / 5.0))
        )

        self._sessions: Dict[str, ManagedSession] = {}
        self._target_index: Dict[str, str] = {}
        self._pending_session_ids: set[str] = set()
        self._pending_targets: set[str] = set()
        self._lock = threading.Lock()
        self._auto_resume_checked_anchor: Dict[str, float] = {}
        self._auto_resume_stop = threading.Event()
        self._auto_resume_thread: Optional[threading.Thread] = None
        self.sympath: Optional[str] = None

        if self.auto_resume_on_idle:
            self._auto_resume_thread = threading.Thread(
                target=self._auto_resume_loop,
                name="windbg-mcp-auto-resume",
                daemon=True,
            )
            self._auto_resume_thread.start()

    _SESSION_ID_ALPHABET = "abcdefghijklmnopqrstuvwxyz0123456789"

    def new_session_id(self, kind: SessionKind) -> str:
        """Mint a compact 4-char session ID prefixed by kind ('k' for kd, 'c' for cdb, e.g. 'ka0a').

        Avoids collisions with active sessions, in-flight opens, and existing disk log files
        in ``log_dir`` so new sessions never silently append onto historical log files.
        """
        prefix = "k" if kind == "kd" else "c"
        with self._lock:
            for attempt in range(256):
                sid = prefix + "".join(
                    secrets.choice(self._SESSION_ID_ALPHABET) for _ in range(3)
                )
                if sid in self._sessions or sid in self._pending_session_ids:
                    continue
                if attempt < 200 and self.log_dir:
                    log_path = os.path.join(self.log_dir, f"{sid}.log")
                    if os.path.exists(log_path) or os.path.exists(f"{log_path}.1"):
                        continue
                self._pending_session_ids.add(sid)
                return sid
            # Unreachable in practice (46,656 IDs per kind); fallback checks active/pending only.
            while True:
                sid = prefix + "".join(
                    secrets.choice(self._SESSION_ID_ALPHABET) for _ in range(3)
                )
                if sid not in self._sessions and sid not in self._pending_session_ids:
                    self._pending_session_ids.add(sid)
                    return sid

    def release_pending_session_id(self, session_id: str) -> None:
        """Release a minted session ID if opening the debugger failed before register()."""
        with self._lock:
            self._pending_session_ids.discard(session_id)

    def release_pending_target(self, target_key: str) -> None:
        """Release a reserved target key if opening the debugger failed before register()."""
        with self._lock:
            self._pending_targets.discard(target_key)

    def prepare_session_resources(
        self, session_id: str
    ) -> tuple[SessionLogger, SessionHistoryBuffer]:
        logger = SessionLogger(session_id, log_dir=self.log_dir, verbose=self.verbose)
        history = SessionHistoryBuffer(max_bytes=self.history_max_bytes)
        return logger, history

    def check_target_conflict(
        self,
        kind: SessionKind,
        mode: SessionMode,
        target: str,
        *,
        now: Optional[float] = None,
        reserve: bool = False,
    ) -> str:
        target_key = normalize_target_key(kind, mode, target)
        ts_now = now if now is not None else time.time()

        with self._lock:
            if target_key in self._pending_targets:
                raise SessionConflictError(
                    f"Target {target!r} is currently being opened by another request; "
                    f"wait for the in-flight open to complete or check list_sessions."
                )
            existing_id = self._target_index.get(target_key)
            existing = self._sessions.get(existing_id) if existing_id else None
            if existing is None:
                if existing_id:
                    self._target_index.pop(target_key, None)
                if reserve:
                    self._pending_targets.add(target_key)
                return target_key

            idle = existing.idle_seconds(ts_now)
            is_exited = existing.state == "exited" or existing.debugger.is_exited

        if is_exited:
            raise SessionConflictError(
                f"Target {target!r} has an exited session {existing.session_id!r}. "
                f"Please call close_session(session_id={existing.session_id!r}) first to clean it up, "
                f"then call open again to start a fresh session."
            )

        if idle < self.session_idle_timeout:
            remaining = round(self.session_idle_timeout - idle, 1)
            raise SessionConflictError(
                f"Target {target!r} is currently in active use by session {existing.session_id!r} "
                f"(last request {idle:.1f}s ago; preemption timeout is {self.session_idle_timeout}s, "
                f"{remaining}s remaining). Preemption is not allowed while the session is active."
            )

        raise SessionConflictError(
            f"Target {target!r} is occupied by idle session {existing.session_id!r} "
            f"(no requests for {idle:.1f}s >= {self.session_idle_timeout}s idle timeout; preemption allowed). "
            f"To avoid competing with the old agent, call close_session(session_id={existing.session_id!r}) "
            f"first, then call open again to create a new session."
        )

    def register(
        self,
        *,
        session_id: str,
        kind: SessionKind,
        mode: SessionMode,
        target: str,
        label: str,
        debugger: DebuggerSession,
        history: SessionHistoryBuffer,
        logger: SessionLogger,
        owner_client_id: Optional[str] = None,
        now: Optional[float] = None,
    ) -> ManagedSession:
        ts_now = now if now is not None else time.time()
        target_key = normalize_target_key(kind, mode, target)

        with self._lock:
            self._pending_session_ids.discard(session_id)
            self._pending_targets.discard(target_key)
            if session_id in self._sessions:
                raise SessionConflictError(
                    f"session_id {session_id!r} is already active (ID collision)."
                )
            existing_id = self._target_index.get(target_key)
            if existing_id and existing_id in self._sessions:
                raise SessionConflictError(
                    f"Target {target!r} was concurrently claimed by session {existing_id!r}."
                )
            managed = ManagedSession(
                session_id=session_id,
                kind=kind,
                mode=mode,
                target=target,
                target_key=target_key,
                label=label,
                debugger=debugger,
                history=history,
                logger=logger,
                owner_client_id=owner_client_id,
                created_at=ts_now,
                last_request_at=ts_now,
            )
            self._sessions[session_id] = managed
            self._target_index[target_key] = session_id

        server_log(
            logging.INFO,
            "REGISTER",
            f"kind={kind} mode={mode} target={target!r} owner={owner_client_id or 'local'}",
            session_id=session_id,
        )
        return managed

    def mark_exited(self, session_id: str) -> None:
        """Callback fired by ``DebuggerSession`` reader thread when the subprocess exits."""
        with self._lock:
            record = self._sessions.get(session_id)
            if record is not None and record.state == "active":
                record.state = "exited"

    def list_sessions(self, *, now: Optional[float] = None) -> List[dict]:
        ts_now = now if now is not None else time.time()
        with self._lock:
            records = list(self._sessions.values())
        return [rec.snapshot(self.session_idle_timeout, ts_now) for rec in records]

    def get_for_command(
        self,
        session_id: str,
        *,
        caller_client_id: Optional[str] = None,
        require_live: bool = False,
        action_desc: str = "run commands on",
        now: Optional[float] = None,
    ) -> ManagedSession:
        ts_now = now if now is not None else time.time()
        with self._lock:
            record = self._sessions.get(session_id)
            if record is None:
                raise SessionNotFoundError(
                    f"Unknown or closed session_id {session_id!r}. "
                    f"Use list_sessions to check existing sessions or open_* to start a new session."
                )

            idle = record.idle_seconds(ts_now)
            if (
                record.owner_client_id
                and caller_client_id
                and record.owner_client_id != caller_client_id
            ):
                if idle >= self.session_idle_timeout or record.state == "exited":
                    raise SessionAccessError(
                        f"Session {session_id!r} belongs to a previous agent (idle {idle:.1f}s >= "
                        f"{self.session_idle_timeout}s). Do not reuse it directly: call "
                        f"close_session(session_id={session_id!r}) first, then open a new session."
                    )
                raise SessionAccessError(
                    f"Session {session_id!r} is actively owned by another agent "
                    f"(last request {idle:.1f}s ago < {self.session_idle_timeout}s timeout)."
                )

            if require_live and not record.debugger.is_live_session:
                raise SessionAccessError(
                    f"Session {session_id!r} is a static crash dump session; cannot {action_desc} it."
                )

            record.touch(ts_now)
            return record

    def get_for_inspection(
        self,
        session_id: str,
        *,
        caller_client_id: Optional[str] = None,
        now: Optional[float] = None,
    ) -> ManagedSession:
        ts_now = now if now is not None else time.time()
        with self._lock:
            record = self._sessions.get(session_id)
            if record is None:
                raise SessionNotFoundError(
                    f"Session {session_id!r} is not active in memory (if it was closed, its 10 MiB "
                    f"memory buffer was freed; use read_session_log to inspect its disk log)."
                )
            if not record.owner_client_id or not caller_client_id or (
                record.owner_client_id == caller_client_id
            ):
                record.touch(ts_now)
            return record

    def reset_session(
        self,
        session_id: str,
        *,
        caller_client_id: Optional[str] = None,
        mode: ResetMode = "auto",
        timeout_seconds: int = 6,
    ) -> str:
        """Recover a busy, stalled, or exited session via soft interrupt/resync or hard respawn."""
        managed = self.get_for_command(
            session_id,
            caller_client_id=caller_client_id,
            require_live=False,
            action_desc="reset",
        )
        old_dbg = managed.debugger

        # 1. Try soft reset first when mode is 'soft' or 'auto' (and process hasn't exited)
        soft_lines: List[str] = []
        if mode in ("soft", "auto") and not old_dbg.is_exited:
            soft_fn = getattr(old_dbg, "soft_reset", None)
            if callable(soft_fn):
                ok, lines, _dt = soft_fn(timeout=float(max(2, timeout_seconds)))
                if ok:
                    managed.state = "active"
                    managed.touch()
                    return "\n".join(lines)
                soft_lines = lines
                if mode == "soft":
                    raise SessionRegistryError(
                        f"Soft reset of {session_id} did not reach an idle prompt: "
                        + " ".join(soft_lines)
                        + " Try reset_session with mode='hard' to respawn the debugger engine."
                    )

        if mode == "soft" and old_dbg.is_exited:
            raise SessionRegistryError(
                f"Debugger process for {session_id} has already exited; use mode='hard' or 'auto' to respawn it."
            )

        # 2. Hard reset: kill wedged subprocess and respawn fresh engine in-place (preserving 10 MiB history!)
        respawn_fn = getattr(old_dbg, "respawn", None)
        if not callable(respawn_fn):
            raise SessionRegistryError(f"Hard reset is not supported by {type(old_dbg).__name__}")

        t_hard = time.perf_counter()
        managed.logger.log_warning(
            "RESET_HARD",
            f"Hard-restarting debugger subprocess for {session_id} (old pid={old_dbg.pid})",
        )
        # Prevent old reader thread's EOF callback from marking the freshly respawned session as exited
        old_bugcheck = bool(getattr(old_dbg, "_bugcheck_detected", False))
        old_dbg._on_exit_callback = None
        old_dbg.force_kill_only()

        new_dbg = respawn_fn()
        if hasattr(new_dbg, "lock"):
            with new_dbg.lock:
                if old_bugcheck:
                    new_dbg._bugcheck_detected = True
        if hasattr(new_dbg, "_target_memory_modified") and hasattr(new_dbg, "lock"):
            # Hard-killing kd/cdb can leave software-breakpoint 0xCC bytes in target memory
            # that a fresh engine's `bl` cannot see; conservatively block auto-resume on it.
            with new_dbg.lock:
                new_dbg._target_memory_modified = True
                new_dbg._last_memory_modify_command = (
                    "reset_session(mode='hard') (possible orphaned breakpoint bytes in target)"
                )
        with self._lock:
            managed.debugger = new_dbg
            managed.state = "active"
            managed.touch()

        dt_ms = round((time.perf_counter() - t_hard) * 1000.0, 2)
        summary = [
            f"Hard reset completed in {dt_ms}ms: terminated old process (pid={old_dbg.pid}) "
            f"and attached fresh {managed.kind}.exe (pid={new_dbg.pid}) to {managed.target!r}.",
            "In-memory 10 MiB history buffer and session_id were preserved. "
            "(Note: transient breakpoints or unloaded symbols from the killed process must be re-applied.)",
        ]
        if soft_lines:
            summary.insert(0, f"Soft reset escalated to hard reset ({' '.join(soft_lines)})")

        managed.history.record(
            kind="control",
            command=f"reset_session ({mode}->hard)",
            output_lines=summary,
            status="ok",
            duration_ms=dt_ms,
        )
        managed.logger.log_lifecycle("RESET_HARD_OK", f"new_pid={new_dbg.pid} duration={dt_ms}ms")
        return "\n".join(summary)

    def close_session(
        self,
        session_id: str,
        *,
        caller_client_id: Optional[str] = None,
        resume: Optional[bool] = None,
        is_rollback: bool = False,
        now: Optional[float] = None,
    ) -> ManagedSession:
        ts_now = now if now is not None else time.time()
        with self._lock:
            record = self._sessions.get(session_id)
            if record is None:
                raise SessionNotFoundError(f"No active session found for session_id {session_id!r}.")

            idle = record.idle_seconds(ts_now)
            is_exited = record.state == "exited" or record.debugger.is_exited
            different_owner = bool(
                record.owner_client_id
                and caller_client_id
                and record.owner_client_id != caller_client_id
            )

            if not is_rollback and different_owner and not is_exited and idle < self.session_idle_timeout:
                remaining = round(self.session_idle_timeout - idle, 1)
                raise SessionAccessError(
                    f"Cannot close session {session_id!r}: it is actively used by another agent "
                    f"(last request {idle:.1f}s ago < {self.session_idle_timeout}s timeout; "
                    f"wait {remaining}s before preempting)."
                )

            record.state = "closing"
            self._sessions.pop(session_id, None)
            self._auto_resume_checked_anchor.pop(session_id, None)
            if self._target_index.get(record.target_key) == session_id:
                self._target_index.pop(record.target_key, None)

        preempted = different_owner or (not is_rollback and idle >= self.session_idle_timeout)
        reason = "rollback" if is_rollback else ("preempt-close" if preempted else "normal-close")
        record.logger.log_lifecycle(
            "CLOSING", f"reason={reason} idle={idle:.1f}s resume={resume}"
        )

        try:
            if resume is not None:
                record.debugger.resume_on_close = resume
            record.debugger.shutdown()
        finally:
            freed_bytes = record.history.used_bytes
            record.history.clear()
            record.logger.log_lifecycle(
                "BUF_FREE", f"Released in-memory history buffer ({freed_bytes} bytes)"
            )
            record.logger.close()

        return record

    # -- Idle auto-resume watchdog ----------------------------------------------

    def _auto_resume_loop(self) -> None:
        while not self._auto_resume_stop.wait(self._auto_resume_interval):
            try:
                self.auto_resume_idle_sessions()
            except Exception as exc:
                server_log(
                    logging.WARNING,
                    "AUTO_RESUME_ERR",
                    f"Idle auto-resume watchdog pass failed: {exc}",
                )

    def auto_resume_idle_sessions(self, *, now: Optional[float] = None) -> List[dict]:
        """Run one idle auto-resume check pass over eligible sessions.

        Each idle period (anchored by ``last_request_at``) is evaluated at most once per
        session, so a session skipped due to breakpoints or dirty memory is not repeatedly
        poked until an agent makes a new request. Never calls ``managed.touch()``, so
        auto-resume never extends the preemption idle timer or blocks later ``close_session``.
        """
        if not self.auto_resume_on_idle:
            return []

        ts_now = now if now is not None else time.time()
        with self._lock:
            candidates = [
                rec
                for rec in self._sessions.values()
                if rec.state == "active"
                and not rec.debugger.is_exited
                and rec.debugger.is_live_session
                and rec.idle_seconds(ts_now) >= self.session_idle_timeout
            ]

        results: List[dict] = []
        for record in candidates:
            with self._lock:
                if (
                    self._sessions.get(record.session_id) is not record
                    or record.state != "active"
                ):
                    continue
                anchor = record.last_request_at
                if self._auto_resume_checked_anchor.get(record.session_id) == anchor:
                    continue

            # Do not treat an actively executing command or wait_for_break as idle.
            phase = record.runtime_state_label
            if phase in ("busy_command", "waiting_for_break", "resetting", "initializing"):
                continue

            idle = record.idle_seconds(ts_now)
            try:
                ok, reason = record.debugger.try_auto_resume_clean()
            except Exception as exc:
                ok, reason = False, f"unexpected error: {exc}"

            # Only commit the throttle anchor when the check actually ran (NOT on transient
            # I/O lock contention), and only if no new agent request arrived in the meantime.
            transient_lock_busy = (not ok) and ("lock is held" in reason.lower())
            if not transient_lock_busy:
                with self._lock:
                    if (
                        self._sessions.get(record.session_id) is record
                        and record.last_request_at == anchor
                    ):
                        self._auto_resume_checked_anchor[record.session_id] = anchor

            if not ok:
                record.logger.log_lifecycle(
                    "AUTO_RESUME_SKIP",
                    f"idle={idle:.1f}s >= {self.session_idle_timeout}s: {reason}",
                )
            server_log(
                logging.INFO if ok else logging.DEBUG,
                "AUTO_RESUME" if ok else "AUTO_RESUME_SKIP",
                f"idle={idle:.1f}s: {reason}",
                session_id=record.session_id,
            )
            results.append(
                {
                    "session_id": record.session_id,
                    "resumed": ok,
                    "reason": reason,
                    "idle_seconds": round(idle, 1),
                }
            )
        return results

    def shutdown_all(self) -> None:
        self._auto_resume_stop.set()
        t = self._auto_resume_thread
        if t is not None and t.is_alive() and t is not threading.current_thread():
            t.join(timeout=2.0)

        with self._lock:
            ids = list(self._sessions.keys())
        for sid in ids:
            try:
                self.close_session(sid, is_rollback=True)
            except Exception:
                pass
        with self._lock:
            self._auto_resume_checked_anchor.clear()
            self._pending_session_ids.clear()
            self._pending_targets.clear()
