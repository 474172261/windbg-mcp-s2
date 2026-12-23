"""Session-ID-scoped structured logging for console (stderr) and rotating disk logs.

Ensures every debugger event, command, output line, and timing record carries its
exact ``session_id`` so multi-session traffic is strictly differentiated both in
live server output and in per-session log files.
"""

from __future__ import annotations

from collections import deque
import logging
from logging.handlers import RotatingFileHandler
import os
import re
import sys
import threading
import time
from typing import Deque, List, Optional

# Strict 4-char kind-prefixed session IDs ('k' for KD, 'c' for CDB, e.g. 'ka0a', 'c3m9').
SESSION_ID_PATTERN = re.compile(r"^[kc][a-z0-9]{3}$")

_DISK_LOG_LINE_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2} (?P<hms>\d{2}:\d{2}:\d{2}\.\d{3})) "
    r"\[(?P<sid>[^\]]+)\] \[(?P<tag>[^\]]*)\] (?P<body>.*)$"
)


def compact_log_line(ln: str, *, include_ts: bool = False) -> str:
    """Convert an on-disk structured log line into its compact token-saving form."""
    m = _DISK_LOG_LINE_RE.match(ln)
    if not m:
        return ln
    tag = m.group("tag").strip()
    body = m.group("body")
    prefix = f"{m.group('hms')} " if include_ts else ""
    if tag in ("STREAM", "PIPE", "BREAK_OUT") or tag.startswith("OUT"):
        if body.startswith("<< "):
            body = body[3:]
        return prefix + body
    if body.startswith(">> "):
        body = body[3:]
    return f"{prefix}{tag} {body}" if body else f"{prefix}{tag}"

# Per-session rotating file cap: 10 MiB x 2 files (active + 1 backup).
SESSION_FILE_MAX_BYTES = 10 * 1024 * 1024
SESSION_FILE_BACKUP_COUNT = 1
MAX_LOG_LINE_CHARS = 16384


def configure_server_logging(verbose: bool = False) -> None:
    """Configure root/server stderr logging."""
    root = logging.getLogger("windbg_mcp")
    root.setLevel(logging.DEBUG if verbose else logging.INFO)
    root.propagate = False

    if not any(getattr(h, "_windbg_mcp_console", False) for h in root.handlers):
        handler = logging.StreamHandler(sys.stderr)
        handler._windbg_mcp_console = True  # type: ignore[attr-defined]
        handler.setLevel(logging.DEBUG if verbose else logging.INFO)
        formatter = logging.Formatter(
            fmt="%(asctime)s.%(msecs)03d [%(levelname)-5s] %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S",
        )
        handler.setFormatter(formatter)
        root.addHandler(handler)
    else:
        for h in root.handlers:
            if getattr(h, "_windbg_mcp_console", False):
                h.setLevel(logging.DEBUG if verbose else logging.INFO)


def server_log(level: int, tag: str, message: str, session_id: str = "server") -> None:
    """Emit a server-wide log line tagged with [session_id] and [tag]."""
    logging.getLogger("windbg_mcp").log(
        level, "[%s] [%-10s] %s", session_id, tag, message
    )


class SessionLogger:
    """Dedicated logger for one debugger session, tagging every line with ``session_id``."""

    def __init__(
        self,
        session_id: str,
        *,
        log_dir: Optional[str] = None,
        verbose: bool = False,
    ) -> None:
        self.session_id = session_id
        self.verbose = verbose
        self.log_path: Optional[str] = None
        self._file_handler: Optional[RotatingFileHandler] = None
        self._lock = threading.Lock()
        self._closed = False

        if log_dir:
            os.makedirs(log_dir, exist_ok=True)
            self.log_path = os.path.join(log_dir, f"{session_id}.log")
            handler = RotatingFileHandler(
                self.log_path,
                mode="a",
                maxBytes=SESSION_FILE_MAX_BYTES,
                backupCount=SESSION_FILE_BACKUP_COUNT,
                encoding="utf-8",
                errors="replace",
            )
            handler.setFormatter(logging.Formatter("%(message)s"))
            self._file_handler = handler

    def _emit(self, console_level: int, tag: str, text: str, *, console: bool = True) -> None:
        if len(text) > MAX_LOG_LINE_CHARS:
            text = text[:MAX_LOG_LINE_CHARS] + f" ... [truncated at {MAX_LOG_LINE_CHARS} chars]"

        now = time.time()
        ts_str = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(now))
        ms = int((now - int(now)) * 1000)
        formatted_file = f"{ts_str}.{ms:03d} [{self.session_id}] [{tag:<10s}] {text}"

        with self._lock:
            if not self._closed and self._file_handler is not None:
                try:
                    record = logging.LogRecord(
                        name=f"windbg_mcp.session.{self.session_id}",
                        level=console_level,
                        pathname="",
                        lineno=0,
                        msg=formatted_file,
                        args=(),
                        exc_info=None,
                    )
                    self._file_handler.emit(record)
                except Exception:
                    pass

        if console:
            server_log(console_level, tag, text, session_id=self.session_id)

    def log_lifecycle(self, event: str, detail: str) -> None:
        self._emit(logging.INFO, event, detail, console=True)

    def log_warning(self, event: str, detail: str) -> None:
        self._emit(logging.WARNING, event, detail, console=True)

    def log_error(self, event: str, detail: str) -> None:
        self._emit(logging.ERROR, event, detail, console=True)

    def log_command_start(self, seq_hint: str, command: str) -> None:
        self._emit(logging.INFO, f"CMD {seq_hint}", f">> {command}", console=True)

    def log_command_done(self, seq_hint: str, status: str, duration_ms: float, line_count: int) -> None:
        self._emit(
            logging.INFO,
            f"END {seq_hint}",
            f"status={status} duration={duration_ms:.1f}ms lines={line_count}",
            console=True,
        )

    def log_output_lines(self, tag: str, lines: List[str]) -> None:
        """Record authoritative command or async output lines.

        Always written to the per-session disk log (if enabled); printed to stderr
        only when ``verbose=True`` so normal console output stays clean while still
        carrying ``[session_id]`` on every verbose line.
        """
        for line in lines:
            self._emit(logging.DEBUG, tag, f"<< {line}", console=self.verbose)

    def log_raw_pipe_line(self, line: str, *, also_file: bool = False) -> None:
        """Log live streaming stdout lines (e.g., startup banners or async DbgPrint).

        When ``also_file=True``, persists to the per-session disk log immediately;
        when ``also_file=False`` (normal marked commands where authoritative post-command
        lines are logged via ``log_output_lines``), only prints to verbose stderr so
        the disk log does not contain duplicate lines or multibyte-truncated pipe copies.
        """
        if also_file:
            self._emit(logging.DEBUG, "STREAM", f"<< {line}", console=self.verbose)
        elif self.verbose:
            server_log(logging.DEBUG, "PIPE", f"<< {line}", session_id=self.session_id)

    def close(self) -> None:
        """Flush and close the per-session file handle (leaving the file on disk for inspection)."""
        with self._lock:
            self._closed = True
            handler, self._file_handler = self._file_handler, None
            if handler is not None:
                try:
                    handler.flush()
                    handler.close()
                except Exception:
                    pass


def read_session_log_file(
    log_dir: Optional[str],
    session_id: str,
    *,
    lines: int = 200,
    grep: Optional[str] = None,
    compact: bool = False,
    include_ts: bool = False,
) -> tuple[str, List[str]]:
    """Read the newest matching lines from ``<log_dir>/<session_id>.log`` (and ``.log.1`` if rotated).

    When ``compact=True``, lines are converted via :func:`compact_log_line` *before* applying
    ``grep``, so searching for a short term cannot accidentally match the ``[session_id]`` or
    ``[STREAM]`` prefix on every line of the file.
    """
    if not log_dir:
        raise ValueError(
            "Disk session logging is disabled (--no-log-dir). Use get_session_history "
            "for active sessions, or start the server without --no-log-dir."
        )
    if not SESSION_ID_PATTERN.fullmatch(session_id):
        raise ValueError(f"Invalid session_id format: {session_id!r}")

    primary = os.path.join(log_dir, f"{session_id}.log")
    backup = f"{primary}.1"
    candidates = [p for p in (backup, primary) if os.path.isfile(p)]
    if not candidates:
        raise FileNotFoundError(f"No session log file found for session_id {session_id!r} in {log_dir}")

    needle = grep.lower() if grep else None
    newest: Deque[str] = deque(maxlen=max(1, lines))
    for file_path in candidates:
        with open(file_path, encoding="utf-8", errors="replace") as handle:
            for raw_line in handle:
                clean = raw_line.rstrip("\r\n")
                out_line = compact_log_line(clean, include_ts=include_ts) if compact else clean
                if needle is None or needle in out_line.lower():
                    if len(out_line) > MAX_LOG_LINE_CHARS:
                        out_line = out_line[:MAX_LOG_LINE_CHARS] + " ... [line truncated]"
                    newest.append(out_line)
    return primary, list(newest)
