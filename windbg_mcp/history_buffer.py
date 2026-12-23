"""Fixed-capacity (10 MiB default) in-memory FIFO ring buffer for session history.

Stores structured command/output turns and asynchronous debugger events in memory
for each active session, evicting the oldest entries when total byte usage exceeds
the configured cap, and releasing all memory immediately on session close.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
import threading
import time
from typing import Deque, List, Literal, Optional

DEFAULT_HISTORY_MAX_BYTES = 10 * 1024 * 1024  # 10 MiB (10,485,760 bytes)
ENTRY_STRUCT_OVERHEAD = 160                   # Conservative CPython dataclass + string header overhead

EntryKind = Literal["init", "triage", "command", "async_break", "control"]
EntryStatus = Literal["ok", "timeout", "error", "running", "truncated_single"]


def _utf8_byte_len(text: str) -> int:
    return len(text.encode("utf-8", errors="replace"))


def _truncate_utf8_head_tail(text: str, budget_bytes: int) -> str:
    """Truncate *text* to fit strictly within *budget_bytes* of UTF-8, keeping
    both a leading context slice and the newest trailing output."""
    if budget_bytes <= 0:
        return ""
    encoded = text.encode("utf-8", errors="replace")
    if len(encoded) <= budget_bytes:
        return text

    notice = (
        f"\n... [single entry exceeded buffer cap: {len(encoded)} bytes -> "
        f"middle evicted to fit {budget_bytes} bytes] ...\n"
    )
    notice_bytes = notice.encode("utf-8")
    if budget_bytes <= len(notice_bytes) + 64:
        # Tiny budget fallback (mainly unit tests with tiny byte caps): keep tail.
        return encoded[-budget_bytes:].decode("utf-8", errors="ignore")

    usable = budget_bytes - len(notice_bytes)
    # Keep ~10% head (up to 512 KiB) and ~90% tail so newest debugger output survives.
    head_budget = min(512 * 1024, max(64, usable // 10))
    tail_budget = usable - head_budget

    head_str = encoded[:head_budget].decode("utf-8", errors="ignore")
    tail_str = encoded[-tail_budget:].decode("utf-8", errors="ignore")
    result = head_str + notice + tail_str

    # Guarantee strict byte ceiling after decode boundary adjustments.
    while _utf8_byte_len(result) > budget_bytes and tail_str:
        trim = max(1, (_utf8_byte_len(result) - budget_bytes))
        tail_str = tail_str[trim:]
        result = head_str + notice + tail_str
    return result


@dataclass(slots=True)
class HistoryEntry:
    """One recorded command turn or asynchronous event in a debugger session."""

    seq: int
    timestamp: float
    duration_ms: float
    kind: EntryKind
    command: Optional[str]
    output_text: str
    line_count: int
    status: EntryStatus
    byte_size: int


class SessionHistoryBuffer:
    """Thread-safe fixed-byte-budget FIFO ring buffer for a single session."""

    def __init__(self, max_bytes: int = DEFAULT_HISTORY_MAX_BYTES) -> None:
        if max_bytes < 1024:
            raise ValueError("max_bytes must be at least 1024 bytes")
        self._max_bytes = max_bytes
        self._entries: Deque[HistoryEntry] = deque()
        self._used_bytes = 0
        self._next_seq = 1
        self._evicted_entries = 0
        self._evicted_bytes = 0
        self._closed = False
        self._lock = threading.Lock()

    @property
    def max_bytes(self) -> int:
        return self._max_bytes

    @property
    def used_bytes(self) -> int:
        with self._lock:
            return self._used_bytes

    @property
    def entry_count(self) -> int:
        with self._lock:
            return len(self._entries)

    @property
    def next_seq(self) -> int:
        with self._lock:
            return self._next_seq

    def stats(self) -> dict:
        """Snapshot buffer usage metrics."""
        with self._lock:
            first_seq = self._entries[0].seq if self._entries else None
            last_seq = self._entries[-1].seq if self._entries else None
            return {
                "max_bytes": self._max_bytes,
                "used_bytes": self._used_bytes,
                "usage_percent": round((self._used_bytes / self._max_bytes) * 100.0, 2),
                "retained_entries": len(self._entries),
                "first_seq": first_seq,
                "last_seq": last_seq,
                "evicted_entries": self._evicted_entries,
                "evicted_bytes": self._evicted_bytes,
            }

    def record(
        self,
        *,
        kind: EntryKind,
        command: Optional[str],
        output_lines: List[str] | str,
        status: EntryStatus = "ok",
        duration_ms: float = 0.0,
        timestamp: Optional[float] = None,
    ) -> Optional[HistoryEntry]:
        """Append a command/output turn, evicting oldest entries if over max_bytes."""
        ts = timestamp if timestamp is not None else time.time()
        if isinstance(output_lines, list):
            output_text = "\n".join(output_lines)
            line_count = len(output_lines)
        else:
            output_text = output_lines
            line_count = len(output_text.splitlines()) if output_text else 0

        cmd_str = command if command is not None else None
        cmd_bytes = _utf8_byte_len(cmd_str) if cmd_str else 0
        fixed_cost = ENTRY_STRUCT_OVERHEAD + cmd_bytes

        # Ensure even a pathologically huge command string + output never exceeds max_bytes.
        if fixed_cost >= self._max_bytes:
            if cmd_str:
                max_cmd_bytes = max(64, self._max_bytes // 4)
                cmd_str = cmd_str.encode("utf-8", errors="replace")[:max_cmd_bytes].decode(
                    "utf-8", errors="ignore"
                )
                cmd_bytes = _utf8_byte_len(cmd_str)
            fixed_cost = min(self._max_bytes - 64, ENTRY_STRUCT_OVERHEAD + cmd_bytes)

        out_bytes = _utf8_byte_len(output_text)
        max_out_budget = self._max_bytes - fixed_cost
        final_status: EntryStatus = status

        if out_bytes > max_out_budget:
            output_text = _truncate_utf8_head_tail(output_text, max_out_budget)
            out_bytes = _utf8_byte_len(output_text)
            line_count = len(output_text.splitlines()) if output_text else 0
            final_status = "truncated_single"

        total_entry_bytes = fixed_cost + out_bytes

        with self._lock:
            if self._closed:
                return None

            while self._entries and (self._used_bytes + total_entry_bytes > self._max_bytes):
                evicted = self._entries.popleft()
                self._used_bytes -= evicted.byte_size
                self._evicted_entries += 1
                self._evicted_bytes += evicted.byte_size

            seq = self._next_seq
            self._next_seq += 1
            entry = HistoryEntry(
                seq=seq,
                timestamp=ts,
                duration_ms=round(duration_ms, 2),
                kind=kind,
                command=cmd_str,
                output_text=output_text,
                line_count=line_count,
                status=final_status,
                byte_size=total_entry_bytes,
            )
            self._entries.append(entry)
            self._used_bytes += total_entry_bytes
            return entry

    def get_entry(self, seq: int) -> Optional[HistoryEntry]:
        """Look up a specific entry by sequence number (None if evicted or unknown)."""
        with self._lock:
            if not self._entries:
                return None
            first_seq = self._entries[0].seq
            idx = seq - first_seq
            if 0 <= idx < len(self._entries):
                candidate = self._entries[idx]
                if candidate.seq == seq:
                    return candidate
            for entry in self._entries:
                if entry.seq == seq:
                    return entry
            return None

    def list_recent(self, last_n: int = 50) -> List[HistoryEntry]:
        """Return the newest *last_n* retained entries in chronological order."""
        with self._lock:
            if last_n <= 0 or not self._entries:
                return []
            if last_n >= len(self._entries):
                return list(self._entries)
            return list(self._entries)[-last_n:]

    def search(
        self,
        grep: str,
        *,
        seq: Optional[int] = None,
        limit_lines: int = 500,
    ) -> List[tuple[HistoryEntry, int, str]]:
        """Case-insensitive substring search across retained history (or within one seq).

        Returns a list of ``(entry, 1_based_line_number, matching_line)`` up to *limit_lines*
        newest matches.
        """
        needle = grep.lower()
        with self._lock:
            if seq is not None:
                entries = [e for e in self._entries if e.seq == seq]
            else:
                entries = list(self._entries)

        matches: Deque[tuple[HistoryEntry, int, str]] = deque(maxlen=max(1, limit_lines))
        for entry in entries:
            if entry.command and needle in entry.command.lower():
                matches.append((entry, 0, f"[COMMAND] {entry.command}"))
            if entry.output_text:
                for line_idx, line in enumerate(entry.output_text.splitlines(), start=1):
                    if needle in line.lower():
                        matches.append((entry, line_idx, line))
        return list(matches)

    def clear(self) -> None:
        """Immediately release all buffered entries and mark buffer closed."""
        with self._lock:
            self._closed = True
            self._entries.clear()
            self._used_bytes = 0
