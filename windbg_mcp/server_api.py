"""MCP tool schemas and descriptions for windbg-mcp v2."""

from __future__ import annotations

from typing import Literal, Optional

from mcp.types import ListToolsResult, Tool
from pydantic import BaseModel, Field

from .debug_session import DEFAULT_WAIT_FOR_BREAK_TIMEOUT as WAIT_FOR_BREAK_TIMEOUT


# --- Tool parameter models ---------------------------------------------------


class ListSessions(BaseModel):
    """Parameters for listing all active or exited debugger sessions."""


class GetSessionStatus(BaseModel):
    """Parameters for inspecting fine-grained busy vs idle execution status of a session."""

    session_id: str = Field(description="The session_id to inspect.")
    probe_prompt: bool = Field(
        default=False,
        description=(
            "When True and no command is currently holding the I/O lock, sends a fast 0.5s "
            "echo probe to verify ground-truth idle_at_prompt vs target_running/unresponsive state."
        ),
    )


class ResetSession(BaseModel):
    """Parameters for recovering a stalled, timed-out, or desynchronized debugger session."""

    session_id: str = Field(description="The session_id to reset.")
    mode: Literal["auto", "soft", "hard"] = Field(
        default="auto",
        description=(
            "'soft' interrupts the active command/target via CTRL+BREAK (+ pipe Ctrl-F) and "
            "resynchronizes the prompt while preserving breakpoints and loaded symbols; "
            "'hard' kills a deadlocked debugger subprocess and respawns a fresh engine in-place "
            "preserving session_id and the 10 MiB history buffer; 'auto' tries soft first then hard."
        ),
    )
    timeout_seconds: int = Field(
        default=6,
        ge=2,
        le=30,
        description="Seconds allowed for soft prompt resynchronization before escalating/failing.",
    )


class ListDumps(BaseModel):
    """Parameters for listing crash dump files in a directory."""

    directory_path: Optional[str] = Field(
        default=None,
        description="Directory to search for dump files. Defaults to configured Windows LocalDumps path.",
    )
    recursive: bool = Field(default=False, description="Search subdirectories recursively.")


class OpenCdbDump(BaseModel):
    """Parameters for opening a user-mode crash dump (cdb.exe -z)."""

    dump_path: str = Field(description="Path to the Windows user-mode crash dump file.")
    include_stack_trace: bool = Field(
        default=False, description="Include a stack trace (kb) in initial triage."
    )
    include_modules: bool = Field(
        default=False, description="Include loaded modules (lm) in initial triage."
    )
    include_threads: bool = Field(
        default=False, description="Include threads (~) in initial triage."
    )
    timeout_seconds: Optional[int] = Field(
        default=None, description="Override open/triage timeout (seconds)."
    )
    local_symbol: bool = Field(
        default=False,
        description=(
            "When True, this session uses ONLY local symbol paths (strips srv*/https network "
            "specs to their local cache directories and passes -sins so environment symbol "
            "paths are ignored too). Prevents MSDL network symbol-download stalls on sessions "
            "where local PDB cache suffices; affects only this session (no server restart needed)."
        ),
    )
    label: Optional[str] = Field(
        default=None, description="Optional human-readable label for list_sessions."
    )


class OpenCdbRemote(BaseModel):
    """Parameters for attaching to a user-mode remote debug server (cdb.exe -remote)."""

    connection_string: str = Field(
        description="Remote debug-server string, e.g. 'tcp:Port=5005,Server=192.168.0.100'."
    )
    break_in: bool = Field(
        default=False,
        description=(
            "If the target is running on attach, break into it for initial triage and leave it stopped. "
            "By default a running target is left running."
        ),
    )
    include_stack_trace: bool = Field(
        default=False, description="Include a stack trace (kb) in initial output."
    )
    include_modules: bool = Field(
        default=False, description="Include loaded modules (lm) in initial output."
    )
    include_threads: bool = Field(
        default=False, description="Include threads (~) in initial output."
    )
    timeout_seconds: Optional[int] = Field(
        default=None, description="Override connect timeout (seconds)."
    )
    local_symbol: bool = Field(
        default=False,
        description=(
            "When True, this session uses ONLY local symbol paths (strips network srv*/URL "
            "entries and passes -sins). Avoids slow network symbol lookups during debugging; "
            "session-scoped only (no MCP server restart required)."
        ),
    )
    label: Optional[str] = Field(
        default=None, description="Optional human-readable label for list_sessions."
    )


class OpenKdSession(BaseModel):
    """Parameters for attaching to a live kernel target (kd.exe -k)."""

    connection_string: str = Field(
        description=(
            "Kernel connection string: KDNET 'net:port=50004,key=1.2.3.4', named pipe "
            "'com:pipe,port=\\\\.\\pipe\\com_1,baud=115200,reconnect,resets=0', or serial 'com:port=COM1,baud=115200'."
        )
    )
    include_registers: bool = Field(
        default=False, description="Include current registers (r) in initial output."
    )
    include_stack_trace: bool = Field(
        default=False, description="Include a stack trace (kb) in initial output."
    )
    include_modules: bool = Field(
        default=False, description="Include loaded modules (lm) in initial output."
    )
    include_threads: bool = Field(
        default=False, description="Include threads (~) in initial output."
    )
    timeout_seconds: Optional[int] = Field(
        default=None, description="Override connect/break-in timeout (seconds)."
    )
    local_symbol: bool = Field(
        default=False,
        description=(
            "When True, this session uses ONLY local symbol paths (e.g. strips "
            "'srv*C:\\sym*https://...' to plain 'C:\\sym' and passes -sins) so kd.exe never "
            "contacts symbol servers during !analyze / .reload. Affects only this session "
            "(including its respawn on hard reset); no server restart needed."
        ),
    )
    label: Optional[str] = Field(
        default=None, description="Optional human-readable label for list_sessions."
    )


class OpenKdDump(BaseModel):
    """Parameters for opening a kernel crash dump (kd.exe -z)."""

    dump_path: str = Field(
        description="Path to the kernel-mode crash dump (e.g. MEMORY.DMP or Minidump\\*.dmp)."
    )
    include_stack_trace: bool = Field(
        default=False, description="Include a stack trace (kb) in initial analysis."
    )
    include_modules: bool = Field(
        default=False, description="Include loaded modules (lm) in initial analysis."
    )
    include_threads: bool = Field(
        default=False, description="Include threads (~) in initial analysis."
    )
    timeout_seconds: Optional[int] = Field(
        default=None, description="Override open/triage timeout (seconds)."
    )
    local_symbol: bool = Field(
        default=False,
        description=(
            "When True, this session uses ONLY local symbol paths (strips srv*/URL network "
            "specs to local cache dirs and passes -sins). Greatly reduces symbol-download "
            "stalls during automatic !analyze -v triage when local cache suffices."
        ),
    )
    label: Optional[str] = Field(
        default=None, description="Optional human-readable label for list_sessions."
    )


class RunCommand(BaseModel):
    """Parameters for executing a command on any active session (cdb or kd)."""

    session_id: str = Field(description="The session_id returned by an open_* tool.")
    command: str = Field(
        description=(
            "WinDbg/CDB/KD command to execute (e.g. 'vertarget', 'r', 'kb', '!process 0 0', '.reload /f foo.sys'). "
            "Modifying symbol paths (.sympath <path>, .sympath+, .symfix) is strictly prohibited."
        )
    )
    timeout_seconds: Optional[int] = Field(
        default=None, description="Override command timeout (seconds)."
    )


class CloseSession(BaseModel):
    """Parameters for closing any session (cdb or kd) and freeing its 10 MiB history buffer."""

    session_id: str = Field(description="The session_id to close.")
    resume: Optional[bool] = Field(
        default=None,
        description=(
            "For live targets, whether to resume execution ('g') before detaching. "
            "Defaults to True for kernel (kd) sessions so the target machine is not left frozen, "
            "and restores initial running state for user-mode remote (cdb) sessions. Ignored for dumps."
        ),
    )


class SendCtrlBreak(BaseModel):
    """Parameters for breaking into a running live target."""

    session_id: str = Field(description="A live session_id (cdb remote or kd) to break into.")


class WaitForBreak(BaseModel):
    """Parameters for waiting until a resumed live target stops."""

    session_id: str = Field(
        description="A live session_id (cdb remote or kd) whose target is running."
    )
    timeout_seconds: Optional[int] = Field(
        default=None,
        description=f"Maximum seconds to wait (default {WAIT_FOR_BREAK_TIMEOUT}).",
    )


class GetSessionHistory(BaseModel):
    """Parameters for querying a session's in-memory 10 MiB command/output ring buffer."""

    session_id: str = Field(description="Active session_id whose in-memory history to review.")
    seq: Optional[int] = Field(
        default=None,
        ge=1,
        description=(
            "Optional history entry sequence number (#seq). Omit to view buffer usage stats "
            "and a summary list of recent commands; set to inspect full/paginated output of entry #seq."
        ),
    )
    last_n: int = Field(
        default=50,
        ge=1,
        le=500,
        description="How many recent history entries to list in summary mode (when seq is omitted).",
    )
    offset_line: int = Field(
        default=0,
        ge=0,
        description="0-based starting line offset when reading a specific seq entry.",
    )
    limit_lines: int = Field(
        default=500,
        ge=1,
        le=5000,
        description="Maximum number of lines to return for seq detail or grep matches.",
    )
    grep: Optional[str] = Field(
        default=None,
        description="Case-insensitive substring filter across all retained history entries (or within seq).",
    )


class ReadSessionLog(BaseModel):
    """Parameters for reading per-session structured disk log lines (<session_id>.log)."""

    session_id: str = Field(
        description="The session_id whose log to read (works for both active and closed sessions)."
    )
    lines: int = Field(
        default=200,
        ge=1,
        le=2000,
        description="Number of newest matching log lines to return.",
    )
    include_ts: bool = Field(
        default=False,
        description=(
            "Compact mode only: prefix each line with HH:MM:SS.mmm time (useful for latency/timeline "
            "analysis). Default False omits timestamps to save context tokens."
        ),
    )
    raw: bool = Field(
        default=False,
        description=(
            "When True, return raw on-disk log lines verbatim (full date-time, [session_id] and "
            "padded [TAG] prefixes). Default False returns compact lines without repeated "
            "session_id/timestamps on pure output lines."
        ),
    )
    grep: Optional[str] = Field(
        default=None,
        description="Case-insensitive substring filter.",
    )


async def on_list_tools(ctx, params) -> ListToolsResult:
    return ListToolsResult(
        tools=[
            Tool(
                name="list_sessions",
                description=(
                    "List all active (and exited) debugger sessions managed by this server, including "
                    "session_id, kind (cdb/kd), target, PID, fine-grained phase (idle_at_prompt / "
                    "busy_command / target_running / waiting_for_break), idle preemption status, "
                    "and 10 MiB history buffer usage."
                ),
                inputSchema=ListSessions.model_json_schema(),
            ),
            Tool(
                name="get_session_status",
                description=(
                    "Inspect fine-grained busy vs idle execution state of a session: shows whether the "
                    "debugger is idle_at_prompt, target_running, waiting_for_break, busy_command, or "
                    "unresponsive (debugger stuck after timeout, needs reset_session), plus "
                    "local_symbol, bugcheck_detected, active_command, elapsed seconds, and seconds "
                    "since last output line. Pass probe_prompt=True for a ground-truth prompt check."
                ),
                inputSchema=GetSessionStatus.model_json_schema(),
            ),
            Tool(
                name="reset_session",
                description=(
                    "Recover a stalled, timed-out, or wedged session without losing its 10 MiB history "
                    "buffer. 'soft' interrupts the stuck command/target and resynchronizes the prompt "
                    "(preserving breakpoints and loaded symbols); 'hard' kills a deadlocked debugger "
                    "subprocess and respawns a fresh engine on the same session_id; 'auto' (default) "
                    "tries soft first and escalates to hard if unresponsive."
                ),
                inputSchema=ResetSession.model_json_schema(),
            ),
            Tool(
                name="open_kd_session",
                description=(
                    "Attach to a live kernel target with kd.exe (-k), break in, and return a session_id "
                    "plus kernel info from the connect banner (runs no extra commands by default; run "
                    "'r', 'vertarget', 'k', '!process 0 0' on demand via run_command, or opt in via "
                    "include_registers/include_stack_trace/include_modules/include_threads). "
                    "Pass local_symbol=True to use only local symbol cache for this session. "
                    "WORKFLOW TIP: Keep the session open across multi-step tests using run_command('g') "
                    "+ wait_for_break / send_ctrl_break (~250ms) rather than repeatedly closing and "
                    "re-opening (which pays 3-6s KDNET beacon wait). If occupied by an abandoned session "
                    "idle past the preemption timeout, call close_session on the old session_id first."
                ),
                inputSchema=OpenKdSession.model_json_schema(),
            ),
            Tool(
                name="open_kd_dump",
                description=(
                    "Open and triage a kernel-mode crash dump (MEMORY.DMP or Minidump\\*.dmp) with kd.exe. "
                    "Runs vertarget and !analyze -v and returns a session_id for run_command and close_session. "
                    "Pass local_symbol=True to avoid network symbol-download stalls during automatic triage."
                ),
                inputSchema=OpenKdDump.model_json_schema(),
            ),
            Tool(
                name="open_cdb_dump",
                description=(
                    "Open and triage a user-mode Windows crash dump with cdb.exe. "
                    "Runs .lastevent and !analyze -v and returns a session_id for run_command and close_session. "
                    "Pass local_symbol=True to avoid network symbol-download stalls during automatic triage."
                ),
                inputSchema=OpenCdbDump.model_json_schema(),
            ),
            Tool(
                name="open_cdb_remote",
                description=(
                    "Attach to a user-mode remote debug server (-remote) with cdb.exe. "
                    "A running target stays running unless break_in is true. Returns a session_id. "
                    "Supports local_symbol=True for session-local offline-only symbol lookup. "
                    "Note: when launching external cdb -server unattended, always pass '-server <transport> -noio'."
                ),
                inputSchema=OpenCdbRemote.model_json_schema(),
            ),
            Tool(
                name="run_command",
                description=(
                    "Execute a WinDbg/CDB/KD command on any active session (cdb or kd) by session_id. "
                    "On modern kd.exe, slow summary queries ('!process 0 0', '!process 0 0 <img>', "
                    "'!process <pid> 0') are automatically accelerated via Data Model 'dx' (~200ms). "
                    "NOTE: Modifying symbol paths (.sympath <path>, .sympath+, .symfix) is forbidden; "
                    "use '.reload /f <module>' when loading symbols for a specific module. "
                    "If the server was started with --auto-resume-on-idle, clean halted targets "
                    "(no breakpoints in 'bl' and no memory/register writes via e*/f/a or 'r x=y') "
                    "are automatically resumed with 'g' after the idle timeout; sessions with "
                    "breakpoints or memory writes are never auto-resumed. "
                    "Timeouts return after timeout_seconds plus a short (<2s) interrupt grace; if prompt "
                    "cannot be recovered, get_session_status reports phase='unresponsive' (call reset_session)."
                ),
                inputSchema=RunCommand.model_json_schema(),
            ),
            Tool(
                name="close_session",
                description=(
                    "Close any active or idle-preemptable session (cdb or kd) by session_id, safely "
                    "resuming live targets as configured and immediately freeing its 10 MiB in-memory "
                    "history buffer. Only call close_session when your debugging task is completely finished."
                ),
                inputSchema=CloseSession.model_json_schema(),
            ),
            Tool(
                name="send_ctrl_break",
                description=(
                    "Deliver break-in (CTRL_BREAK_EVENT + pipe Ctrl-F fallback on KD) to interrupt a "
                    "running live target (cdb remote or kd) by session_id."
                ),
                inputSchema=SendCtrlBreak.model_json_schema(),
            ),
            Tool(
                name="wait_for_break",
                description=(
                    "Block until a resumed live target stops on a breakpoint, bugcheck, or break-in, "
                    "and return everything printed when it stopped. TIP: If triggering a guest reboot "
                    "that may take 30-120s before a crash, poll with repeated timeout_seconds<=25 calls "
                    "until it breaks instead of one long call or stopping after one timeout."
                ),
                inputSchema=WaitForBreak.model_json_schema(),
            ),
            Tool(
                name="get_session_history",
                description=(
                    "Review a session's in-memory 10 MiB FIFO ring buffer of historical commands and outputs. "
                    "Omit 'seq' to see buffer usage and a chronological summary of executed commands; "
                    "provide 'seq' (with offset_line/limit_lines) to paginate full command output, "
                    "or provide 'grep' to search across retained session history."
                ),
                inputSchema=GetSessionHistory.model_json_schema(),
            ),
            Tool(
                name="read_session_log",
                description=(
                    "Read per-session disk log lines (<session_id>.log), readable even after "
                    "close_session frees the in-memory history buffer. By default returns compact "
                    "token-saving lines (session_id omitted per line; pure debugger output returned "
                    "as-is). Pass include_ts=True to prefix HH:MM:SS.mmm timestamps, or raw=True for "
                    "verbatim on-disk lines."
                ),
                inputSchema=ReadSessionLog.model_json_schema(),
            ),
            Tool(
                name="list_dumps",
                description="List Windows crash dump files (*.*dmp) in a directory.",
                inputSchema=ListDumps.model_json_schema(),
            ),
        ]
    )
