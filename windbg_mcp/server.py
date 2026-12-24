"""MCP server implementation for windbg-mcp v2 (Streamable HTTP)."""

from __future__ import annotations

import atexit
from contextlib import ExitStack, asynccontextmanager
import functools
import glob
import json
import logging
import os
import time
import traceback
from typing import List, Optional
import winreg

import anyio.lowlevel
import anyio.to_thread
from mcp.server import Server
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from mcp.shared.exceptions import MCPError
from mcp.types import CallToolResult, INTERNAL_ERROR, INVALID_PARAMS, TextContent

from .cdb_session import CDBSession
from .command_guard import CommandPolicyError, validate_agent_command
from .debug_session import (
    DEFAULT_TOOL_RETURN_MAX_LINES,
    DEFAULT_WAIT_FOR_BREAK_TIMEOUT,
    DebuggerError,
)
from .history_buffer import DEFAULT_HISTORY_MAX_BYTES
from .kd_session import KDSession
from .server_api import (
    CloseSession,
    GetSessionHistory,
    GetSessionStatus,
    ListDumps,
    OpenCdbDump,
    OpenCdbRemote,
    OpenKdDump,
    OpenKdSession,
    ReadSessionLog,
    ResetSession,
    RunCommand,
    SendCtrlBreak,
    WaitForBreak,
    on_list_tools,
)
from .session_logger import read_session_log_file, server_log
from .session_manager import (
    ManagedSession,
    SessionManager,
    SessionRegistryError,
)
from .symbol_path import DEFAULT_SYMBOL_SERVER_URL, build_symbol_path

CDB_DUMP_OPEN_TIMEOUT = 180
CDB_REMOTE_OPEN_TIMEOUT = 60
KD_OPEN_TIMEOUT = 60
KD_DUMP_OPEN_TIMEOUT = 180
CDB_COMMAND_TIMEOUT = 60
KD_COMMAND_TIMEOUT = 120
WAIT_FOR_BREAK_TIMEOUT = DEFAULT_WAIT_FOR_BREAK_TIMEOUT

_active_managers: List[SessionManager] = []


def _cleanup_all_managers() -> None:
    for mgr in list(_active_managers):
        try:
            mgr.shutdown_all()
        except Exception:
            pass


atexit.register(_cleanup_all_managers)


def _effective_timeout(per_call: Optional[int], tool_default: int, server_timeout: int) -> int:
    if per_call and per_call > 0:
        return per_call
    return max(tool_default, server_timeout)


def _extract_client_id(ctx) -> Optional[str]:
    """Extract the Streamable HTTP MCP client session ID if available."""
    try:
        sess = getattr(ctx, "session", None)
        conn = getattr(sess, "_connection", None) if sess is not None else None
        if conn is not None and getattr(conn, "session_id", None):
            return str(conn.session_id)
        req = getattr(ctx, "request", None)
        if req is not None and hasattr(req, "headers"):
            hdr = req.headers.get("mcp-session-id")
            if hdr:
                return str(hdr)
    except Exception:
        pass
    return None


def get_local_dumps_path() -> Optional[str]:
    try:
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps",
        ) as key:
            dump_folder, _ = winreg.QueryValueEx(key, "DumpFolder")
            dump_folder = os.path.expandvars(dump_folder)
            if os.path.exists(dump_folder) and os.path.isdir(dump_folder):
                return dump_folder
    except OSError:
        pass

    default_path = os.path.join(os.environ.get("LOCALAPPDATA", ""), "CrashDumps")
    if os.path.exists(default_path) and os.path.isdir(default_path):
        return default_path
    return None


def _format_command_lines(
    lines: List[str],
    *,
    session_id: str,
    seq: Optional[int],
    max_lines: int = DEFAULT_TOOL_RETURN_MAX_LINES,
) -> str:
    if len(lines) <= max_lines:
        return "\n".join(lines)
    shown = "\n".join(lines[:max_lines])
    seq_hint = f", seq={seq}" if seq is not None else ""
    return (
        f"{shown}\n"
        f"... [output display capped at {max_lines}/{len(lines)} lines; full output is retained "
        f"in the 10 MiB session history buffer — call get_session_history(session_id={session_id!r}"
        f"{seq_hint}, offset_line={max_lines}) to inspect remaining lines] ..."
    )


def _optional_sections(session, args, timeout: int) -> list[str]:
    sections = []
    if args.include_stack_trace:
        stack = session.send_command("kb", timeout=timeout, history_kind="triage")
        last_seq = session.history.stats()["last_seq"]
        sections.append(
            "### Stack Trace\n```\n"
            + _format_command_lines(stack, session_id=session.session_id, seq=last_seq)
            + "\n```\n\n"
        )
    if args.include_modules:
        modules = session.send_command("lm", timeout=timeout, history_kind="triage")
        last_seq = session.history.stats()["last_seq"]
        sections.append(
            "### Loaded Modules\n```\n"
            + _format_command_lines(modules, session_id=session.session_id, seq=last_seq)
            + "\n```\n\n"
        )
    if args.include_threads:
        threads = session.send_command("~", timeout=timeout, history_kind="triage")
        last_seq = session.history.stats()["last_seq"]
        sections.append(
            "### Threads\n```\n"
            + _format_command_lines(threads, session_id=session.session_id, seq=last_seq)
            + "\n```\n\n"
        )
    return sections


def create_windbg_server(
    *,
    cdb_path: Optional[str] = None,
    kd_path: Optional[str] = None,
    sympath: Optional[str] = None,
    timeout: int = 60,
    verbose: bool = False,
    auto_dump_dir_symbols: bool = True,
    log_dir: Optional[str] = "logs",
    session_idle_timeout: int = 300,
    history_max_bytes: int = DEFAULT_HISTORY_MAX_BYTES,
    manager: Optional[SessionManager] = None,
    symbol_server: str = DEFAULT_SYMBOL_SERVER_URL,
    symbol_server_enabled: bool = True,
    auto_resume_on_idle: bool = False,
) -> tuple[Server, SessionManager]:
    """Create and configure the MCP Server alongside its SessionManager."""
    sympath = build_symbol_path(
        sympath, symbol_server=symbol_server, allow_network=symbol_server_enabled
    )
    if log_dir:
        os.makedirs(log_dir, exist_ok=True)

    session_manager = manager or SessionManager(
        session_idle_timeout=session_idle_timeout,
        history_max_bytes=history_max_bytes,
        log_dir=log_dir,
        verbose=verbose,
        auto_resume_on_idle=auto_resume_on_idle,
    )
    session_manager.sympath = sympath
    _active_managers.append(session_manager)

    def _register_managed(**kwargs) -> ManagedSession:
        try:
            return session_manager.register(**kwargs)
        except Exception:
            dbg = kwargs.get("debugger")
            h = kwargs.get("history")
            lg = kwargs.get("logger")
            try:
                if dbg is not None:
                    # Never send 'g' to a live target if registration failed due to a conflict
                    dbg.resume_on_close = False
                    dbg.shutdown()
            except Exception:
                pass
            if h is not None:
                try:
                    h.clear()
                except Exception:
                    pass
            if lg is not None:
                try:
                    lg.close()
                except Exception:
                    pass
            raise

    async def on_call_tool(ctx, params) -> CallToolResult:
        caller_client_id = _extract_client_id(ctx)
        content = await _dispatch_tool(params.name, params.arguments or {}, caller_client_id)
        return CallToolResult(content=content)

    async def _run_worker(handler, *args, **kwargs):
        return await anyio.to_thread.run_sync(functools.partial(handler, *args, **kwargs))

    async def _run_open_handler(
        handler, arguments: dict, client_id: Optional[str]
    ):
        cleanup = ExitStack()
        try:
            content = await _run_worker(
                handler, arguments, client_id=client_id, cleanup=cleanup
            )
            await anyio.lowlevel.checkpoint_if_cancelled()
            cleanup.pop_all()
            return content
        except BaseException:
            with anyio.CancelScope(shield=True):
                try:
                    await _run_worker(cleanup.close)
                except Exception as cleanup_err:
                    server_log(
                        logging.ERROR,
                        "ROLLBACK",
                        f"Failed rolling back incomplete open: {cleanup_err}",
                    )
            raise

    async def _dispatch_tool(
        name: str, arguments: dict, caller_client_id: Optional[str]
    ) -> list[TextContent]:
        try:
            arguments = arguments or {}

            if name == "list_sessions":
                return _handle_list_sessions()

            if name == "get_session_status":
                args_st = GetSessionStatus(**arguments)
                if args_st.probe_prompt:
                    return await _run_worker(
                        _handle_get_session_status, args_st, caller_client_id
                    )
                return _handle_get_session_status(args_st, caller_client_id)

            if name == "reset_session":
                return await _run_worker(
                    _handle_reset_session, ResetSession(**arguments), caller_client_id
                )

            if name == "list_dumps":
                return await _run_worker(_handle_list_dumps, arguments)

            if name == "open_cdb_dump":
                return await _run_open_handler(
                    _handle_open_cdb_dump, arguments, caller_client_id
                )

            if name == "open_cdb_remote":
                return await _run_open_handler(
                    _handle_open_cdb_remote, arguments, caller_client_id
                )

            if name == "open_kd_session":
                return await _run_open_handler(
                    _handle_open_kd_session, arguments, caller_client_id
                )

            if name == "open_kd_dump":
                return await _run_open_handler(
                    _handle_open_kd_dump, arguments, caller_client_id
                )

            if name == "run_command":
                return await _run_worker(
                    _handle_run_command, RunCommand(**arguments), caller_client_id
                )

            if name == "close_session":
                return await _run_worker(
                    _handle_close_session, CloseSession(**arguments), caller_client_id
                )

            if name == "send_ctrl_break":
                return _handle_send_ctrl_break(
                    SendCtrlBreak(**arguments), caller_client_id
                )

            if name == "wait_for_break":
                return await _handle_wait_for_break(
                    WaitForBreak(**arguments), caller_client_id
                )

            if name == "get_session_history":
                return _handle_get_session_history(
                    GetSessionHistory(**arguments), caller_client_id
                )

            if name == "read_session_log":
                return await _run_worker(
                    _handle_read_session_log, ReadSessionLog(**arguments)
                )

            raise MCPError(INVALID_PARAMS, f"Unknown tool: {name}")

        except MCPError:
            raise
        except (CommandPolicyError, SessionRegistryError) as e:
            raise MCPError(INVALID_PARAMS, str(e))
        except DebuggerError as e:
            raise MCPError(INTERNAL_ERROR, f"Error executing tool {name}: {e}")
        except Exception as e:
            tb = traceback.format_exc()
            raise MCPError(INTERNAL_ERROR, f"Error executing tool {name}: {e}\n{tb}")

    # -- Tool Handlers --------------------------------------------------------

    def _session_header(managed: ManagedSession) -> str:
        eff_sym = getattr(managed.debugger, "_explicit_sympath", None)
        if getattr(managed.debugger, "_local_symbol", False):
            sym_note = f"local-only ({eff_sym})"
        elif eff_sym is not None:
            sym_note = eff_sym
        elif sympath is not None:
            sym_note = sympath
        else:
            env_sym = (os.environ.get("_NT_SYMBOL_PATH") or "").strip()
            sym_note = f"env ({env_sym})" if env_sym else "env"
        bug_tag = " | BUGCHECK" if getattr(managed.debugger, "_bugcheck_detected", False) else ""
        return (
            f"session_id: {managed.session_id} | {managed.kind}/{managed.mode} | "
            f"pid: {managed.debugger.pid} | symbols: {sym_note}{bug_tag}\n"
            f"target: {managed.target}\n\n"
        )

    def _auto_resume_note() -> str:
        if not session_manager.auto_resume_on_idle:
            return ""
        return (
            f"; Auto-resume-on-idle: ON (clean halted targets with no breakpoints & no memory "
            f"writes auto-run 'g' after {session_manager.session_idle_timeout}s idle)"
        )

    def _handle_list_sessions() -> list[TextContent]:
        snapshots = session_manager.list_sessions()
        if not snapshots:
            return [
                TextContent(
                    type="text",
                    text=(
                        f"No active sessions. (Server idle preemption timeout: "
                        f"{session_manager.session_idle_timeout}s; history cap: "
                        f"{session_manager.history_max_bytes // (1024 * 1024)} MiB/session"
                        f"{_auto_resume_note()})"
                    ),
                )
            ]

        lines = [
            f"Active/Retained Sessions ({len(snapshots)}) | "
            f"Idle Preemption Timeout: {session_manager.session_idle_timeout}s"
            f"{_auto_resume_note()}:\n"
        ]
        for idx, s in enumerate(snapshots, start=1):
            used_mb = s["history_used_bytes"] / (1024 * 1024)
            max_mb = s["history_max_bytes"] / (1024 * 1024)
            preempt_tag = (
                "PREEMPTABLE (call close_session first, then open_*)"
                if s["preemptable"]
                else "ACTIVE (protected)"
            )
            busy_detail = ""
            if s.get("active_command"):
                busy_detail = (
                    f" | active_cmd: {s['active_command']!r} ({s['command_elapsed_seconds']}s)"
                )
            mem_detail = ""
            if s.get("target_memory_modified"):
                mem_detail = " | memory_modified: True (auto-resume blocked)"
            sym_tag = " | symbols: local-only" if s.get("local_symbol") else ""
            bug_tag = " | BUGCHECK DETECTED" if s.get("bugcheck_detected") else ""
            lines.append(
                f"{idx}. session_id: {s['session_id']} | {s['kind']}/{s['mode']} | "
                f"phase: {s['state']}{busy_detail} | pid: {s['pid']}{sym_tag}{bug_tag}\n"
                f"   target: {s['target']} | label: {s['label']}{mem_detail}\n"
                f"   last_request: {s['last_request_at']} (idle {s['idle_seconds']}s / {s['preempt_timeout_seconds']}s) -> {preempt_tag}\n"
                f"   history_buffer: {s['history_entries']} entries ({used_mb:.2f} / {max_mb:.2f} MiB)\n"
                f"   log_path: {s['log_path'] or 'disabled'}"
            )
        return [TextContent(type="text", text="\n".join(lines))]

    def _handle_get_session_status(
        args: GetSessionStatus, caller_client_id: Optional[str]
    ) -> list[TextContent]:
        managed = session_manager.get_for_inspection(
            args.session_id, caller_client_id=caller_client_id
        )
        exec_fn = getattr(managed.debugger, "get_execution_status", None)
        if callable(exec_fn):
            st = exec_fn(probe_prompt=args.probe_prompt)
        else:
            st = {
                "session_id": managed.session_id,
                "pid": managed.debugger.pid,
                "phase": managed.runtime_state_label,
                "is_busy": False,
                "target_running": managed.debugger.target_running,
                "diagnosis": "Basic status ready.",
            }
        st["idle_seconds_since_last_request"] = round(managed.idle_seconds(), 1)
        st["preempt_timeout_seconds"] = session_manager.session_idle_timeout
        st["auto_resume_on_idle"] = session_manager.auto_resume_on_idle
        st_clean = {
            k: v for k, v in st.items()
            if v is not None and not (k == "probe_performed" and v is False)
        }
        return [
            TextContent(
                type="text",
                text=json.dumps(st_clean, ensure_ascii=False, separators=(",", ":")),
            )
        ]

    def _handle_reset_session(
        args: ResetSession, caller_client_id: Optional[str]
    ) -> list[TextContent]:
        msg = session_manager.reset_session(
            args.session_id,
            caller_client_id=caller_client_id,
            mode=args.mode,
            timeout_seconds=args.timeout_seconds,
        )
        return [TextContent(type="text", text=msg)]

    def _handle_list_dumps(arguments: dict) -> list[TextContent]:
        args = ListDumps(**arguments)
        directory = args.directory_path or get_local_dumps_path()
        if directory is None:
            raise MCPError(
                INVALID_PARAMS,
                "No directory_path specified and no default CrashDumps folder found.",
            )
        if not os.path.exists(directory) or not os.path.isdir(directory):
            raise MCPError(INVALID_PARAMS, f"Directory not found: {directory}")

        pattern = (
            os.path.join(directory, "**", "*.*dmp")
            if args.recursive
            else os.path.join(directory, "*.*dmp")
        )
        dump_files = sorted(glob.glob(pattern, recursive=args.recursive))
        if not dump_files:
            return [
                TextContent(type="text", text=f"No crash dump files (*.*dmp) found in {directory}")
            ]

        text = f"Found {len(dump_files)} crash dump file(s) in {directory}:\n\n"
        for i, dump_file in enumerate(dump_files):
            try:
                size_mb = round(os.path.getsize(dump_file) / (1024 * 1024), 2)
            except OSError:
                size_mb = "unknown"
            text += f"{i + 1}. {dump_file} ({size_mb} MB)\n"
        return [TextContent(type="text", text=text)]

    def _handle_open_cdb_dump(arguments: dict, *, client_id: Optional[str], cleanup: ExitStack):
        args = OpenCdbDump(**arguments)
        target_key = session_manager.check_target_conflict("cdb", "dump", args.dump_path, reserve=True)
        effective = _effective_timeout(args.timeout_seconds, CDB_DUMP_OPEN_TIMEOUT, timeout)
        session_id: Optional[str] = None
        s_logger = None
        s_history = None

        try:
            session_id = session_manager.new_session_id("cdb")
            s_logger, s_history = session_manager.prepare_session_resources(session_id)
            dbg = CDBSession(
                session_id=session_id,
                dump_path=args.dump_path,
                cdb_path=cdb_path,
                sympath=sympath,
                timeout=effective,
                verbose=verbose,
                auto_dump_dir_symbols=auto_dump_dir_symbols,
                local_symbol=args.local_symbol,
                session_logger=s_logger,
                history_buffer=s_history,
                on_exit_callback=session_manager.mark_exited,
            )
        except BaseException as e:
            session_manager.release_pending_target(target_key)
            if session_id is not None:
                session_manager.release_pending_session_id(session_id)
            if s_history is not None:
                s_history.clear()
            if s_logger is not None:
                s_logger.close()
            if isinstance(e, Exception):
                raise MCPError(INTERNAL_ERROR, f"Failed to open cdb dump session: {e}")
            raise

        managed = _register_managed(
            session_id=session_id,
            kind="cdb",
            mode="dump",
            target=args.dump_path,
            label=args.label or f"dump {args.dump_path}",
            debugger=dbg,
            history=s_history,
            logger=s_logger,
            owner_client_id=client_id,
        )
        cleanup.callback(
            session_manager.close_session, session_id, resume=False, is_rollback=True
        )

        results = [_session_header(managed)]

        crash_info = dbg.send_command(".lastevent", timeout=effective, history_kind="triage")
        results.append("### Crash Information\n```\n" + "\n".join(crash_info) + "\n```\n\n")
        analysis = dbg.send_command("!analyze -v", timeout=effective, history_kind="triage")
        last_seq = dbg.history.stats()["last_seq"]
        results.append(
            "### Crash Analysis\n```\n"
            + _format_command_lines(analysis, session_id=session_id, seq=last_seq)
            + "\n```\n\n"
        )
        results.extend(_optional_sections(dbg, args, effective))
        return [TextContent(type="text", text="".join(results))]

    def _handle_open_cdb_remote(arguments: dict, *, client_id: Optional[str], cleanup: ExitStack):
        args = OpenCdbRemote(**arguments)
        target_key = session_manager.check_target_conflict("cdb", "remote", args.connection_string, reserve=True)
        effective = _effective_timeout(args.timeout_seconds, CDB_REMOTE_OPEN_TIMEOUT, timeout)
        session_id: Optional[str] = None
        s_logger = None
        s_history = None

        try:
            session_id = session_manager.new_session_id("cdb")
            s_logger, s_history = session_manager.prepare_session_resources(session_id)
            dbg = CDBSession(
                session_id=session_id,
                remote_connection=args.connection_string,
                cdb_path=cdb_path,
                sympath=sympath,
                timeout=effective,
                verbose=verbose,
                local_symbol=args.local_symbol,
                session_logger=s_logger,
                history_buffer=s_history,
                on_exit_callback=session_manager.mark_exited,
            )
        except BaseException as e:
            session_manager.release_pending_target(target_key)
            if session_id is not None:
                session_manager.release_pending_session_id(session_id)
            if s_history is not None:
                s_history.clear()
            if s_logger is not None:
                s_logger.close()
            if isinstance(e, Exception):
                raise MCPError(INTERNAL_ERROR, f"Failed to open cdb remote session: {e}")
            raise

        running = dbg.target_running
        managed = _register_managed(
            session_id=session_id,
            kind="cdb",
            mode="remote",
            target=args.connection_string,
            label=args.label or f"remote {args.connection_string}",
            debugger=dbg,
            history=s_history,
            logger=s_logger,
            owner_client_id=client_id,
        )
        cleanup.callback(
            session_manager.close_session, session_id, resume=None, is_rollback=True
        )

        results = [_session_header(managed)]
        if running and not args.break_in:
            results.append(
                "### Target State\n"
                "The target is running, and this open left it running. "
                "Any `run_command` breaks in automatically first; `send_ctrl_break` halts it, "
                "and `wait_for_break` waits for a stop.\n\n"
            )
            return [TextContent(type="text", text="".join(results))]

        if running:
            results.append(
                "### Target State\n"
                "The target was running on attach; initial triage broke into it and left it stopped.\n\n"
            )

        target_info = dbg.send_command("!peb", timeout=effective, history_kind="triage")
        results.append("### Target Process Information\n```\n" + "\n".join(target_info) + "\n```\n\n")
        registers = dbg.send_command("r", timeout=effective, history_kind="triage")
        results.append("### Current Registers\n```\n" + "\n".join(registers) + "\n```\n\n")
        results.extend(_optional_sections(dbg, args, effective))
        return [TextContent(type="text", text="".join(results))]

    def _handle_open_kd_session(arguments: dict, *, client_id: Optional[str], cleanup: ExitStack):
        t_open_start = time.perf_counter()
        args = OpenKdSession(**arguments)
        target_key = session_manager.check_target_conflict("kd", "kernel", args.connection_string, reserve=True)
        effective = _effective_timeout(args.timeout_seconds, KD_OPEN_TIMEOUT, timeout)
        session_id: Optional[str] = None
        s_logger = None
        s_history = None

        try:
            session_id = session_manager.new_session_id("kd")
            s_logger, s_history = session_manager.prepare_session_resources(session_id)
            dbg = KDSession(
                session_id=session_id,
                kernel_connection=args.connection_string,
                kd_path=kd_path,
                sympath=sympath,
                timeout=effective,
                verbose=verbose,
                local_symbol=args.local_symbol,
                session_logger=s_logger,
                history_buffer=s_history,
                on_exit_callback=session_manager.mark_exited,
            )
        except BaseException as e:
            session_manager.release_pending_target(target_key)
            if session_id is not None:
                session_manager.release_pending_session_id(session_id)
            if s_history is not None:
                s_history.clear()
            if s_logger is not None:
                s_logger.close()
            if isinstance(e, Exception):
                raise MCPError(INTERNAL_ERROR, f"Failed to open kd session: {e}")
            raise

        managed = _register_managed(
            session_id=session_id,
            kind="kd",
            mode="kernel",
            target=args.connection_string,
            label=args.label or f"kernel {args.connection_string}",
            debugger=dbg,
            history=s_history,
            logger=s_logger,
            owner_client_id=client_id,
        )
        cleanup.callback(
            session_manager.close_session, session_id, resume=True, is_rollback=True
        )

        results = [_session_header(managed)]
        startup_summary = getattr(dbg, "startup_summary_lines", None)
        if startup_summary:
            results.append("```\n" + "\n".join(startup_summary) + "\n```\n\n")

        if args.include_registers:
            registers = dbg.send_command("r", timeout=effective, history_kind="triage")
            results.append("### Current Registers\n```\n" + "\n".join(registers) + "\n```\n\n")
        results.extend(_optional_sections(dbg, args, effective))

        total_open_ms = round((time.perf_counter() - t_open_start) * 1000.0, 2)
        s_logger.log_lifecycle("OPEN_DONE", f"total_open_ms={total_open_ms}")
        return [TextContent(type="text", text="".join(results))]

    def _handle_open_kd_dump(arguments: dict, *, client_id: Optional[str], cleanup: ExitStack):
        args = OpenKdDump(**arguments)
        target_key = session_manager.check_target_conflict("kd", "dump", args.dump_path, reserve=True)
        effective = _effective_timeout(args.timeout_seconds, KD_DUMP_OPEN_TIMEOUT, timeout)
        session_id: Optional[str] = None
        s_logger = None
        s_history = None

        try:
            session_id = session_manager.new_session_id("kd")
            s_logger, s_history = session_manager.prepare_session_resources(session_id)
            dbg = KDSession(
                session_id=session_id,
                dump_path=args.dump_path,
                kd_path=kd_path,
                sympath=sympath,
                timeout=effective,
                verbose=verbose,
                auto_dump_dir_symbols=auto_dump_dir_symbols,
                local_symbol=args.local_symbol,
                session_logger=s_logger,
                history_buffer=s_history,
                on_exit_callback=session_manager.mark_exited,
            )
        except BaseException as e:
            session_manager.release_pending_target(target_key)
            if session_id is not None:
                session_manager.release_pending_session_id(session_id)
            if s_history is not None:
                s_history.clear()
            if s_logger is not None:
                s_logger.close()
            if isinstance(e, Exception):
                raise MCPError(INTERNAL_ERROR, f"Failed to open kd dump session: {e}")
            raise

        managed = _register_managed(
            session_id=session_id,
            kind="kd",
            mode="dump",
            target=args.dump_path,
            label=args.label or f"kernel dump {args.dump_path}",
            debugger=dbg,
            history=s_history,
            logger=s_logger,
            owner_client_id=client_id,
        )
        cleanup.callback(
            session_manager.close_session, session_id, resume=False, is_rollback=True
        )

        results = [_session_header(managed)]

        target_info = dbg.send_command("vertarget", timeout=effective, history_kind="triage")
        results.append("### Kernel Target Information\n```\n" + "\n".join(target_info) + "\n```\n\n")
        analysis = dbg.send_command("!analyze -v", timeout=effective, history_kind="triage")
        last_seq = dbg.history.stats()["last_seq"]
        results.append(
            "### Crash Analysis\n```\n"
            + _format_command_lines(analysis, session_id=session_id, seq=last_seq)
            + "\n```\n\n"
        )
        results.extend(_optional_sections(dbg, args, effective))
        return [TextContent(type="text", text="".join(results))]

    def _handle_run_command(
        args: RunCommand, caller_client_id: Optional[str]
    ) -> list[TextContent]:
        validate_agent_command(args.command)

        managed = session_manager.get_for_command(
            args.session_id, caller_client_id=caller_client_id
        )
        dbg = managed.debugger
        default_to = KD_COMMAND_TIMEOUT if managed.kind == "kd" else CDB_COMMAND_TIMEOUT
        effective = _effective_timeout(args.timeout_seconds, default_to, timeout)

        output = dbg.send_command(args.command, timeout=effective, history_kind="command")
        managed.touch()
        last_seq = dbg.history.stats()["last_seq"]
        duration_ms = dbg.last_command_timings_ms.get(
            "fast_1b_total_ms", dbg.last_command_timings_ms.get("total_ms", 0.0)
        )
        formatted = _format_command_lines(output, session_id=managed.session_id, seq=last_seq)
        text = f"[seq=#{last_seq} {duration_ms:.0f}ms] {args.command}\n```\n{formatted}\n```"
        return [TextContent(type="text", text=text)]

    def _handle_close_session(
        args: CloseSession, caller_client_id: Optional[str]
    ) -> list[TextContent]:
        closed_record = session_manager.close_session(
            args.session_id,
            caller_client_id=caller_client_id,
            resume=args.resume,
        )
        close_ms = closed_record.debugger.close_timings_ms.get("total_close_ms", 0.0)
        bug_note = ""
        if (
            closed_record.debugger.is_live_session
            and getattr(closed_record.debugger, "_bugcheck_detected", False)
            and args.resume is not False
        ):
            bug_note = (
                " Target was in bugcheck state: sent 'g' without Ctrl-B break-in and gave an "
                "uninterrupted window for crash-dump write / reboot."
            )
        return [
            TextContent(
                type="text",
                text=(
                    f"Successfully closed {closed_record.kind} session {args.session_id} "
                    f"({closed_record.label}) in {close_ms:.1f}ms and freed its in-memory history buffer."
                    f"{bug_note}"
                ),
            )
        ]

    def _handle_send_ctrl_break(
        args: SendCtrlBreak, caller_client_id: Optional[str]
    ) -> list[TextContent]:
        managed = session_manager.get_for_command(
            args.session_id,
            caller_client_id=caller_client_id,
            require_live=True,
            action_desc="break into",
        )
        channels = managed.debugger.send_ctrl_break()
        chan_note = "+".join(channels) if isinstance(channels, list) else "CTRL_BREAK_EVENT"
        return [
            TextContent(
                type="text",
                text=f"Sent break-in ({chan_note}) to session {args.session_id} ({managed.label}).",
            )
        ]

    async def _handle_wait_for_break(
        args: WaitForBreak, caller_client_id: Optional[str]
    ) -> list[TextContent]:
        managed = session_manager.get_for_command(
            args.session_id,
            caller_client_id=caller_client_id,
            require_live=True,
            action_desc="wait on",
        )
        wait = (
            args.timeout_seconds
            if args.timeout_seconds and args.timeout_seconds > 0
            else WAIT_FOR_BREAK_TIMEOUT
        )
        output = await _run_worker(managed.debugger.wait_for_break, timeout=wait)
        managed.touch()
        if not output:
            return [
                TextContent(type="text", text="Target stopped (no output).")
            ]
        last_seq = managed.history.stats()["last_seq"]
        formatted = _format_command_lines(output, session_id=args.session_id, seq=last_seq)
        return [
            TextContent(
                type="text",
                text=f"seq=#{last_seq} target stopped:\n```\n{formatted}\n```",
            )
        ]

    def _handle_get_session_history(
        args: GetSessionHistory, caller_client_id: Optional[str]
    ) -> list[TextContent]:
        managed = session_manager.get_for_inspection(
            args.session_id, caller_client_id=caller_client_id
        )
        stats = managed.history.stats()
        used_mb = stats["used_bytes"] / (1024 * 1024)
        max_mb = stats["max_bytes"] / (1024 * 1024)
        header = (
            f"History {args.session_id}: {used_mb:.2f}/{max_mb:.0f}MiB, "
            f"#{stats['first_seq']}..#{stats['last_seq']} "
            f"({stats['retained_entries']} kept, {stats['evicted_entries']} evicted)"
        )

        if args.grep:
            matches = managed.history.search(
                args.grep, seq=args.seq, limit_lines=args.limit_lines
            )
            if not matches:
                return [
                    TextContent(
                        type="text",
                        text=f"No history lines matching {args.grep!r}.",
                    )
                ]
            lines = [f"{len(matches)} matches for {args.grep!r}:\n```"]
            for entry, line_no, text_line in matches:
                loc = f"#{entry.seq}:cmd" if line_no == 0 else f"#{entry.seq}:L{line_no}"
                lines.append(f"[{loc}] {text_line}")
            lines.append("```")
            return [TextContent(type="text", text="\n".join(lines))]

        if args.seq is not None:
            entry = managed.history.get_entry(args.seq)
            if entry is None:
                return [
                    TextContent(
                        type="text",
                        text=(
                            f"seq #{args.seq} not retained "
                            f"(range #{stats['first_seq']}..#{stats['last_seq']})."
                        ),
                    )
                ]
            ts_str = time.strftime("%H:%M:%S", time.localtime(entry.timestamp))
            all_lines = entry.output_text.splitlines() if entry.output_text else []
            total = len(all_lines)
            start = min(args.offset_line, total)
            end = min(start + args.limit_lines, total)
            sliced = "\n".join(all_lines[start:end])
            more = (
                f"\n... [{start}..{end}/{total}; next offset_line={end}]"
                if end < total
                else ""
            )
            body = (
                f"#{entry.seq} {ts_str} {entry.kind} {entry.status} {entry.duration_ms:.0f}ms "
                f"{entry.command or '(async)'}\n```\n{sliced}\n```{more}"
            )
            return [TextContent(type="text", text=body)]

        entries = managed.history.list_recent(args.last_n)
        if not entries:
            return [TextContent(type="text", text=f"{header}\n(no entries yet)")]

        summary_lines = [header]
        for e in entries:
            ts_str = time.strftime("%H:%M:%S", time.localtime(e.timestamp))
            first_line = ""
            if e.output_text:
                first_non_empty = next(
                    (ln.strip() for ln in e.output_text.splitlines() if ln.strip()), ""
                )
                if len(first_non_empty) > 60:
                    first_non_empty = first_non_empty[:57] + "..."
                first_line = f" -> {first_non_empty}"
            summary_lines.append(
                f"#{e.seq} {ts_str} {e.kind} {e.command or '(async)'} "
                f"({e.status} {e.duration_ms:.0f}ms {e.line_count}L){first_line}"
            )
        return [TextContent(type="text", text="\n".join(summary_lines))]

    def _handle_read_session_log(args: ReadSessionLog) -> list[TextContent]:
        try:
            path, lines = read_session_log_file(
                log_dir,
                args.session_id,
                lines=args.lines,
                grep=args.grep,
                compact=not args.raw,
                include_ts=args.include_ts,
            )
        except (ValueError, FileNotFoundError) as e:
            raise MCPError(INVALID_PARAMS, str(e))
        what = f"matching {args.grep!r}" if args.grep else "lines"
        if args.raw:
            body = "\n".join(lines)
            text = f"Session log [{args.session_id}] ({path}), newest {len(lines)} lines:\n```\n{body}\n```"
        else:
            text = (
                f"Log [{args.session_id}] ({len(lines)} {what}):\n```\n"
                + "\n".join(lines)
                + "\n```"
            )
        return [TextContent(type="text", text=text)]

    mcp_server = Server(
        "windbg-mcp",
        on_list_tools=on_list_tools,
        on_call_tool=on_call_tool,
    )
    return mcp_server, session_manager


def create_http_asgi_app(
    *,
    cdb_path: Optional[str] = None,
    kd_path: Optional[str] = None,
    sympath: Optional[str] = None,
    timeout: int = 60,
    verbose: bool = False,
    auto_dump_dir_symbols: bool = True,
    log_dir: Optional[str] = "logs",
    session_idle_timeout: int = 300,
    history_max_bytes: int = DEFAULT_HISTORY_MAX_BYTES,
    symbol_server: str = DEFAULT_SYMBOL_SERVER_URL,
    symbol_server_enabled: bool = True,
    auto_resume_on_idle: bool = False,
):
    """Build the Starlette ASGI app serving Streamable HTTP on both ``/mcp`` and ``/mcp/``."""
    from starlette.applications import Starlette
    from starlette.responses import JSONResponse
    from starlette.types import Receive, Scope, Send

    server, manager = create_windbg_server(
        cdb_path=cdb_path,
        kd_path=kd_path,
        sympath=sympath,
        timeout=timeout,
        verbose=verbose,
        auto_dump_dir_symbols=auto_dump_dir_symbols,
        log_dir=log_dir,
        session_idle_timeout=session_idle_timeout,
        history_max_bytes=history_max_bytes,
        symbol_server=symbol_server,
        symbol_server_enabled=symbol_server_enabled,
        auto_resume_on_idle=auto_resume_on_idle,
    )

    session_manager = StreamableHTTPSessionManager(
        app=server,
        json_response=True,
    )

    @asynccontextmanager
    async def lifespan(_app: Starlette):
        async with session_manager.run():
            try:
                yield
            finally:
                manager.shutdown_all()

    starlette_app = Starlette(debug=verbose, lifespan=lifespan)

    async def root_asgi(scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "lifespan":
            await starlette_app(scope, receive, send)
            return
        if scope["type"] == "http":
            path = scope.get("path", "")
            if path == "/mcp" or path == "/mcp/" or path.startswith("/mcp/"):
                await session_manager.handle_request(scope, receive, send)
                return
            if path == "/health":
                resp = JSONResponse(
                    {
                        "status": "ok",
                        "active_sessions": len(manager.list_sessions()),
                        "session_idle_timeout": session_idle_timeout,
                        "sympath": manager.sympath,
                        "auto_resume_on_idle": manager.auto_resume_on_idle,
                    }
                )
                await resp(scope, receive, send)
                return
        await starlette_app(scope, receive, send)

    return root_asgi, manager


async def serve_http(
    *,
    host: str = "127.0.0.1",
    port: int = 8000,
    cdb_path: Optional[str] = None,
    kd_path: Optional[str] = None,
    sympath: Optional[str] = None,
    timeout: int = 60,
    verbose: bool = False,
    auto_dump_dir_symbols: bool = True,
    log_dir: Optional[str] = "logs",
    session_idle_timeout: int = 300,
    history_max_bytes: int = DEFAULT_HISTORY_MAX_BYTES,
    symbol_server: str = DEFAULT_SYMBOL_SERVER_URL,
    symbol_server_enabled: bool = True,
    auto_resume_on_idle: bool = False,
) -> None:
    import uvicorn

    app, manager = create_http_asgi_app(
        cdb_path=cdb_path,
        kd_path=kd_path,
        sympath=sympath,
        timeout=timeout,
        verbose=verbose,
        auto_dump_dir_symbols=auto_dump_dir_symbols,
        log_dir=log_dir,
        session_idle_timeout=session_idle_timeout,
        history_max_bytes=history_max_bytes,
        symbol_server=symbol_server,
        symbol_server_enabled=symbol_server_enabled,
        auto_resume_on_idle=auto_resume_on_idle,
    )

    server_log(
        logging.INFO,
        "STARTUP",
        (
            f"HTTP MCP listening on http://{host}:{port}/mcp "
            f"(idle_timeout={session_idle_timeout}s, history={history_max_bytes // (1024 * 1024)}MiB, "
            f"sympath={manager.sympath!r}, auto_resume_on_idle={auto_resume_on_idle}, "
            f"log_dir={log_dir!r})"
        ),
    )

    config = uvicorn.Config(
        app, host=host, port=port, log_level="info" if verbose else "warning"
    )
    server_instance = uvicorn.Server(config)
    try:
        await server_instance.serve()
    finally:
        manager.shutdown_all()
