"""CLI entrypoint and package exports for windbg-mcp v2."""

from __future__ import annotations

import argparse
import asyncio
import logging

from .server import serve_http
from .session_logger import configure_server_logging, server_log
from .symbol_path import DEFAULT_SYMBOL_SERVER_URL, build_symbol_path

__version__ = "2.0.0"


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="windbg-mcp",
        description=(
            "WinDbg/CDB/KD Streamable HTTP MCP Server with idle preemption, "
            "session-scoped logging, locked --sympath, and 10 MiB in-memory history ring buffer."
        ),
    )
    parser.add_argument("--cdb-path", type=str, help="Custom path to cdb.exe")
    parser.add_argument("--kd-path", type=str, help="Custom path to kd.exe")
    parser.add_argument(
        "--sympath",
        dest="sympath",
        type=str,
        default=None,
        help=(
            "Explicit symbol search path passed via -y and _NT_SYMBOL_PATH override (with -sins). "
            "Plain local directories (e.g. C:\\sym or C:\\sym;D:\\sym2) are automatically expanded "
            "to srv*<dir>*<symbol-server> so missing PDBs download from Microsoft symbol server; "
            "explicit srv*/cache*/URL specs are passed through unchanged. "
            "Agents are strictly forbidden from running .sympath / .symfix commands."
        ),
    )
    parser.add_argument(
        "--symbol-server",
        type=str,
        default=DEFAULT_SYMBOL_SERVER_URL,
        help=(
            "Symbol server URL used when auto-wrapping plain local --sympath directories "
            f"as srv*<dir>*<URL> (default: {DEFAULT_SYMBOL_SERVER_URL})."
        ),
    )
    parser.add_argument(
        "--no-symbol-server",
        action="store_true",
        help=(
            "Keep plain local --sympath directories as local-only paths (no srv* wrapper "
            "or network symbol downloads added)."
        ),
    )
    parser.add_argument(
        "--auto-resume-on-idle",
        action="store_true",
        help=(
            "Enable idle auto-resume watchdog: once a live session has been idle for "
            "--session-idle-timeout seconds, if the target is stopped at the prompt with "
            "zero breakpoints ('bl' empty) and no debugger-issued memory/register write "
            "commands on record, automatically issue 'g' so the target machine keeps running. "
            "The session stays open and preemptable; breakpoints/memory-dirty sessions are skipped."
        ),
    )
    parser.add_argument(
        "--session-idle-timeout",
        type=int,
        default=300,
        help=(
            "Seconds without new requests before an existing session can be preempted "
            "(default: 300 = 5 minutes). Preemption requires closing the old session first."
        ),
    )
    parser.add_argument(
        "--history-mb",
        type=int,
        default=10,
        help="Per-session in-memory FIFO history ring buffer size in MiB (default: 10).",
    )
    parser.add_argument(
        "--log-dir",
        type=str,
        default="logs",
        help="Directory for per-session <session_id>.log files (default: ./logs).",
    )
    parser.add_argument(
        "--no-log-dir",
        action="store_true",
        help="Disable writing per-session disk log files.",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=60,
        help="Baseline command/connect timeout floor in seconds (default: 60).",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Echo per-line debugger traffic (tagged with [session_id]) to stderr.",
    )
    parser.add_argument(
        "--no-dump-dir-symbols",
        action="store_true",
        help="Disable automatic inclusion of a crash dump's folder in its symbol search path.",
    )
    parser.add_argument(
        "--host",
        type=str,
        default="127.0.0.1",
        help="Host address for HTTP server (default: 127.0.0.1).",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=8000,
        help="Port for HTTP server (default: 8000).",
    )
    return parser


def main(argv=None) -> None:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    configure_server_logging(verbose=args.verbose)

    auto_dump_dir_symbols = not args.no_dump_dir_symbols
    effective_log_dir = None if args.no_log_dir else args.log_dir
    history_max_bytes = max(1, args.history_mb) * 1024 * 1024

    effective_sympath = build_symbol_path(
        args.sympath,
        symbol_server=args.symbol_server,
        allow_network=not args.no_symbol_server,
    )

    try:
        asyncio.run(
            serve_http(
                host=args.host,
                port=args.port,
                cdb_path=args.cdb_path,
                kd_path=args.kd_path,
                sympath=effective_sympath,
                symbol_server=args.symbol_server,
                symbol_server_enabled=not args.no_symbol_server,
                auto_resume_on_idle=args.auto_resume_on_idle,
                timeout=args.timeout,
                verbose=args.verbose,
                auto_dump_dir_symbols=auto_dump_dir_symbols,
                log_dir=effective_log_dir,
                session_idle_timeout=args.session_idle_timeout,
                history_max_bytes=history_max_bytes,
            )
        )
    except KeyboardInterrupt:
        server_log(logging.INFO, "SHUTDOWN", "Server stopped cleanly (Ctrl+C)")
