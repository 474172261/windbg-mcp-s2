import asyncio
import os
import shutil
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import AsyncMock, patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from windbg_mcp import main as cli_main
from windbg_mcp.debug_session import (
    DebuggerSession,
    breakpoint_list_has_entries,
    build_debugger_args,
    command_modifies_target_memory_or_regs,
)
from windbg_mcp.history_buffer import SessionHistoryBuffer
from windbg_mcp.session_logger import SessionLogger
from windbg_mcp.session_manager import SessionManager
from windbg_mcp.symbol_path import DEFAULT_SYMBOL_SERVER_URL, build_symbol_path


def make_bare_real_debugger(tmp_dir, session_id="k1a2", is_live=True, bl_lines=None):
    """Build a real DebuggerSession instance without spawning a subprocess, stubbing only
    low-level I/O so real send_command / try_auto_resume_clean / lock logic runs."""
    dbg = object.__new__(DebuggerSession)
    dbg.session_id = session_id
    dbg.debugger_path = "kd.exe"
    dbg.launch_args = ["kd.exe"]
    dbg.timeout = 30
    dbg.verbose = False
    dbg.is_live_session = is_live
    dbg.resume_on_close = True
    dbg.pid = 4321
    dbg.process = object()
    dbg._debugger_exited = False
    dbg._closing = False
    dbg._cancel_requested = False
    dbg._target_running = False
    dbg._found_running = True
    dbg._queued_break_risk = False
    dbg._op_phase = "idle_at_prompt"
    dbg._active_command = None
    dbg._active_op_started_at = None
    dbg._last_output_at = None
    dbg._last_output_line = ""
    dbg._reader_buffer = None
    dbg._reader_buffer_bytes = 0
    dbg._target_memory_modified = False
    dbg._last_memory_modify_command = None
    dbg.lock = threading.Lock()
    dbg._io_lock = threading.RLock()
    dbg._stdin_lock = threading.Lock()
    dbg.ready_event = threading.Event()
    dbg._expected_marker = None
    dbg.output_lines = []
    dbg.last_command_timings_ms = {}
    dbg.startup_timings_ms = {}
    dbg.close_timings_ms = {"total_close_ms": 1.0}
    dbg._log_active = False
    dbg._on_exit_callback = None
    dbg.logger = SessionLogger(session_id, log_dir=tmp_dir, verbose=False)
    dbg.history = SessionHistoryBuffer()

    state = {
        "running": False,
        "bl": list(bl_lines or []),
        "sent": [],
        "resume_count": 0,
        "probe_count": 0,
        "shutdown_called": False,
    }

    def fake_send_marked(cmd, cmd_timeout, preamble=None, **kw):
        state["sent"].append(cmd)
        if cmd.strip().lower() == "bl":
            return list(state["bl"])
        return []

    def fake_resume_target(cmd):
        state["sent"].append(cmd)
        state["resume_count"] += 1
        dbg._target_running = True
        return ["Target resumed with 'g'; it is running."]

    def fake_still_running(probe_timeout=2.0):
        state["probe_count"] += 1
        return state["running"]

    def fake_shutdown():
        state["shutdown_called"] = True
        dbg._closing = True
        dbg.process = None
        dbg._debugger_exited = True

    dbg._send_marked = fake_send_marked
    dbg._resume_target = fake_resume_target
    dbg._still_running = fake_still_running
    dbg.shutdown = fake_shutdown
    return dbg, state


class TestSymbolPath(unittest.TestCase):
    def test_plain_local_dir_wrapped_with_srv_and_msdl(self):
        expected = f"srv*C:\\test\\x64\\sym*{DEFAULT_SYMBOL_SERVER_URL}"
        self.assertEqual(build_symbol_path(r"C:\test\x64\sym"), expected)
        # Trailing semicolon (like current 18801 launch arg) is cleaned, not turned into ';;'
        self.assertEqual(build_symbol_path(r"C:\test\x64\sym;"), expected)
        self.assertEqual(build_symbol_path(f"  {expected}  "), expected)
        # Idempotency
        self.assertEqual(build_symbol_path(expected), expected)

    def test_multiple_local_dirs_and_custom_server(self):
        res = build_symbol_path(r"C:\cache; D:\extra ;", symbol_server="https://sym.corp.local/s")
        self.assertEqual(res, r"C:\cache;D:\extra;srv*C:\cache*https://sym.corp.local/s")
        # User directory priority preserved (C:\cache before D:\extra) and all local dirs ahead of srv*
        self.assertLess(res.index("C:\\cache"), res.index("D:\\extra"))
        self.assertLess(res.index("D:\\extra"), res.index("srv*"))

    def test_explicit_specs_pass_through_and_offline_mode(self):
        explicit = r"D:\local;srv*C:\sym*https://msdl.microsoft.com/download/symbols"
        self.assertEqual(build_symbol_path(explicit), explicit)
        self.assertEqual(
            build_symbol_path("cache*C:\\c;https://example.com/sym"),
            "cache*C:\\c;https://example.com/sym",
        )
        self.assertEqual(build_symbol_path("SRV*C:\\sym*http://x"), "SRV*C:\\sym*http://x")

        offline = build_symbol_path(r"C:\a;C:\b;", allow_network=False)
        self.assertEqual(offline, r"C:\a;C:\b")
        self.assertNotIn("srv*", offline.lower())

        self.assertIsNone(build_symbol_path(None))

    def test_build_debugger_args_and_cli_wiring(self):
        norm = build_symbol_path(r"C:\sym")
        args = build_debugger_args(
            r"C:\test\x64\kd.exe",
            kernel_connection="net:port=50004,key=7.3.15.22",
            symbols_path=norm,
            ignore_env_sympath=True,
        )
        self.assertIn("-sins", args)
        self.assertEqual(args[args.index("-y") + 1], norm)

        with patch("windbg_mcp.serve_http", new_callable=AsyncMock) as mock_serve:
            cli_main(
                [
                    "--sympath",
                    r"C:\sym;",
                    "--auto-resume-on-idle",
                    "--port",
                    "18899",
                ]
            )
            kwargs = mock_serve.call_args.kwargs
            self.assertEqual(kwargs["port"], 18899)
            self.assertEqual(kwargs["sympath"], norm)
            self.assertTrue(kwargs["auto_resume_on_idle"])
            self.assertTrue(kwargs["symbol_server_enabled"])

        with patch("windbg_mcp.serve_http", new_callable=AsyncMock) as mock_serve:
            cli_main(["--sympath", r"C:\sym", "--no-symbol-server", "--port", "18899"])
            self.assertEqual(mock_serve.call_args.kwargs["sympath"], r"C:\sym")
            self.assertFalse(mock_serve.call_args.kwargs["symbol_server_enabled"])

    def test_create_http_asgi_app_exposes_normalized_sympath_and_flag_in_health(self):
        from windbg_mcp.server import create_http_asgi_app

        tmp = tempfile.mkdtemp(prefix="wmp_sym_srv_")
        mgr = None
        try:
            app, mgr = create_http_asgi_app(
                sympath=r"C:\sym;",
                log_dir=tmp,
                auto_resume_on_idle=False,
            )
            captured = {}

            async def send(msg):
                if msg["type"] == "http.response.body":
                    captured["body"] = msg.get("body", b"")

            async def receive():
                return {"type": "http.request", "body": b"", "more_body": False}

            asyncio.run(app({"type": "http", "path": "/health", "method": "GET"}, receive, send))
            import json

            payload = json.loads(captured["body"].decode("utf-8"))
            self.assertEqual(payload["sympath"], f"srv*C:\\sym*{DEFAULT_SYMBOL_SERVER_URL}")
            self.assertFalse(payload["auto_resume_on_idle"])
        finally:
            if mgr:
                mgr.shutdown_all()
            shutil.rmtree(tmp, ignore_errors=True)


class TestMemoryWriteAndBreakpointParsers(unittest.TestCase):
    def test_command_modifies_target_memory_or_regs(self):
        dirty = [
            "eb 1000 90",
            "ew 1000 1234",
            "ed 1000 1",
            "ef 1000 1.0",
            "ep 1000 1",
            "epb 1000 90",
            "eq 1000 1",
            "ea 1000 1",
            "eu 1000 0041",
            "e 1000 90",
            "eza 1000 hi",
            "ezu 1000 hi",
            "f 1000 L10 90",
            "fp 1000 L10 90",
            "a 1000",
            "!eb 1000 90",
            "!eq 1000 1",
            ".readmem C:\\tmp\\patch.bin 1000 L10",
            "wrmsr 10 0",
            "ob 80 ff",
            "?? *(int*)0x1000 = 1",
            "?? *(int*)0x1000 += 1",
            "?? ++(*(int*)0x1000)",
            "r rax=0",
            "r rip = @rsp",
            "r $ip = 1000",
            "r $t0 = 1, rax = 2",
            "~2 eb 1000 90",
            "eb 1000 90; g",
            "bc 0; ed 1000 0",
            ".if (1) { eb 1000 90 }",
        ]
        for cmd in dirty:
            with self.subTest(cmd=cmd):
                self.assertTrue(command_modifies_target_memory_or_regs(cmd))

        clean = [
            "r",
            "r rax",
            "r $t0",
            "r $t0 = nt!PsActiveProcessHead",
            "r @$t1 = poi(@$t0)",
            "r $t0 = 1, $t19 = 2",
            "r $t1 = nt!PsActiveProcessHead; .for (r $t0 = poi(@$t1); (@$t0 != 0); r $t0 = poi(@$t0)) { .printf \"%p\", @$t0 }",
            "?? sizeof(nt!_EPROCESS)",
            "?? a == b",
            "?? a != b",
            "?? a <= b",
            "dx -g -u Debugger.Utility.Collections.FromListEntry(*(nt!_LIST_ENTRY*)&nt!PsActiveProcessHead, \"nt!_EPROCESS\", \"ActiveProcessLinks\").Select(p => new { Cid = p.UniqueProcessId })",
            "db 1000 L8",
            "dq 1000",
            "bl",
            "bp nt!Foo",
            "bu kernel32!HeapFree",
            "ba e1 1000",
            "bc *",
            "g",
            "k",
            "lm",
            "!process 0 0",
            ".echo eb 1000",
            "al",
            "as foo bar",
            "!analyze -v",
            "vertarget",
        ]
        for cmd in clean:
            with self.subTest(cmd=cmd):
                self.assertFalse(command_modifies_target_memory_or_regs(cmd))

    def test_breakpoint_list_has_entries(self):
        self.assertFalse(breakpoint_list_has_entries([]))
        self.assertFalse(breakpoint_list_has_entries(["1: kd> "]))
        self.assertFalse(breakpoint_list_has_entries(["0: kd> bl"]))
        self.assertFalse(breakpoint_list_has_entries(["", "0: kd>", "   "]))

        self.assertTrue(
            breakpoint_list_has_entries(
                ["0: kd>  0 e 00007ff9`f2ab8f00     0001 (0001)  0:**** KERNEL32!HeapFreeStub"]
            )
        )
        self.assertTrue(breakpoint_list_has_entries(["1: kd>", " 1 u kernel32!HeapFree"]))
        self.assertTrue(breakpoint_list_has_entries([" 2 b e1 00007ff9`f08945e0"]))


class TestAutoResumeSafetyAndWatchdog(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = tempfile.mkdtemp(prefix="wmp_autoresume_")
        self.managers = []

    def tearDown(self):
        for m in self.managers:
            m.shutdown_all()
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def _make_mgr(self, **kwargs):
        kwargs.setdefault("session_idle_timeout", 5)
        kwargs.setdefault("log_dir", self.tmp_dir)
        kwargs.setdefault("auto_resume_check_interval", 3600)
        mgr = SessionManager(**kwargs)
        self.managers.append(mgr)
        return mgr

    def _register(self, mgr, sid, dbg, owner="agent-A", now=1000.0):
        kind = "kd" if sid.startswith("k") else "cdb"
        mode = "kernel" if sid.startswith("k") else "remote"
        mgr.check_target_conflict(kind, mode, f"{sid}-target-{time.time_ns()}")
        return mgr.register(
            session_id=sid,
            kind=kind,
            mode=mode,
            target=f"{sid}-target-{time.time_ns()}",
            label="test",
            debugger=dbg,
            history=dbg.history,
            logger=dbg.logger,
            owner_client_id=owner,
            now=now,
        )

    def test_clean_idle_session_auto_resumes_without_touching_preemption_clock(self):
        mgr = self._make_mgr(auto_resume_on_idle=True)
        t0 = 1000.0
        dbg, st = make_bare_real_debugger(self.tmp_dir, "k11a")
        rec = self._register(mgr, "k11a", dbg, now=t0)

        # Before timeout: nothing happens
        self.assertEqual(mgr.auto_resume_idle_sessions(now=t0 + 4.9), [])
        self.assertEqual(st["resume_count"], 0)

        # After timeout: bl checked, g sent, last_request_at NOT touched
        res = mgr.auto_resume_idle_sessions(now=t0 + 5.1)
        self.assertEqual(len(res), 1)
        self.assertTrue(res[0]["resumed"])
        self.assertEqual(st["resume_count"], 1)
        self.assertIn("bl", st["sent"])
        self.assertTrue(dbg.target_running)
        self.assertEqual(rec.last_request_at, t0)
        self.assertEqual(len(dbg.history.search("auto-resume-on-idle: g")), 1)
        self.assertTrue(dbg.get_execution_status()["target_running"])

    def test_breakpoints_block_auto_resume_and_anchor_throttles_until_agent_activity(self):
        mgr = self._make_mgr(auto_resume_on_idle=True)
        t0 = 1000.0
        bp_line = ["0: kd>  0 e 00007ff9`f2ab8f00     0001 (0001)  0:**** KERNEL32!HeapFreeStub"]
        dbg, st = make_bare_real_debugger(self.tmp_dir, "k22b", bl_lines=bp_line)
        rec = self._register(mgr, "k22b", dbg, now=t0)

        res1 = mgr.auto_resume_idle_sessions(now=t0 + 10)
        self.assertEqual(len(res1), 1)
        self.assertFalse(res1[0]["resumed"])
        self.assertIn("breakpoints still present", res1[0]["reason"])
        self.assertEqual(st["resume_count"], 0)

        # Same idle period must NOT re-probe or re-run bl on subsequent ticks
        res2 = mgr.auto_resume_idle_sessions(now=t0 + 20)
        self.assertEqual(res2, [])
        self.assertEqual(st["sent"].count("bl"), 1)

        # Agent comes back, removes breakpoints -> new request timestamp -> fresh idle window
        state_ref = st
        state_ref["bl"] = []

        # Simulate agent touching session via get_for_command (runs bc * via debugger)
        mgr.get_for_command("k22b", caller_client_id="agent-A", now=t0 + 30)
        dbg.send_command("bc *", timeout=5)
        self.assertFalse(st["resume_count"])

        # Still inside new idle timeout window -> not yet resumed
        self.assertEqual(mgr.auto_resume_idle_sessions(now=t0 + 34), [])
        # Past new idle timeout -> bl now empty -> resumes
        res3 = mgr.auto_resume_idle_sessions(now=t0 + 36)
        self.assertEqual(len(res3), 1)
        self.assertTrue(res3[0]["resumed"])
        self.assertEqual(st["resume_count"], 1)

    def test_memory_or_register_writes_block_auto_resume(self):
        for idx, cmd in enumerate(["eb 1000 90", "r rax=123", "f 1000 L4 0"]):
            sid = f"k3a{idx}"
            mgr = self._make_mgr(auto_resume_on_idle=True, session_idle_timeout=5)
            dbg, st = make_bare_real_debugger(self.tmp_dir, sid)
            self._register(mgr, sid, dbg, now=1000.0)

            # Read-only command does not dirty; write command does
            dbg.send_command("db 1000 L8", timeout=5)
            self.assertFalse(dbg.get_execution_status()["target_memory_modified"])
            dbg.send_command(cmd, timeout=5)
            self.assertTrue(dbg.get_execution_status()["target_memory_modified"])

            res = mgr.auto_resume_idle_sessions(now=1010.0)
            self.assertEqual(len(res), 1)
            self.assertFalse(res[0]["resumed"])
            self.assertIn("memory/registers", res[0]["reason"])
            self.assertEqual(st["resume_count"], 0)
            self.assertNotIn("g", st["sent"])

    def test_dump_sessions_and_already_running_targets_not_resumed(self):
        mgr = self._make_mgr(auto_resume_on_idle=True)
        # Dump session
        d_dbg, d_st = make_bare_real_debugger(self.tmp_dir, "k44a", is_live=False)
        self._register(mgr, "k44a", d_dbg, now=1000.0)
        # Already running live session (even if internal flag stale or accurate)
        l_dbg, l_st = make_bare_real_debugger(self.tmp_dir, "k44b", is_live=True)
        l_st["running"] = True
        l_dbg._target_running = True
        self._register(mgr, "k44b", l_dbg, now=1000.0)

        res = mgr.auto_resume_idle_sessions(now=1100.0)
        self.assertEqual(len(res), 1)  # dump excluded entirely from candidates
        self.assertEqual(res[0]["session_id"], "k44b")
        self.assertFalse(res[0]["resumed"])
        self.assertIn("already running", res[0]["reason"])
        self.assertEqual(l_st["resume_count"], 0)
        self.assertNotIn("bl", l_st["sent"])
        self.assertEqual(d_st["probe_count"], 0)

    def test_disabled_flag_never_resumes_and_reset_hard_marks_dirty(self):
        mgr = self._make_mgr(auto_resume_on_idle=False)
        dbg, st = make_bare_real_debugger(self.tmp_dir, "k55a")
        self._register(mgr, "k55a", dbg, now=1000.0)
        self.assertEqual(mgr.auto_resume_idle_sessions(now=5000.0), [])
        self.assertEqual(st["probe_count"], 0)

        # Hard reset marks fresh engine memory-modified so orphaned 0xCC bytes never auto-resume
        mgr2 = self._make_mgr(auto_resume_on_idle=True, session_idle_timeout=5)
        old_dbg, old_st = make_bare_real_debugger(self.tmp_dir, "k55b")
        old_dbg.soft_reset = lambda timeout=6.0: (False, ["wedged"], 10.0)
        old_dbg.force_kill_only = lambda: setattr(old_dbg, "process", None)
        new_dbg, new_st = make_bare_real_debugger(self.tmp_dir, "k55b", bl_lines=[])
        new_dbg.logger.close()
        new_dbg.logger = old_dbg.logger
        new_dbg.pid = 5002
        old_dbg.respawn = lambda: new_dbg
        t_real = time.time()
        self._register(mgr2, "k55b", old_dbg, now=t_real)
        msg = mgr2.reset_session("k55b", caller_client_id="agent-A", mode="hard")
        self.assertIn("Hard reset completed", msg)
        self.assertTrue(new_dbg.get_execution_status()["target_memory_modified"])

        res = mgr2.auto_resume_idle_sessions(now=time.time() + 10)
        self.assertEqual(len(res), 1)
        self.assertFalse(res[0]["resumed"])
        self.assertEqual(new_st["resume_count"], 0)

    def test_background_watchdog_thread_runs_and_stops_cleanly(self):
        mgr = self._make_mgr(
            auto_resume_on_idle=True,
            session_idle_timeout=1,
            auto_resume_check_interval=0.1,
        )
        dbg, st = make_bare_real_debugger(self.tmp_dir, "k66c")
        self._register(mgr, "k66c", dbg, now=time.time() - 10.0)

        deadline = time.time() + 5.0
        while time.time() < deadline and st["resume_count"] < 1:
            time.sleep(0.05)

        self.assertGreaterEqual(st["resume_count"], 1)
        self.assertTrue(dbg.target_running)
        mgr.shutdown_all()
        self.assertIsNotNone(mgr._auto_resume_thread)
        self.assertFalse(mgr._auto_resume_thread.is_alive())
        self.assertTrue(st["shutdown_called"])

    def test_watchdog_skips_busy_retries_after_lock_contention_and_marks_unresponsive(self):
        mgr = self._make_mgr(auto_resume_on_idle=True, session_idle_timeout=5)
        t0 = 1000.0
        dbg, st = make_bare_real_debugger(self.tmp_dir, "k77a")
        self._register(mgr, "k77a", dbg, now=t0)

        # 1. Actively executing command must be skipped without locking the anchor
        dbg._op_phase = "busy_command"
        self.assertEqual(mgr.auto_resume_idle_sessions(now=t0 + 10), [])
        self.assertEqual(st["probe_count"], 0)
        dbg._op_phase = "idle_at_prompt"

        # 2. Transient lock contention must NOT lock the anchor; next tick retries and resumes
        orig_try = dbg.try_auto_resume_clean
        dbg.try_auto_resume_clean = lambda: (False, "session I/O lock is held by another operation")
        res_busy = mgr.auto_resume_idle_sessions(now=t0 + 11)
        self.assertEqual(len(res_busy), 1)
        self.assertFalse(res_busy[0]["resumed"])

        dbg.try_auto_resume_clean = orig_try
        res_retry = mgr.auto_resume_idle_sessions(now=t0 + 12)
        self.assertEqual(len(res_retry), 1)
        self.assertTrue(res_retry[0]["resumed"])
        self.assertEqual(st["resume_count"], 1)

        # 3. Expected halted target whose prompt probe times out is marked unresponsive, NOT target_running
        dbg2, st2 = make_bare_real_debugger(self.tmp_dir, "k77b")
        dbg2._target_running = False
        dbg2._desynced = False
        dbg2._desync_reason = None
        st2["running"] = True  # simulates prompt probe timing out
        self._register(mgr, "k77b", dbg2, now=t0)
        res_unresp = mgr.auto_resume_idle_sessions(now=t0 + 20)
        self.assertEqual(len(res_unresp), 1)
        self.assertFalse(res_unresp[0]["resumed"])
        self.assertIn("unresponsive", res_unresp[0]["reason"])
        self.assertFalse(dbg2._target_running)
        self.assertTrue(dbg2._desynced)


if __name__ == "__main__":
    unittest.main()
