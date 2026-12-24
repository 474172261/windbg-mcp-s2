import asyncio
import os
import shutil
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from windbg_mcp.cdb_session import CDBSession
from windbg_mcp.debug_session import (
    ABORT_RESYNC_TIMEOUT,
    DebuggerError,
    DebuggerSession,
    build_debugger_args,
)
from windbg_mcp.history_buffer import SessionHistoryBuffer
from windbg_mcp.kd_session import KDSession
from windbg_mcp.server import create_windbg_server
from windbg_mcp.session_logger import SessionLogger
from windbg_mcp.symbol_path import (
    build_local_symbol_path,
    resolve_session_symbols,
)


class FakeProc:
    def __init__(self, pid=4321):
        self.pid = pid
        self.alive = True
        self.signals = []
        self.stdin = MagicMock()
        self.on_signal = None

    def poll(self):
        return None if self.alive else 0

    def send_signal(self, sig):
        self.signals.append(sig)
        if self.on_signal:
            self.on_signal()

    def wait(self, timeout=None):
        return 0


def make_bare_real_debugger(tmp_dir, session_id="k1a2", is_live=True):
    dbg = object.__new__(DebuggerSession)
    dbg.session_id = session_id
    dbg.debugger_path = "kd.exe"
    dbg.launch_args = ["kd.exe"]
    dbg.timeout = 30
    dbg.verbose = False
    dbg.is_live_session = is_live
    dbg._engine_is_local = True
    dbg._supports_pipe_ctrl_f_break = True
    dbg.resume_on_close = True
    dbg._found_running = True
    dbg.pid = 4321
    dbg.process = FakeProc()
    dbg._debugger_exited = False
    dbg._closing = False
    dbg._cancel_requested = False
    dbg._target_running = False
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
    dbg._desynced = False
    dbg._desync_reason = None
    dbg._bugcheck_detected = False
    dbg._local_symbol = False
    dbg.lock = threading.Lock()
    dbg._io_lock = threading.RLock()
    dbg._stdin_lock = threading.Lock()
    dbg.ready_event = threading.Event()
    dbg._expected_marker = None
    dbg._marker_seq = 0
    dbg._marker_nonce = "testnonce"
    dbg.output_lines = []
    dbg.last_command_timings_ms = {}
    dbg.startup_timings_ms = {}
    dbg.close_timings_ms = {}
    dbg._log_active = False
    dbg._log_path = None
    dbg._log_offset = 0
    dbg._abandoned_log_markers = []
    dbg._on_exit_callback = None
    dbg.logger = SessionLogger(session_id, log_dir=None, verbose=False)
    dbg.history = SessionHistoryBuffer()
    return dbg


class TestLocalSymbolMode(unittest.TestCase):
    def test_build_local_symbol_path_strips_network(self):
        self.assertEqual(
            build_local_symbol_path(
                r"srv*C:\test\x64\sym*https://msdl.microsoft.com/download/symbols"
            ),
            r"C:\test\x64\sym",
        )
        self.assertEqual(
            build_local_symbol_path(r"D:\extra;srv*C:\cache*https://msdl...;C:\extra2"),
            r"D:\extra;C:\cache;C:\extra2",
        )
        self.assertEqual(build_local_symbol_path(r"cache*C:\c;https://x"), r"C:\c")
        self.assertEqual(
            build_local_symbol_path("https://msdl.microsoft.com/download/symbols"), ""
        )
        # srv*<url> and srv**<url> without a local cache dir must NEVER leak http(s)://
        self.assertEqual(
            build_local_symbol_path("srv*https://msdl.microsoft.com/download/symbols"), ""
        )
        self.assertEqual(
            build_local_symbol_path("srv**https://msdl.microsoft.com/download/symbols"), ""
        )
        # Multi-cache chain preserves all local dirs and strips upstream URL
        self.assertEqual(
            build_local_symbol_path(r"srv*C:\c1*C:\c2*https://msdl.microsoft.com/download/symbols"),
            r"C:\c1;C:\c2",
        )
        # Case-insensitive dedup (normcase on nt lowercases)
        if os.name == "nt":
            self.assertEqual(
                build_local_symbol_path(r"C:\Sym;srv*c:\sym*https://msdl"), r"C:\Sym"
            )
            self.assertEqual(
                build_local_symbol_path(r"C:\c1;D:\c2;srv*c:\c1*https://msdl"),
                r"C:\c1;D:\c2",
            )
        self.assertEqual(
            build_local_symbol_path(None, environ={"_NT_SYMBOL_PATH": r"srv*C:\env*https://x"}),
            r"C:\env",
        )
        self.assertEqual(
            build_local_symbol_path(None, environ={"_NT_SYMBOL_PATH": "srv*https://x"}),
            "",
        )

    def test_resolve_session_symbols_and_args(self):
        sym = r"srv*C:\sym*https://msdl"
        eff, explicit = resolve_session_symbols(sym, local_symbol=True)
        self.assertEqual(eff, r"C:\sym")
        self.assertTrue(explicit)
        args = build_debugger_args(
            "kd.exe", kernel_connection="net:port=1,key=a", symbols_path=eff,
            ignore_env_sympath=explicit,
        )
        self.assertIn("-sins", args)
        y_val = args[args.index("-y") + 1]
        self.assertEqual(y_val, r"C:\sym")
        self.assertNotIn("http", y_val)
        self.assertNotIn("srv*", y_val)

        # Non-local mode preserves original pass-through
        eff2, explicit2 = resolve_session_symbols(None, local_symbol=False)
        self.assertIsNone(eff2)
        self.assertFalse(explicit2)

    def _patched_session_init(self):
        def fake_base_init(
            self, *, session_id, debugger_path, launch_args, timeout, verbose=False,
            session_logger=None, history_buffer=None, explicit_sympath=None,
            local_symbol=False, on_exit_callback=None,
        ):
            self.session_id = session_id
            self.debugger_path = debugger_path
            self.launch_args = list(launch_args)
            self.timeout = timeout
            self.verbose = verbose
            self.logger = session_logger or SessionLogger(session_id, log_dir=None, verbose=False)
            self.history = history_buffer or SessionHistoryBuffer()
            self._explicit_sympath = explicit_sympath
            self._local_symbol = local_symbol
            self._on_exit_callback = on_exit_callback
            self.process = FakeProc()
            self.pid = self.process.pid
            self._debugger_exited = False
            self._closing = False
            self._target_running = False
            self._queued_break_risk = False
            self._op_phase = "idle_at_prompt"
            self._active_command = None
            self._active_op_started_at = None
            self._last_output_at = None
            self._last_output_line = ""
            self._reader_buffer = None
            self._reader_buffer_bytes = 0
            self._target_memory_modified = False
            self._last_memory_modify_command = None
            self._desynced = False
            self._desync_reason = None
            self._bugcheck_detected = False
            self.lock = threading.Lock()
            self._io_lock = threading.RLock()
        return fake_base_init

    def test_kd_and_cdb_local_symbol_real_init_and_respawn_preserved(self):
        tmp = tempfile.mkdtemp(prefix="wmp_locsym_")
        srv_sym = r"srv*C:\test\x64\sym*https://msdl.microsoft.com/download/symbols"
        try:
            with patch.object(DebuggerSession, "__init__", new=self._patched_session_init()), \
                 patch("windbg_mcp.kd_session.probe_kd_dx_capability", return_value=(True, (10, 0, 29708, 1000), "ok")):
                kd = KDSession(
                    session_id="ka01",
                    kernel_connection="net:port=50004,key=7.3.15.22",
                    kd_path=r"C:\test\x64\kd.exe",
                    sympath=srv_sym,
                    local_symbol=True,
                    session_logger=SessionLogger("ka01", log_dir=None),
                    history_buffer=SessionHistoryBuffer(),
                )
                args = kd.launch_args
                self.assertIn("-sins", args)
                y_val = args[args.index("-y") + 1]
                self.assertEqual(y_val, r"C:\test\x64\sym")
                self.assertEqual(kd._explicit_sympath, r"C:\test\x64\sym")
                self.assertTrue(kd.get_execution_status()["local_symbol"])

                # Hard-respawn must preserve local_symbol=True
                kd2 = kd.respawn()
                self.assertTrue(kd2._local_symbol)
                self.assertEqual(kd2._explicit_sympath, r"C:\test\x64\sym")
                self.assertIn("-sins", kd2.launch_args)

                # CDB dump with local_symbol prepends only local dump dir, no srv*
                with tempfile.NamedTemporaryFile(suffix=".dmp", delete=False) as tf:
                    dmp_path = tf.name
                try:
                    cdb = CDBSession(
                        session_id="cb02",
                        dump_path=dmp_path,
                        cdb_path=r"C:\test\x64\cdb.exe",
                        sympath=srv_sym,
                        local_symbol=True,
                        session_logger=SessionLogger("cb02", log_dir=None),
                        history_buffer=SessionHistoryBuffer(),
                    )
                    cy = cdb.launch_args[cdb.launch_args.index("-y") + 1]
                    self.assertNotIn("srv*", cy)
                    self.assertNotIn("http", cy)
                    self.assertIn(r"C:\test\x64\sym", cy)
                    self.assertIn("-sins", cdb.launch_args)
                finally:
                    os.remove(dmp_path)

                # Default local_symbol=False preserves original pass-through
                kd_plain = KDSession(
                    session_id="kc03",
                    kernel_connection="net:port=50005,key=7.3.15.22",
                    kd_path=r"C:\test\x64\kd.exe",
                    sympath=srv_sym,
                    session_logger=SessionLogger("kc03", log_dir=None),
                    history_buffer=SessionHistoryBuffer(),
                )
                self.assertEqual(kd_plain._explicit_sympath, srv_sym)
                self.assertIn(srv_sym, kd_plain.launch_args)

            # local_symbol=True when server had NO --sympath falls back to env _NT_SYMBOL_PATH stripped of srv*
            with patch.dict(os.environ, {"_NT_SYMBOL_PATH": r"srv*C:\envcache*https://msdl.microsoft.com/download/symbols"}, clear=False), \
                 patch.object(DebuggerSession, "__init__", new=self._patched_session_init()), \
                 patch("windbg_mcp.kd_session.probe_kd_dx_capability", return_value=(True, (10, 0, 29708, 1000), "ok")):
                kd_env = KDSession(
                    session_id="kd04",
                    kernel_connection="net:port=50006,key=7.3.15.22",
                    kd_path=r"C:\test\x64\kd.exe",
                    sympath=None,
                    local_symbol=True,
                    session_logger=SessionLogger("kd04", log_dir=None),
                    history_buffer=SessionHistoryBuffer(),
                )
                self.assertIn("-sins", kd_env.launch_args)
                ey = kd_env.launch_args[kd_env.launch_args.index("-y") + 1]
                self.assertEqual(ey, r"C:\envcache")

            # auto_dump_dir_symbols with sympath=None and local_symbol=False must preserve host _NT_SYMBOL_PATH
            env_srv = r"srv*C:\envcache*https://msdl.microsoft.com/download/symbols"
            with tempfile.NamedTemporaryFile(suffix=".dmp", delete=False) as tf:
                dmp_path2 = tf.name
            try:
                dmp_dir2 = os.path.dirname(os.path.abspath(dmp_path2))
                with patch.dict(os.environ, {"_NT_SYMBOL_PATH": env_srv}, clear=False), \
                     patch.object(DebuggerSession, "__init__", new=self._patched_session_init()), \
                     patch("windbg_mcp.kd_session.probe_kd_dx_capability", return_value=(True, (10, 0, 29708, 1000), "ok")):
                    cdb_env = CDBSession(
                        session_id="ce05",
                        dump_path=dmp_path2,
                        cdb_path=r"C:\test\x64\cdb.exe",
                        sympath=None,
                        local_symbol=False,
                        auto_dump_dir_symbols=True,
                        session_logger=SessionLogger("ce05", log_dir=None),
                        history_buffer=SessionHistoryBuffer(),
                    )
                    self.assertNotIn("-sins", cdb_env.launch_args)
                    self.assertEqual(
                        cdb_env.launch_args[cdb_env.launch_args.index("-y") + 1],
                        f"{dmp_dir2};{env_srv}",
                    )

                    kd_dmp_env = KDSession(
                        session_id="kf06",
                        dump_path=dmp_path2,
                        kd_path=r"C:\test\x64\kd.exe",
                        sympath=None,
                        local_symbol=False,
                        auto_dump_dir_symbols=True,
                        session_logger=SessionLogger("kf06", log_dir=None),
                        history_buffer=SessionHistoryBuffer(),
                    )
                    self.assertNotIn("-sins", kd_dmp_env.launch_args)
                    self.assertEqual(
                        kd_dmp_env.launch_args[kd_dmp_env.launch_args.index("-y") + 1],
                        f"{dmp_dir2};{env_srv}",
                    )

                    cdb_loc_env = CDBSession(
                        session_id="cg07",
                        dump_path=dmp_path2,
                        cdb_path=r"C:\test\x64\cdb.exe",
                        sympath=None,
                        local_symbol=True,
                        auto_dump_dir_symbols=True,
                        session_logger=SessionLogger("cg07", log_dir=None),
                        history_buffer=SessionHistoryBuffer(),
                    )
                    self.assertIn("-sins", cdb_loc_env.launch_args)
                    self.assertEqual(
                        cdb_loc_env.launch_args[cdb_loc_env.launch_args.index("-y") + 1],
                        rf"{dmp_dir2};C:\envcache",
                    )
            finally:
                os.remove(dmp_path2)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_open_tools_expose_local_symbol_schema(self):
        tmp = tempfile.mkdtemp(prefix="wmp_locsym_schema_")
        server, mgr = create_windbg_server(sympath=r"C:\sym", log_dir=tmp)
        try:
            from windbg_mcp.server_api import on_list_tools

            async def _check():
                res = await on_list_tools(None, None)
                tools = {t.name: t for t in res.tools}
                for name in ("open_kd_session", "open_kd_dump", "open_cdb_dump", "open_cdb_remote"):
                    props = tools[name].input_schema.get("properties", {})
                    self.assertIn("local_symbol", props, name)
                    self.assertEqual(props["local_symbol"].get("default"), False)
                self.assertNotIn("local_symbol", tools["run_command"].input_schema.get("properties", {}))
            asyncio.run(_check())
        finally:
            mgr.shutdown_all()
            shutil.rmtree(tmp, ignore_errors=True)


class TestTimeoutAndUnresponsiveRecovery(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="wmp_desync_")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_timeout_unresponsive_phase_and_bounded_abort_grace_and_recovery(self):
        dbg = make_bare_real_debugger(self.tmp)
        dbg._write_input = lambda text, doing, failure: None

        t0 = time.perf_counter()
        with self.assertRaises(DebuggerError) as ctx:
            dbg.send_command("slow_hanging_cmd", timeout=1)
        elapsed = time.perf_counter() - t0

        self.assertIn("timed out after 1 seconds", str(ctx.exception))
        # Must be cmd_timeout (1s) + bounded ABORT_RESYNC_TIMEOUT (2s), NOT old +10s grace
        self.assertLess(elapsed, 1.0 + ABORT_RESYNC_TIMEOUT + 0.8, f"Abort grace too long: {elapsed:.2f}s")
        self.assertTrue(dbg._desynced)
        st = dbg.get_execution_status()
        self.assertEqual(st["phase"], "unresponsive")
        self.assertTrue(st["is_busy"])
        self.assertFalse(st["target_running"])
        self.assertIn("reset_session", st["diagnosis"])
        self.assertTrue(any(e[0].status == "timeout" for e in dbg.history.search("slow_hanging_cmd")))

        # Simulate next command landing its marker -> clears unresponsive back to idle_at_prompt
        def fake_write_recover(text, doing, failure):
            if ".echo " in text:
                with dbg.lock:
                    dbg.output_lines = ["simulated output"]
                    dbg._expected_marker = None
                    dbg.ready_event.set()

        dbg._write_input = fake_write_recover
        out = dbg.send_command("k", timeout=2)
        self.assertIn("simulated output", out)
        self.assertFalse(dbg._desynced)
        self.assertEqual(dbg.get_execution_status()["phase"], "idle_at_prompt")

    def test_timeout_resync_success_does_not_mark_unresponsive(self):
        dbg = make_bare_real_debugger(self.tmp)
        dbg._write_input = lambda text, doing, failure: None

        def sig_cb():
            # Interrupt arrives with prompt -> simulate prompt echo marker arriving
            dbg.ready_event.set()

        dbg.process.on_signal = sig_cb
        with self.assertRaises(DebuggerError):
            dbg.send_command("hang_then_breaks", timeout=1)
        self.assertFalse(dbg._desynced)
        self.assertEqual(dbg.get_execution_status()["phase"], "idle_at_prompt")

    def test_probe_prompt_does_not_confuse_stuck_debugger_with_running_target(self):
        # Case 1: target NOT running, kd stuck -> phase unresponsive, target_running stays False
        dbg = make_bare_real_debugger(self.tmp)
        dbg._target_running = False
        dbg._op_phase = "unresponsive"
        dbg._desynced = True
        dbg._still_running = lambda probe_timeout=2.0: True
        st = dbg.get_execution_status(probe_prompt=True)
        self.assertTrue(st["probe_performed"])
        self.assertEqual(st["phase"], "unresponsive")
        self.assertFalse(st["target_running"])

        # Case 2: kd prompt answers -> recovers to idle_at_prompt and clears desync
        dbg._still_running = lambda probe_timeout=2.0: False
        st2 = dbg.get_execution_status(probe_prompt=True)
        self.assertEqual(st2["phase"], "idle_at_prompt")
        self.assertFalse(st2["target_running"])
        self.assertFalse(dbg._desynced)

        # Case 3: target WAS running, probe times out -> target_running
        dbg._target_running = True
        dbg._op_phase = "target_running"
        dbg._still_running = lambda probe_timeout=2.0: True
        st3 = dbg.get_execution_status(probe_prompt=True)
        self.assertEqual(st3["phase"], "target_running")
        self.assertTrue(st3["target_running"])

    def test_soft_reset_clears_cancel_requested_on_signal_failure(self):
        dbg = make_bare_real_debugger(self.tmp)
        dbg._deliver_break_signal = MagicMock(side_effect=DebuggerError("pipe broken"))

        ok, lines, _dt = dbg.soft_reset(timeout=1.0)
        self.assertFalse(ok)
        self.assertFalse(dbg._cancel_requested)
        self.assertTrue(any("break signal" in ln.lower() for ln in lines))

    def test_ulog_cursor_sync_skips_wait_for_prompt_and_dropped_abandoned_markers(self):
        dbg = make_bare_real_debugger(self.tmp)
        ulog_path = os.path.join(self.tmp, "session.ulog")
        with open(ulog_path, "wb") as f:
            f.write(b"\xff\xfe")
        dbg._log_path = ulog_path
        dbg._log_offset = 2
        dbg._log_active = True

        def append_ulog(text: str):
            with open(ulog_path, "ab") as f:
                f.write(text.encode("utf-16-le"))

        # Simulate an earlier aborted command whose marker was NEVER echoed to disk
        dbg._record_abandoned_log_marker("DROPPED_NEVER_ECHOED_MARKER")

        # Simulate `_wait_for_prompt` (e.g. after `g` or `probe_prompt`)
        def write_probe(text, doing, failure):
            marker = text.strip().split(".echo ", 1)[1]
            append_ulog(
                "0: kd> g\r\n"
                "Breakpoint 0 hit\r\n"
                "nt!NtClose:\r\n"
                f"0: kd> .echo {marker}\r\n"
                f"{marker}\r\n"
            )
            with dbg.lock:
                dbg._expected_marker = None
                dbg.ready_event.set()

        dbg._write_input = write_probe
        dbg._wait_for_prompt(timeout=2.0)
        self.assertEqual(len(dbg._abandoned_log_markers), 2)

        # Next command must skip past the probe marker despite the dropped earlier marker
        def write_cmd(text, doing, failure):
            cmd, marker = text.split("\n.echo ", 1)
            marker = marker.strip()
            append_ulog(
                f"0: kd> {cmd}\r\n"
                "rax=0000000012345678\r\n"
                "中文寄存器输出\r\n"
                f"0: kd> .echo {marker}\r\n"
                f"{marker}\r\n"
            )
            with dbg.lock:
                dbg.output_lines = ["pipe_fallback"]
                dbg._expected_marker = None
                dbg.ready_event.set()

        dbg._write_input = write_cmd
        out = dbg._send_marked("r", cmd_timeout=2)
        self.assertEqual(out, ["rax=0000000012345678", "中文寄存器输出"])
        self.assertEqual(dbg._abandoned_log_markers, [])

        # wait_for_break must also read UTF-16 output from .ulog and advance _log_offset
        dbg._target_running = True

        def write_wait(text, doing, failure):
            marker = text.strip().split(".echo ", 1)[1]
            append_ulog(
                "Breakpoint 1 hit 中文模块\r\n"
                "nt!NtClose:\r\n"
                f"0: kd> .echo {marker}\r\n"
                f"{marker}\r\n"
            )
            with dbg.lock:
                dbg.output_lines = ["garbled_pipe"]
                dbg._expected_marker = None
                dbg.ready_event.set()

        dbg._write_input = write_wait
        brk_out = dbg._wait_for_break_locked(timeout=2)
        self.assertEqual(brk_out, ["Breakpoint 1 hit 中文模块", "nt!NtClose:"])

        # Command after wait_for_break must NOT re-read the breakpoint output
        dbg._write_input = write_cmd
        out2 = dbg._send_marked("k", cmd_timeout=2)
        self.assertEqual(out2, ["rax=0000000012345678", "中文寄存器输出"])

    def test_send_command_uses_monotonic_next_seq_after_fifo_eviction(self):
        dbg = make_bare_real_debugger(self.tmp)
        dbg.logger = SessionLogger("k1a2", log_dir=self.tmp, verbose=False)
        dbg.history = SessionHistoryBuffer(max_bytes=1024)
        for i in range(15):
            dbg.history.record(kind="command", command=f"old_{i}", output_lines=["X" * 350])
        self.assertLess(dbg.history.entry_count, 5)
        self.assertEqual(dbg.history.next_seq, 16)

        def fake_write(text, doing, failure):
            with dbg.lock:
                dbg.output_lines = ["ok"]
                dbg._expected_marker = None
                dbg.ready_event.set()

        dbg._write_input = fake_write
        dbg.send_command("r", timeout=2)
        dbg.logger.close()

        log_text = open(os.path.join(self.tmp, "k1a2.log"), "r", encoding="utf-8").read()
        self.assertIn("#0016", log_text)
        self.assertEqual(dbg.history.next_seq, 17)


class TestBugcheckRelease(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="wmp_bugrel_")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_track_line_and_release_without_ctrl_b(self):
        dbg = make_bare_real_debugger(self.tmp)
        self.assertFalse(dbg._bugcheck_detected)
        dbg._track_line_state("nt!KeBugCheck2+0xc90")
        self.assertFalse(dbg._bugcheck_detected)
        dbg._track_line_state("*** Fatal System Error: 0x00000139")
        self.assertTrue(dbg._bugcheck_detected)
        st = dbg.get_execution_status()
        self.assertTrue(st["bugcheck_detected"])

        # Auto-resume must NEVER touch a bugchecked target even with bl empty and clean memory
        ok, reason = dbg.try_auto_resume_clean()
        self.assertFalse(ok)
        self.assertIn("bugcheck", reason.lower())

        writes = []
        dbg._write_raw_stdin = lambda data: writes.append(data)
        t0 = time.perf_counter()
        dbg._release_bugcheck_target(window_s=0.25)
        dt = time.perf_counter() - t0
        self.assertIn("g\n", writes)
        self.assertFalse(any("\x02" in w for w in writes), f"Must not send Ctrl-B on bugcheck release: {writes}")
        self.assertGreaterEqual(dt, 0.2)
        self.assertTrue(dbg.target_running)
        self.assertTrue(dbg._skip_graceful_wait)

        # shutdown() after bugcheck window must skip redundant 1.5s graceful process.wait()
        dbg._terminate_process = lambda: setattr(dbg.process, "alive", False)
        wait_called = []
        dbg.process.wait = lambda timeout=None: wait_called.append(timeout) or 0
        dbg._release_target = lambda: dbg._release_bugcheck_target(window_s=0.05)
        dbg.shutdown()
        self.assertEqual(wait_called, [])
        self.assertEqual(dbg.close_timings_ms["graceful_wait_ms"], 0.0)

        # Kernel reconnect banner or zero .bugcheck output clears stale bugcheck state
        dbg2 = make_bare_real_debugger(self.tmp)
        dbg2._track_line_state("*** Fatal System Error: 0x00000139")
        self.assertTrue(dbg2._bugcheck_detected)
        dbg2._track_line_state("Kernel Debugger connection established.")
        self.assertFalse(dbg2._bugcheck_detected)
        dbg2._track_line_state("*** Fatal System Error: 0x000000ef")
        self.assertTrue(dbg2._bugcheck_detected)
        dbg2._track_line_state("Bugcheck code 00000000")
        self.assertFalse(dbg2._bugcheck_detected)

        # Early exit when kd.exe itself exits (target left debugger / rebooted) returns promptly
        dbg = make_bare_real_debugger(self.tmp)
        dbg._write_raw_stdin = lambda data: writes.append(data)
        writes.clear()
        t_exit = time.perf_counter()
        orig_sleep = time.sleep

        def fake_sleep(s):
            dbg.process.alive = False
            orig_sleep(0.01)

        with patch("windbg_mcp.debug_session.time.sleep", side_effect=fake_sleep):
            dbg._release_bugcheck_target(window_s=5.0)
        self.assertLess(time.perf_counter() - t_exit, 0.5)

    def test_kd_release_dispatch_and_resume_false_respect(self):
        kd = object.__new__(KDSession)
        kd.is_live_session = True
        kd.resume_on_close = True
        kd._bugcheck_detected = True
        kd._release_bugcheck_target = MagicMock()
        kd._write_raw_stdin = MagicMock()

        KDSession._release_target(kd)
        kd._release_bugcheck_target.assert_called_once()
        kd._write_raw_stdin.assert_not_called()

        # resume=False explicitly leaves target stopped
        kd.resume_on_close = False
        kd._release_bugcheck_target.reset_mock()
        KDSession._release_target(kd)
        kd._release_bugcheck_target.assert_not_called()
        kd._write_raw_stdin.assert_called_with("\x02\n")

    def test_kd_startup_bugcheck_probe_sets_flag_on_attach_and_skips_errors(self):
        def make_kd_boot(bc_lines=None, raise_err=False):
            k = object.__new__(KDSession)
            k.session_id = "k77a"
            k.is_live_session = True
            k.timeout = 10
            k.process = FakeProc()
            k._debugger_exited = False
            k._closing = False
            k._connected_event = threading.Event()
            k._connected_event.set()
            k._bugcheck_detected = False
            k.startup_timings_ms = {}
            k.logger = SessionLogger("k77a", log_dir=None, verbose=False)
            k._wait_for_prompt = lambda timeout=None: None
            def fake_sm(cmd, to, pre=None, **kw):
                if raise_err:
                    raise DebuggerError("probe timeout")
                return bc_lines or ["0: kd> Bugcheck code 00000000"]
            k._send_marked = fake_sm
            return k

        k_crash = make_kd_boot(["0: kd> Bugcheck code 00000139", "Arguments ..."])
        KDSession._startup(k_crash)
        self.assertTrue(k_crash._bugcheck_detected)

        k_ok = make_kd_boot(["0: kd> Bugcheck code 00000000"])
        KDSession._startup(k_ok)
        self.assertFalse(k_ok._bugcheck_detected)

        k_err = make_kd_boot(raise_err=True)
        KDSession._startup(k_err)
        self.assertFalse(k_err._bugcheck_detected)

        # When target was running (already_at_prompt=False, broken in via CTRL_BREAK),
        # _startup() must execute ZERO extra commands (no `.bugcheck` probe).
        sent_cmds = []
        k_live = make_kd_boot()
        k_live._capturing_startup_banner = True
        k_live._startup_banner_lines = [
            "ExtensionGallery ExtensionRepository: Implicit",
            "Connected to target 192.168.115.133 on port 50004 on local IP 192.168.115.130.",
            "Symbol search path is: srv*C:\\test\\x64\\sym*https://msdl.microsoft.com/download/symbols",
            "Windows 10 Kernel Version 29716 MP (4 procs) Free x64",
            "Edition build lab: 29716.1001.amd64fre.rs_flight",
            "Kernel base = 0xfffff800`d1000000 PsLoadedModuleList = 0xfffff800`d1ee1c90",
            "System Uptime: 0 days 19:07:54.356",
            "*   You are seeing this message because you pressed either CTRL+C",
        ]
        probe_calls = {"n": 0}

        def fake_wait_running(timeout=None):
            probe_calls["n"] += 1
            if probe_calls["n"] == 1:
                raise DebuggerError("still running")
            return None

        k_live._wait_for_prompt = fake_wait_running
        k_live._abandon_marker = lambda: False
        k_live._send_marked = lambda cmd, *a, **kw: sent_cmds.append(cmd) or []
        KDSession._startup(k_live)
        self.assertEqual(sent_cmds, [])
        self.assertFalse(k_live._capturing_startup_banner)
        self.assertEqual(k_live.startup_timings_ms["attached_already_stopped"], 0.0)
        self.assertEqual(len(k_live.startup_summary_lines), 6)
        self.assertTrue(any("Symbol search path is:" in ln for ln in k_live.startup_summary_lines))
        self.assertTrue(any("Kernel Version 29716" in ln for ln in k_live.startup_summary_lines))
        self.assertFalse(any("ExtensionGallery" in ln for ln in k_live.startup_summary_lines))

    def test_open_kd_session_runs_no_commands_by_default_and_respects_include_registers(self):
        from mcp.types import CallToolRequestParams

        tmp = tempfile.mkdtemp(prefix="wmp_openkd_nocmd_")
        server, mgr = create_windbg_server(sympath=r"C:\sym", log_dir=tmp)
        sent_by_session = []

        class StubKD:
            is_live_session = True
            resume_on_close = True
            is_exited = False
            target_running = False
            pid = 4321
            _local_symbol = False
            _explicit_sympath = r"C:\sym"
            _bugcheck_detected = False
            close_timings_ms = {"total_close_ms": 1.0}

            def __init__(self, **kwargs):
                self.session_id = kwargs["session_id"]
                self.history = kwargs["history_buffer"]
                self.logger = kwargs["session_logger"]
                self.startup_summary_lines = [
                    "Connected to target 192.168.115.133 on port 50004 on local IP 192.168.115.130.",
                    "Windows 10 Kernel Version 29716 MP (4 procs) Free x64",
                ]
                self.commands = []
                sent_by_session.append(self.commands)

            def send_command(self, cmd, timeout=None, *, history_kind="command", record_history=True):
                self.commands.append(cmd)
                self.history.record(kind=history_kind, command=cmd, output_lines=[f"out:{cmd}"])
                return [f"out:{cmd}"]

            def shutdown(self):
                self.is_exited = True

        class C:
            session = type("S", (), {"_connection": type("X", (), {"session_id": "c1"})()})()
            request = None

        try:
            async def run():
                handler = server.get_request_handler("tools/call").handler
                with patch("windbg_mcp.server.KDSession", StubKD):
                    r1 = await handler(C(), CallToolRequestParams(
                        name="open_kd_session",
                        arguments={"connection_string": "net:port=50004,key=1.2.3.4"},
                    ))
                    txt1 = r1.content[0].text
                    self.assertIn("Kernel Version 29716", txt1)
                    self.assertNotIn("Current Registers", txt1)
                    self.assertEqual(sent_by_session[0], [])

                    r2 = await handler(C(), CallToolRequestParams(
                        name="open_kd_session",
                        arguments={
                            "connection_string": "net:port=50005,key=1.2.3.4",
                            "include_registers": True,
                        },
                    ))
                    txt2 = r2.content[0].text
                    self.assertIn("Current Registers", txt2)
                    self.assertEqual(sent_by_session[1], ["r"])

            asyncio.run(run())
        finally:
            mgr.shutdown_all()
            shutil.rmtree(tmp, ignore_errors=True)

    def test_hard_reset_preserves_bugcheck_detected_flag(self):
        from windbg_mcp.session_manager import SessionManager

        tmp = tempfile.mkdtemp(prefix="wmp_bcf_persist_")
        mgr = SessionManager(session_idle_timeout=300, log_dir=tmp)
        try:
            old_dbg = make_bare_real_debugger(tmp, "k88b")
            old_dbg._bugcheck_detected = True
            old_dbg.force_kill_only = lambda: None
            new_dbg = make_bare_real_debugger(tmp, "k88b")
            new_dbg._bugcheck_detected = False

            def fast_shutdown(d):
                d._closing = True
                d.process = None
                d._debugger_exited = True

            old_dbg.shutdown = lambda: fast_shutdown(old_dbg)
            new_dbg.shutdown = lambda: fast_shutdown(new_dbg)
            old_dbg.respawn = lambda: new_dbg
            logger, history = old_dbg.logger, old_dbg.history
            mgr.register(
                session_id="k88b", kind="kd", mode="kernel",
                target="net:port=50009,key=1.2.3.4", label="bc-persist",
                debugger=old_dbg, history=history, logger=logger, owner_client_id="c1",
            )
            mgr.reset_session("k88b", caller_client_id="c1", mode="hard")
            self.assertTrue(mgr._sessions["k88b"].debugger._bugcheck_detected)
        finally:
            mgr.shutdown_all()
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
