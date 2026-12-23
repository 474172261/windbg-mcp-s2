import json
import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from windbg_mcp.debug_session import build_debugger_args
from windbg_mcp.kd_fast_commands import (
    _kd_capability_cache,
    dx_output_looks_failed,
    filter_and_format_dx_process_grid,
    parse_version_tuple,
    plan_fast_process_rewrite,
    probe_kd_dx_capability,
)
from windbg_mcp.session_manager import SessionManager


class RespawnableFakeDebugger:
    def __init__(self, session_id: str, pid: int = 1001, soft_ok: bool = False):
        self.session_id = session_id
        self.is_live_session = True
        self.resume_on_close = True
        self.target_running = False
        self.is_exited = False
        self.pid = pid
        self._soft_ok = soft_ok
        self._on_exit_callback = None
        self.killed = False
        self.close_timings_ms = {"total_close_ms": 5.0}
        self.logger = None
        self.history = None

    def get_execution_status(self, *, probe_prompt: bool = False) -> dict:
        return {
            "session_id": self.session_id,
            "pid": self.pid,
            "phase": "busy_command",
            "is_busy": True,
            "target_running": False,
            "queued_break_risk": False,
            "probe_performed": probe_prompt,
            "active_command": "!process 0 7",
            "command_elapsed_seconds": 28.4,
            "lines_captured_so_far": 42,
            "bytes_captured_so_far": 2048,
            "seconds_since_last_output": 21.0,
            "last_output_line": "Searching...",
            "diagnosis": "Stalled on paged memory.",
        }

    def soft_reset(self, timeout: float = 6.0):
        if self._soft_ok:
            return True, ["Soft reset ok"], 15.0
        return False, ["Engine wedged"], 2500.0

    def force_kill_only(self):
        self.killed = True
        self.is_exited = True

    def respawn(self):
        new_dbg = RespawnableFakeDebugger(self.session_id, pid=self.pid + 1, soft_ok=True)
        new_dbg.logger = self.logger
        new_dbg.history = self.history
        return new_dbg

    def shutdown(self):
        self.is_exited = True


class TestKdFastCommandsAndReset(unittest.TestCase):
    def test_real_kd_capability_and_missing_dbgmodel_gate(self):
        real_kd = r"C:\test\x64\kd.exe"
        if os.path.isfile(real_kd):
            ok, ver, reason = probe_kd_dx_capability(real_kd)
            self.assertTrue(ok, reason)
            self.assertIsNotNone(ver)
            self.assertGreaterEqual(ver, (10, 0, 14393, 0))

        # Missing dbgmodel.dll directory must disable 1B rewrite
        tmp = tempfile.mkdtemp(prefix="kd_nodll_")
        try:
            fake_kd = os.path.join(tmp, "kd.exe")
            with open(fake_kd, "wb") as f:
                f.write(b"MZ")
            _kd_capability_cache.clear()
            ok2, _, reason2 = probe_kd_dx_capability(fake_kd)
            self.assertFalse(ok2)
            self.assertIn("dbgmodel.dll", reason2)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_parse_version_and_build_args_sins(self):
        self.assertEqual(
            parse_version_tuple("kd version 6.12.0002.633"), (6, 12, 2, 633)
        )
        args = build_debugger_args(
            r"C:\test\x64\cdb.exe",
            remote_connection="tcp:Port=5005,Server=127.0.0.1",
            symbols_path=r"C:\sym",
            ignore_env_sympath=True,
        )
        # -remote must be first argument after exe, and -sins must be present
        self.assertEqual(args[1], "-remote")
        self.assertIn("-sins", args)
        self.assertIn("-y", args)

    def test_rewrite_matching_and_exclusions(self):
        # Should rewrite
        p_all = plan_fast_process_rewrite("!process 0 0")
        self.assertIsNotNone(p_all)
        self.assertIsNone(p_all.filter_pid)
        self.assertIsNone(p_all.filter_image)

        p_img = plan_fast_process_rewrite("!process 0 0 vmwp.exe")
        self.assertIsNotNone(p_img)
        self.assertEqual(p_img.filter_image, "vmwp.exe")

        p_dec = plan_fast_process_rewrite("!process 0n4732 0")
        self.assertIsNotNone(p_dec)
        self.assertEqual(p_dec.filter_pid, 4732)

        p_hex = plan_fast_process_rewrite("!process 127c 0")
        self.assertIsNotNone(p_hex)
        self.assertEqual(p_hex.filter_pid, 0x127C)

        # Must NOT rewrite
        untouched = [
            "!process",
            "!process -1 0",
            "!process ffffb735cce91080 0",
            "!process 0xffffb735`cce91080 0",
            "!process 0 1",
            "!process 0 7",
            "!process 0n4732 7",
            "!process 0 0; r",
        ]
        for cmd in untouched:
            with self.subTest(cmd=cmd):
                self.assertIsNone(plan_fast_process_rewrite(cmd))

    def test_dx_grid_filtering_and_error_detection(self):
        self.assertTrue(dx_output_looks_failed([]))
        self.assertTrue(dx_output_looks_failed(["Error: Unable to bind name 'cursession'"]))
        self.assertTrue(dx_output_looks_failed(["No export dx found"]))
        self.assertTrue(
            dx_output_looks_failed(
                ["Warning: The specified container expression is empty.  There is no grid to display."]
            )
        )

        sample_grid = [
            "======================================================================================",
            "=           = EPROCESS              = Cid       = DirBase        = Image             =",
            "======================================================================================",
            "= [0x0]     - 0xffffb735c7b09040    - 0x4       - 0x1ae000       - System            =",
            "= [0xe]     - 0xffffb735cadb61c0    - 0x404     - 0x526bf000     - fontdrvhost.ex    =",
            "= [0x4a]    - 0xffffb735cce91080    - 0x127c    - 0x724ca000     - vmwp.exe          =",
        ]
        self.assertFalse(dx_output_looks_failed(sample_grid))
        self.assertIn("-u ", plan_fast_process_rewrite("!process 0 0").dx_command)
        self.assertNotIn("-c 2048", plan_fast_process_rewrite("!process 0 0").dx_command)

        by_img = filter_and_format_dx_process_grid(
            sample_grid, plan_fast_process_rewrite("!process 0 0 VMWP.EXE")
        )
        joined_img = "\n".join(by_img)
        self.assertIn("0xffffb735cce91080", joined_img)
        self.assertNotIn("0xffffb735c7b09040", joined_img)

        # 15+ char image name truncated to 14 chars in _EPROCESS.ImageFileName[15]
        by_trunc_img = filter_and_format_dx_process_grid(
            sample_grid, plan_fast_process_rewrite("!process 0 0 fontdrvhost.exe")
        )
        self.assertIn("0xffffb735cadb61c0", "\n".join(by_trunc_img))

        # PID 0x4a must NOT match row index [0x4a] (whose Cid is 0x127c)!
        by_idx_collision = filter_and_format_dx_process_grid(
            sample_grid, plan_fast_process_rewrite("!process 4a 0")
        )
        self.assertIn("No active process matched", "\n".join(by_idx_collision))

        by_pid = filter_and_format_dx_process_grid(
            sample_grid, plan_fast_process_rewrite("!process 0n4732 0")
        )
        joined_pid = "\n".join(by_pid)
        self.assertIn("0xffffb735cce91080", joined_pid)
        self.assertNotIn("System", joined_pid)

    def test_auto_reset_escalates_soft_to_hard_preserving_10mb_history(self):
        tmp = tempfile.mkdtemp(prefix="mgr_reset_")
        mgr = SessionManager(session_idle_timeout=300, log_dir=tmp)
        try:
            sid = "kcaf"
            logger, history = mgr.prepare_session_resources(sid)
            dbg = RespawnableFakeDebugger(sid, pid=5001, soft_ok=False)
            dbg.logger = logger
            dbg.history = history
            history.record(kind="command", command="vertarget", output_lines=["Build 29716"])

            managed = mgr.register(
                session_id=sid,
                kind="kd",
                mode="kernel",
                target="net:port=50004,key=7.3.15.22",
                label="reset-test",
                debugger=dbg,
                history=history,
                logger=logger,
                owner_client_id="agent-1",
            )

            # Auto reset tries soft (fails) -> escalates to hard respawn in-place
            msg = mgr.reset_session(sid, caller_client_id="agent-1", mode="auto")
            self.assertIn("Hard reset completed", msg)
            self.assertTrue(dbg.killed)
            self.assertEqual(managed.debugger.pid, 5002)
            # Earlier history entry #1 ("Build 29716") MUST still be intact!
            self.assertEqual(len(history.search("29716")), 1)
            self.assertEqual(history.entry_count, 2)
        finally:
            mgr.shutdown_all()
            shutil.rmtree(tmp, ignore_errors=True)

    def test_dx_1b_timeout_does_not_disable_fast_path_or_fallback_to_native_process(self):
        from unittest.mock import patch
        from windbg_mcp.debug_session import DebuggerError, DebuggerSession
        from windbg_mcp.history_buffer import SessionHistoryBuffer
        from windbg_mcp.kd_session import KDSession
        from windbg_mcp.session_logger import SessionLogger

        kd = object.__new__(KDSession)
        kd.session_id = "k1a2"
        kd.is_live_session = True
        kd._dx_processes_supported = True
        kd._desynced = True
        kd._closing = False
        kd._cancel_requested = False
        kd.last_command_timings_ms = {}
        kd.logger = SessionLogger("k1a2", log_dir=None, verbose=False)
        kd.history = SessionHistoryBuffer()

        calls = []

        def fake_super_send(self_arg, cmd, timeout=None, *, history_kind="command", record_history=True):
            calls.append(cmd)
            raise DebuggerError("Command timed out after 30 seconds: dx ...")

        with patch.object(DebuggerSession, "send_command", new=fake_super_send):
            with self.assertRaises(DebuggerError):
                KDSession.send_command(kd, "!process 0 0", timeout=30)

        # Must have called only dx (never blindly fallen back to native `!process 0 0`)
        self.assertEqual(len(calls), 1)
        self.assertTrue(calls[0].startswith("dx "))
        # 1B support flag stays True because the failure was a timeout, not unsupported dx syntax
        self.assertTrue(kd._dx_processes_supported)
        self.assertEqual(kd.history.entry_count, 1)


if __name__ == "__main__":
    unittest.main()
