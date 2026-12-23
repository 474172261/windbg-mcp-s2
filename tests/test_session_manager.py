import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from windbg_mcp.session_manager import (
    SessionAccessError,
    SessionConflictError,
    SessionManager,
    SessionNotFoundError,
)


class FakeDebugger:
    def __init__(self, session_id: str, is_live: bool = True):
        self.session_id = session_id
        self.is_live_session = is_live
        self.resume_on_close = True
        self.target_running = False
        self.is_exited = False
        self.pid = 12345
        self.shutdown_called = False
        self.close_timings_ms = {"total_close_ms": 12.3}

    def shutdown(self):
        self.shutdown_called = True
        self.is_exited = True


class TestSessionManager(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = tempfile.mkdtemp(prefix="windbg_mcp_mgrtest_")
        self.mgr = SessionManager(
            session_idle_timeout=300,
            history_max_bytes=1024 * 1024,
            log_dir=self.tmp_dir,
        )

    def tearDown(self):
        self.mgr.shutdown_all()
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def _open_fake(self, sid: str, conn: str, owner: str, now: float):
        self.mgr.check_target_conflict("kd", "kernel", conn, now=now)
        logger, history = self.mgr.prepare_session_resources(sid)
        dbg = FakeDebugger(sid)
        history.record(kind="triage", command="vertarget", output_lines=["Windows Kernel"])
        return self.mgr.register(
            session_id=sid,
            kind="kd",
            mode="kernel",
            target=conn,
            label="test-kd",
            debugger=dbg,
            history=history,
            logger=logger,
            owner_client_id=owner,
            now=now,
        )

    def test_active_session_blocks_preemption_within_5_minutes(self):
        t0 = 1000.0
        rec = self._open_fake("k111", "net:port=50004,key=7.3.15.22", "agent-A", now=t0)

        # At t0 + 120s (< 300s), Agent B tries to open the same port (even with different key casing)
        with self.assertRaises(SessionConflictError) as ctx:
            self.mgr.check_target_conflict(
                "kd", "kernel", "net:Port=50004,Key=7.3.15.22", now=t0 + 120.0
            )
        self.assertIn("currently in active use", str(ctx.exception))
        self.assertIn("k111", str(ctx.exception))

        # Agent B cannot run commands on Agent A's session
        with self.assertRaises(SessionAccessError):
            self.mgr.get_for_command("k111", caller_client_id="agent-B", now=t0 + 120.0)

        # Agent B cannot close Agent A's active session before 300s idle timeout
        with self.assertRaises(SessionAccessError):
            self.mgr.close_session("k111", caller_client_id="agent-B", now=t0 + 120.0)

        # Agent A refreshes activity at t0 + 200s -> deadline extends by another 300s (to t0 + 500s)
        self.mgr.get_for_command("k111", caller_client_id="agent-A", now=t0 + 200.0)
        with self.assertRaises(SessionConflictError) as ctx2:
            self.mgr.check_target_conflict(
                "kd", "kernel", "net:port=50004,key=7.3.15.22", now=t0 + 400.0
            )
        self.assertIn("currently in active use", str(ctx2.exception))
        self.assertGreater(rec.history.used_bytes, 0)

    def test_idle_preemption_requires_close_old_then_open_new_and_frees_buffer(self):
        t0 = 1000.0
        old_rec = self._open_fake("ka01", "net:port=50004,key=7.3.15.22", "agent-A", now=t0)
        self.assertGreater(old_rec.history.used_bytes, 0)

        # At t0 + 305s (>= 300s idle):
        # 1. Direct open tells Agent B preemption is allowed, requiring close_session first
        with self.assertRaises(SessionConflictError) as ctx:
            self.mgr.check_target_conflict(
                "kd", "kernel", "net:port=50004,key=7.3.15.22", now=t0 + 305.0
            )
        self.assertIn("preemption allowed", str(ctx.exception))
        self.assertIn("close_session", str(ctx.exception))

        # 2. Direct reuse by Agent B via run_command is STILL forbidden so Agent A & B cannot compete!
        with self.assertRaises(SessionAccessError) as reuse_err:
            self.mgr.get_for_command("ka01", caller_client_id="agent-B", now=t0 + 305.0)
        self.assertIn("Do not reuse it directly", str(reuse_err.exception))

        # 3. Agent B closes old session -> allowed because idle >= 300s, and immediately frees buffer!
        closed = self.mgr.close_session("ka01", caller_client_id="agent-B", now=t0 + 305.0)
        self.assertTrue(closed.debugger.shutdown_called)
        self.assertEqual(closed.history.used_bytes, 0)
        self.assertEqual(closed.history.entry_count, 0)

        # 4. Agent B opens a brand-new session with a new ID
        new_rec = self._open_fake("kb02", "net:port=50004,key=7.3.15.22", "agent-B", now=t0 + 306.0)
        self.assertEqual(new_rec.session_id, "kb02")

        # 5. Old Agent A wakes up and tries to use old session_id -> rejected cleanly, zero interference!
        with self.assertRaises(SessionNotFoundError):
            self.mgr.get_for_command("ka01", caller_client_id="agent-A", now=t0 + 310.0)

    def test_pending_target_reservation_blocks_concurrent_open_and_releases(self):
        t0 = 2000.0
        tk = self.mgr.check_target_conflict(
            "kd", "kernel", "net:port=50004,key=7.3.15.22", now=t0, reserve=True
        )

        # Second concurrent open for same target (even different casing) must be rejected
        with self.assertRaises(SessionConflictError) as ctx:
            self.mgr.check_target_conflict(
                "kd", "kernel", "net:Port=50004,Key=7.3.15.22", now=t0 + 1.0, reserve=True
            )
        self.assertIn("currently being opened", str(ctx.exception))

        # Releasing on open failure allows a retry
        self.mgr.release_pending_target(tk)
        tk2 = self.mgr.check_target_conflict(
            "kd", "kernel", "net:port=50004,key=7.3.15.22", now=t0 + 2.0, reserve=True
        )
        self.assertEqual(tk, tk2)

        # register() clears the pending reservation and establishes normal active conflict
        logger, history = self.mgr.prepare_session_resources("kc03")
        self.mgr.register(
            session_id="kc03",
            kind="kd",
            mode="kernel",
            target="net:port=50004,key=7.3.15.22",
            label="test-kd",
            debugger=FakeDebugger("kc03"),
            history=history,
            logger=logger,
            owner_client_id="agent-C",
            now=t0 + 3.0,
        )
        with self.assertRaises(SessionConflictError) as ctx2:
            self.mgr.check_target_conflict(
                "kd", "kernel", "net:port=50004,key=7.3.15.22", now=t0 + 4.0, reserve=True
            )
        self.assertIn("currently in active use", str(ctx2.exception))


if __name__ == "__main__":
    unittest.main()
