import asyncio
import os
import re
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from mcp.types import CallToolRequestParams
from windbg_mcp.server import create_windbg_server
from windbg_mcp.session_logger import SESSION_ID_PATTERN, SessionLogger, compact_log_line
from windbg_mcp.session_manager import (
    SessionConflictError,
    SessionManager,
)
from tests.test_session_manager import FakeDebugger


class FakeExecDebugger(FakeDebugger):
    def __init__(self, session_id: str):
        super().__init__(session_id)
        self.last_command_timings_ms = {"total_ms": 12.3}

    def send_command(self, command, timeout=None, *, history_kind="command", record_history=True):
        self.history.record(
            kind=history_kind, command=command, output_lines=["line1", "line2"],
            status="ok", duration_ms=12.3,
        )
        return ["line1", "line2"]

    def get_execution_status(self, *, probe_prompt=False):
        return {
            "session_id": self.session_id, "pid": self.pid, "phase": "idle_at_prompt",
            "is_busy": False, "target_running": False, "local_symbol": False,
            "bugcheck_detected": False, "diagnosis": "Ready at prompt.",
            "active_command": None, "probe_performed": probe_prompt,
        }


class TestSessionIdFormatAndSafety(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="wmp_ids_")
        self.mgr = SessionManager(session_idle_timeout=300, log_dir=self.tmp)

    def tearDown(self):
        self.mgr.shutdown_all()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_new_session_id_is_4char_kind_prefixed(self):
        kd_ids = {self.mgr.new_session_id("kd") for _ in range(150)}
        cdb_ids = {self.mgr.new_session_id("cdb") for _ in range(150)}
        for sid in kd_ids:
            self.assertRegex(sid, r"^k[a-z0-9]{3}$")
            self.assertTrue(SESSION_ID_PATTERN.fullmatch(sid))
            self.mgr.release_pending_session_id(sid)
        for sid in cdb_ids:
            self.assertRegex(sid, r"^c[a-z0-9]{3}$")
            self.assertTrue(SESSION_ID_PATTERN.fullmatch(sid))
            self.mgr.release_pending_session_id(sid)

    def test_session_id_pattern_accepts_only_4char_kind_prefixed(self):
        for ok in ["ka0a", "c0z9", "k999", "czzz"]:
            self.assertIsNotNone(SESSION_ID_PATTERN.fullmatch(ok), ok)
        for bad in [
            "ab", "abc", "0z9", "abcd", "kabcd",
            "kd-1a2b3c4d", "cdb-deadbeef", "kd-abc", "../x", "a/b", "", "K123", "A1B",
        ]:
            self.assertIsNone(SESSION_ID_PATTERN.fullmatch(bad), bad)

    def test_new_session_id_skips_active_pending_and_disk_log_collisions(self):
        # Occupy "kabc" with an active session
        logger, history = self.mgr.prepare_session_resources("kabc")
        dbg = FakeDebugger("kabc")
        self.mgr.register(
            session_id="kabc", kind="kd", mode="kernel", target="net:port=1,key=a",
            label="first", debugger=dbg, history=history, logger=logger, owner_client_id="c1",
        )
        # Also create an old historical disk log "kold.log" on disk
        with open(os.path.join(self.tmp, "kold.log"), "w", encoding="utf-8") as f:
            f.write("historical log\n")

        # Force choice stream: "abc" (active kabc) -> "old" (disk kold.log) -> "xyz" (free kxyz)
        seq = iter(list("abcoldxyz"))
        with patch("windbg_mcp.session_manager.secrets.choice", side_effect=lambda pool: next(seq)):
            minted = self.mgr.new_session_id("kd")
        self.assertEqual(minted, "kxyz")

        # While "kxyz" is still pending (not yet registered), another open must skip it too
        seq2 = iter(list("xyz123"))
        with patch("windbg_mcp.session_manager.secrets.choice", side_effect=lambda pool: next(seq2)):
            minted2 = self.mgr.new_session_id("kd")
        self.assertEqual(minted2, "k123")
        self.mgr.release_pending_session_id(minted)
        self.mgr.release_pending_session_id(minted2)

        # register() with an already-active session_id must raise instead of overwriting
        l2, h2 = self.mgr.prepare_session_resources("kabc")
        try:
            with self.assertRaises(SessionConflictError):
                self.mgr.register(
                    session_id="kabc", kind="kd", mode="kernel", target="net:port=2,key=b",
                    label="second", debugger=FakeDebugger("kabc2"), history=h2, logger=l2,
                    owner_client_id="c2",
                )
        finally:
            l2.close()
        # Original "kabc" untouched
        self.assertEqual(self.mgr.list_sessions()[0]["target"], "net:port=1,key=a")

    def test_disk_log_readable_and_compacted_by_session_id(self):
        log_dir = tempfile.mkdtemp(prefix="wmp_disk_log_")
        try:
            sl = SessionLogger("k1a2", log_dir=log_dir)
            sl.log_command_start("#0001", "vertarget")
            sl.log_output_lines("OUT #0001", ["Windows 10 Kernel Version 29716"])
            sl.close()

            from windbg_mcp.session_logger import read_session_log_file

            _, lines = read_session_log_file(log_dir, "k1a2", lines=20)
            self.assertTrue(lines)
            compact = [compact_log_line(ln, include_ts=False) for ln in lines]
            self.assertTrue(any("Windows 10 Kernel Version 29716" in c for c in compact))
            self.assertFalse(any("k1a2" in c for c in compact))
        finally:
            shutil.rmtree(log_dir, ignore_errors=True)


class TestCompactLineAndOutputFormats(unittest.TestCase):
    def test_compact_log_line_formats(self):
        raw_stream = "2026-12-23 14:45:43.130 [k7a1] [STREAM    ] << fffff800`d1547d80 cc int 3"
        self.assertEqual(
            compact_log_line(raw_stream, include_ts=False),
            "fffff800`d1547d80 cc int 3",
        )
        self.assertEqual(
            compact_log_line(raw_stream, include_ts=True),
            "14:45:43.130 fffff800`d1547d80 cc int 3",
        )

        raw_cmd = "2026-12-23 14:45:44.001 [k7a1] [CMD #0001 ] >> vertarget"
        self.assertEqual(
            compact_log_line(raw_cmd, include_ts=False), "CMD #0001 vertarget"
        )
        self.assertEqual(
            compact_log_line(raw_cmd, include_ts=True), "14:45:44.001 CMD #0001 vertarget"
        )

        raw_end = "2026-12-23 14:45:44.020 [k7a1] [END #0001 ] status=ok duration=12.3ms lines=6"
        self.assertEqual(
            compact_log_line(raw_end, include_ts=False),
            "END #0001 status=ok duration=12.3ms lines=6",
        )
        self.assertEqual(compact_log_line("plain text", include_ts=True), "plain text")

    def test_run_command_status_and_log_dispatch_compact(self):
        tmp = tempfile.mkdtemp(prefix="wmp_compact_srv_")
        server, mgr = create_windbg_server(sympath=r"srv*C:\sym*https://msdl", log_dir=tmp)
        try:
            sid = "ka0a"
            logger, history = mgr.prepare_session_resources(sid)
            dbg = FakeExecDebugger(sid)
            dbg.history = history
            mgr.register(
                session_id=sid, kind="kd", mode="kernel", target="net:port=9,key=1",
                label="t", debugger=dbg, history=history, logger=logger, owner_client_id="c1",
            )

            class C:
                session = type("S", (), {"_connection": type("X", (), {"session_id": "c1"})()})()
                request = None

            async def run():
                handler = server.get_request_handler("tools/call").handler

                r = await handler(C(), CallToolRequestParams(
                    name="run_command", arguments={"session_id": sid, "command": "r"}
                ))
                txt = r.content[0].text
                self.assertTrue(txt.startswith("[seq=#"), txt)
                self.assertNotIn("Command:", txt)
                self.assertIn("line1", txt)

                st_r = await handler(C(), CallToolRequestParams(
                    name="get_session_status", arguments={"session_id": sid}
                ))
                st_txt = st_r.content[0].text
                self.assertNotIn("\n  ", st_txt)  # compact JSON (no pretty indent)
                self.assertIn('"phase":"idle_at_prompt"', st_txt)

                # Seed log file and read via compact, compact grep, & raw
                logger.log_output_lines("OUT #0001", ["hello world", "only real match"])
                lg_c = await handler(C(), CallToolRequestParams(
                    name="read_session_log", arguments={"session_id": sid}
                ))
                c_txt = lg_c.content[0].text
                self.assertIn("hello world", c_txt)
                self.assertNotIn("[ka0a] [OUT", c_txt)

                # Compact grep must NOT falsely match [session_id] or [OUT #0001] metadata
                lg_grep_sid = await handler(C(), CallToolRequestParams(
                    name="read_session_log", arguments={"session_id": sid, "grep": sid}
                ))
                self.assertIn("(0 matching", lg_grep_sid.content[0].text)

                lg_grep_real = await handler(C(), CallToolRequestParams(
                    name="read_session_log", arguments={"session_id": sid, "grep": "real match"}
                ))
                self.assertIn("only real match", lg_grep_real.content[0].text)
                self.assertNotIn("hello world", lg_grep_real.content[0].text)

                lg_raw = await handler(C(), CallToolRequestParams(
                    name="read_session_log", arguments={"session_id": sid, "raw": True}
                ))
                raw_txt = lg_raw.content[0].text
                self.assertIn("[ka0a] [OUT", raw_txt)

            asyncio.run(run())
        finally:
            mgr.shutdown_all()
            shutil.rmtree(tmp, ignore_errors=True)

    def test_console_server_log_has_no_session_padding(self):
        import logging
        from windbg_mcp.session_logger import server_log

        records = []

        class Capture(logging.Handler):
            def emit(self, record):
                records.append(record.getMessage())

        root = logging.getLogger("windbg_mcp")
        old_level = root.level
        cap = Capture()
        root.setLevel(logging.INFO)
        root.addHandler(cap)
        try:
            server_log(logging.INFO, "CLOSED", "ok", session_id="ka0a")
        finally:
            root.removeHandler(cap)
            root.setLevel(old_level)
        self.assertEqual(len(records), 1)
        self.assertTrue(records[0].startswith("[ka0a] [CLOSED    ] ok"), records[0])


if __name__ == "__main__":
    unittest.main()
