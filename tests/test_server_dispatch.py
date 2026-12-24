import asyncio
import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from mcp.types import CallToolRequestParams
from windbg_mcp.server import create_windbg_server
from tests.test_session_manager import FakeDebugger


class FakeConn:
    def __init__(self, sid: str):
        self.session_id = sid


class FakeSession:
    def __init__(self, sid: str):
        self._connection = FakeConn(sid)


class FakeCtx:
    def __init__(self, sid: str):
        self.session = FakeSession(sid)
        self.request = None


class TestServerDispatch(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = tempfile.mkdtemp(prefix="windbg_mcp_srvtest_")
        self.server, self.mgr = create_windbg_server(
            sympath=r"C:\test\x64\sym",
            log_dir=self.tmp_dir,
            session_idle_timeout=300,
        )

    def tearDown(self):
        self.mgr.shutdown_all()
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def test_tool_schema_excludes_legacy_and_sympath_params(self):
        async def _check():
            entry = self.server.get_request_handler("tools/list")
            res = await entry.handler(FakeCtx("c1"), None)
            names = {t.name for t in res.tools}
            self.assertIn("list_sessions", names)
            self.assertIn("run_command", names)
            self.assertIn("close_session", names)
            self.assertIn("get_session_history", names)
            self.assertIn("read_session_log", names)
            # Legacy duplicate commands must NOT exist
            self.assertNotIn("run_cdb_command", names)
            self.assertNotIn("run_kd_command", names)
            self.assertNotIn("close_cdb_session", names)
            self.assertNotIn("close_kd_session", names)
            # Open tools must NOT expose symbols_path to agents
            for t in res.tools:
                if t.name.startswith("open_"):
                    props = t.input_schema.get("properties", {})
                    self.assertNotIn("symbols_path", props)
                    self.assertNotIn("sympath", props)

        asyncio.run(_check())

    def test_run_command_blocks_symfix_and_history_works(self):
        async def _check():
            sid = "kdef"
            logger, history = self.mgr.prepare_session_resources(sid)
            dbg = FakeDebugger(sid)
            history.record(kind="triage", command="vertarget", output_lines=["Win10 29716"])
            self.mgr.register(
                session_id=sid,
                kind="kd",
                mode="kernel",
                target="net:port=50099,key=1.2.3.4",
                label="mock-kd",
                debugger=dbg,
                history=history,
                logger=logger,
                owner_client_id="client-1",
            )

            call_entry = self.server.get_request_handler("tools/call")

            # list_sessions shows active session
            ls_res = await call_entry.handler(
                FakeCtx("client-1"),
                CallToolRequestParams(name="list_sessions", arguments={}),
            )
            self.assertIn(sid, ls_res.content[0].text)

            # get_session_history returns triage entry
            hist_res = await call_entry.handler(
                FakeCtx("client-1"),
                CallToolRequestParams(
                    name="get_session_history", arguments={"session_id": sid}
                ),
            )
            self.assertIn("vertarget", hist_res.content[0].text)

            # run_command with .symfix raises MCPError
            from mcp.shared.exceptions import MCPError

            with self.assertRaises(MCPError) as err:
                await call_entry.handler(
                    FakeCtx("client-1"),
                    CallToolRequestParams(
                        name="run_command",
                        arguments={"session_id": sid, "command": ".symfix"},
                    ),
                )
            self.assertIn("symfix", str(err.exception).lower())

            # close_session frees history
            close_res = await call_entry.handler(
                FakeCtx("client-1"),
                CallToolRequestParams(
                    name="close_session", arguments={"session_id": sid}
                ),
            )
            self.assertIn("Successfully closed", close_res.content[0].text)
            self.assertEqual(history.used_bytes, 0)

        asyncio.run(_check())

    def test_close_static_dump_suppresses_live_bugcheck_resume_note(self):
        async def _check():
            call_entry = self.server.get_request_handler("tools/call")

            # Static dump with _bugcheck_detected=True must NOT say "sent 'g'"
            sid_dump = "cd01"
            logger1, history1 = self.mgr.prepare_session_resources(sid_dump)
            dbg_dump = FakeDebugger(sid_dump, is_live=False)
            dbg_dump._bugcheck_detected = True
            self.mgr.register(
                session_id=sid_dump,
                kind="cdb",
                mode="dump",
                target=r"C:\dumps\crash.dmp",
                label="static-dump",
                debugger=dbg_dump,
                history=history1,
                logger=logger1,
                owner_client_id="client-1",
            )
            res_dump = await call_entry.handler(
                FakeCtx("client-1"),
                CallToolRequestParams(name="close_session", arguments={"session_id": sid_dump}),
            )
            self.assertNotIn("bugcheck state", res_dump.content[0].text.lower())

            # Live KD session with _bugcheck_detected=True SHOULD include the note
            sid_live = "kl02"
            logger2, history2 = self.mgr.prepare_session_resources(sid_live)
            dbg_live = FakeDebugger(sid_live, is_live=True)
            dbg_live._bugcheck_detected = True
            self.mgr.register(
                session_id=sid_live,
                kind="kd",
                mode="kernel",
                target="net:port=50098,key=1.2.3.4",
                label="live-kd",
                debugger=dbg_live,
                history=history2,
                logger=logger2,
                owner_client_id="client-1",
            )
            res_live = await call_entry.handler(
                FakeCtx("client-1"),
                CallToolRequestParams(name="close_session", arguments={"session_id": sid_live}),
            )
            self.assertIn("Target was in bugcheck state", res_live.content[0].text)

        asyncio.run(_check())

    def test_open_kd_session_releases_pending_target_on_launch_error(self):
        from unittest.mock import patch
        from mcp.shared.exceptions import MCPError

        async def _check():
            call_entry = self.server.get_request_handler("tools/call")
            with patch("windbg_mcp.server.KDSession", side_effect=RuntimeError("kd launch failed")):
                with self.assertRaises(MCPError):
                    await call_entry.handler(
                        FakeCtx("client-1"),
                        CallToolRequestParams(
                            name="open_kd_session",
                            arguments={"connection_string": "net:port=50077,key=1.2.3.4"},
                        ),
                    )
            self.assertEqual(len(self.mgr._pending_targets), 0)
            self.assertEqual(len(self.mgr._pending_session_ids), 0)

        asyncio.run(_check())

    def test_get_local_dumps_path_expands_env_vars(self):
        from unittest.mock import MagicMock, patch
        from windbg_mcp.server import get_local_dumps_path

        expected_dir = os.path.join(self.tmp_dir, "CrashDumps")
        os.makedirs(expected_dir, exist_ok=True)
        fake_key = MagicMock()
        fake_key.__enter__.return_value = fake_key
        with patch.dict(os.environ, {"LOCALAPPDATA": self.tmp_dir}, clear=False), \
             patch("winreg.OpenKey", return_value=fake_key), \
             patch("winreg.QueryValueEx", return_value=(r"%LOCALAPPDATA%\CrashDumps", 2)):
            path = get_local_dumps_path()
        self.assertEqual(path, expected_dir)

    def test_main_handles_uvicorn_sigint_re_raise_without_keyboard_interrupt_traceback(self):
        import signal
        from unittest.mock import patch
        from windbg_mcp import main as cli_main

        async def fake_serve_http(**_kwargs):
            # Reproduce uvicorn.Server.capture_signals() re-raising SIGINT right before returning
            signal.raise_signal(signal.SIGINT)
            await asyncio.sleep(0)

        with patch("windbg_mcp.configure_server_logging"), \
             patch("windbg_mcp.serve_http", side_effect=fake_serve_http):
            # Must return cleanly without propagating KeyboardInterrupt or CancelledError
            cli_main(["--no-log-dir"])


if __name__ == "__main__":
    unittest.main()
