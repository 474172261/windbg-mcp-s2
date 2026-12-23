import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from windbg_mcp.session_logger import SessionLogger, read_session_log_file


class TestSessionLogger(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = tempfile.mkdtemp(prefix="windbg_mcp_logtest_")

    def tearDown(self):
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def test_per_session_log_isolation_and_post_close_read(self):
        s1 = "k11a"
        s2 = "c22b"
        log1 = SessionLogger(s1, log_dir=self.tmp_dir, verbose=False)
        log2 = SessionLogger(s2, log_dir=self.tmp_dir, verbose=False)

        log1.log_command_start("#0001", "vertarget")
        log1.log_output_lines("OUT #0001", ["Kernel 29716", "4 procs"])
        log2.log_command_start("#0001", "!peb")
        log2.log_output_lines("OUT #0001", ["PEB at 0000007f"])

        log1.close()
        log2.close()

        path1, lines1 = read_session_log_file(self.tmp_dir, s1, lines=50)
        path2, lines2 = read_session_log_file(self.tmp_dir, s2, lines=50)

        self.assertTrue(path1.endswith(f"{s1}.log"))
        self.assertTrue(all(f"[{s1}]" in ln for ln in lines1))
        self.assertFalse(any(s2 in ln for ln in lines1))

        self.assertTrue(path2.endswith(f"{s2}.log"))
        self.assertTrue(all(f"[{s2}]" in ln for ln in lines2))
        self.assertFalse(any(s1 in ln for ln in lines2))

        _, grepped = read_session_log_file(self.tmp_dir, s1, lines=50, grep="29716")
        self.assertEqual(len(grepped), 1)
        self.assertIn("Kernel 29716", grepped[0])


if __name__ == "__main__":
    unittest.main()
