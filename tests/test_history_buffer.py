import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from windbg_mcp.history_buffer import DEFAULT_HISTORY_MAX_BYTES, SessionHistoryBuffer


class TestHistoryBuffer(unittest.TestCase):
    def test_default_is_10_mib(self):
        buf = SessionHistoryBuffer()
        self.assertEqual(buf.max_bytes, 10 * 1024 * 1024)
        self.assertEqual(DEFAULT_HISTORY_MAX_BYTES, 10 * 1024 * 1024)

    def test_fifo_eviction_respects_byte_budget(self):
        cap = 4096
        buf = SessionHistoryBuffer(max_bytes=cap)
        for i in range(20):
            buf.record(
                kind="command",
                command=f"cmd_{i}",
                output_lines=[f"line_{i}_" + ("X" * 500)],
            )
            self.assertLessEqual(buf.used_bytes, cap)

        stats = buf.stats()
        self.assertGreater(stats["evicted_entries"], 0)
        self.assertLessEqual(stats["used_bytes"], cap)
        # Oldest seq #1 must have been forgotten, newest #20 must exist
        self.assertIsNone(buf.get_entry(1))
        newest = buf.get_entry(20)
        self.assertIsNotNone(newest)
        self.assertIn("line_19_", newest.output_text)
        # next_seq must remain monotonic even after FIFO eviction shrinks entry_count
        self.assertEqual(buf.next_seq, 21)
        self.assertGreater(buf.next_seq, buf.entry_count + 1)

    def test_single_oversized_entry_is_truncated_within_cap(self):
        cap = 8192
        buf = SessionHistoryBuffer(max_bytes=cap)
        buf.record(kind="command", command="old_cmd", output_lines=["old_output"])

        huge_lines = [f"row_{i:04d}_中文测试_" + ("A" * 200) for i in range(200)]
        entry = buf.record(kind="command", command="huge_cmd", output_lines=huge_lines)
        self.assertIsNotNone(entry)
        self.assertEqual(entry.status, "truncated_single")
        self.assertLessEqual(buf.used_bytes, cap)
        self.assertEqual(buf.entry_count, 1)  # Older entry evicted to make room
        self.assertIn("row_0199_", entry.output_text)  # Newest tail preserved

    def test_search_and_clear_releases_memory(self):
        buf = SessionHistoryBuffer(max_bytes=65536)
        buf.record(kind="triage", command="vertarget", output_lines=["Windows 10 Kernel 29716"])
        buf.record(kind="command", command="lm m hv*", output_lines=["fffff800 hv.exe"])

        matches = buf.search("29716")
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0][0].seq, 1)

        self.assertGreater(buf.used_bytes, 0)
        buf.clear()
        self.assertEqual(buf.used_bytes, 0)
        self.assertEqual(buf.entry_count, 0)
        # Recording after clear is a no-op so closed sessions never re-allocate RAM
        self.assertIsNone(buf.record(kind="command", command="r", output_lines=["rax=0"]))
        self.assertEqual(buf.used_bytes, 0)


if __name__ == "__main__":
    unittest.main()
