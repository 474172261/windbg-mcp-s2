import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from windbg_mcp.command_guard import CommandPolicyError, validate_agent_command


class TestCommandGuard(unittest.TestCase):
    def test_allowed_commands(self):
        allowed = [
            "vertarget",
            "r",
            "kb",
            "lm m nt",
            "!process 0 0",
            ".reload /f vmbusr.sys",
            ".reload",
            "!sym noisy",
            "!sym quiet",
            ".sympath",              # Bare read-only query is allowed
            "vertarget; .sympath; r",  # Bare read-only query inside chain
            'bp nt!NtCreateFile ".echo hit; g"',
        ]
        for cmd in allowed:
            with self.subTest(cmd=cmd):
                validate_agent_command(cmd)

    def test_forbidden_sympath_and_symfix(self):
        forbidden = [
            ".sympath C:\\symbols",
            ".sympath srv*C:\\sym*https://msdl.microsoft.com/download/symbols",
            ".sympath+ C:\\symbols",
            ".sympath +C:\\symbols",
            '.sympath ""',
            ".SYMPATH C:\\foo",
            "!sympath C:\\foo",
            ".symfix",
            ".symfix+",
            ".symfix C:\\sym",
            ".SYMFIX",
            "!symfix",
            "vertarget; .symfix; .reload",
            "lm; .sympath C:\\test\\sym",
            "~0 .sympath C:\\test\\sym",
            "|1 .symfix",
            '.if (@rax == 1) { .sympath C:\\sym }',
            'bp nt!NtCreateFile ".symfix; g"',
            "aS sp .sympath; ${sp} C:\\sym",
            "as /c x .symfix",
        ]
        for cmd in forbidden:
            with self.subTest(cmd=cmd):
                with self.assertRaises(CommandPolicyError):
                    validate_agent_command(cmd)


if __name__ == "__main__":
    unittest.main()
