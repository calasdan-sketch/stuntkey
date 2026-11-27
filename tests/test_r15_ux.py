"""Round 15: a short --help, `try` that never waits when nobody is there, one protected/not line."""
import io
import subprocess
import sys
import unittest

import _isolation  # noqa: F401
from stuntkey import cli, connect_try, fixcmd


class ShortHelp(unittest.TestCase):
    def test_help_lists_only_the_core_commands(self):
        text = cli._build_parser().format_help()
        for name in cli.CORE_COMMANDS:
            self.assertIn(name, text)
        self.assertNotIn("doctor-recipes", text)
        self.assertIn("help --all", text)

    def test_hidden_commands_still_parse(self):
        p = cli._build_parser()
        self.assertEqual(p.parse_args(["audit", "show"]).cmd, "audit")
        self.assertEqual(p.parse_args(["scan"]).cmd, "scan")


class NothingLost(unittest.TestCase):
    """cli.py was rebuilt in round 15: every command family must still be there and answer --help."""
    FAMILIES = ("scan", "wrap", "hook", "get", "connect", "rotate", "list", "forget", "run", "setup",
                "status", "fix", "undo", "test", "limits", "audit", "call", "serve", "import", "verify",
                "explain", "age", "clean-env", "selftest", "panic", "mint", "proxy", "revoke", "sessions",
                "caps", "stop", "resume", "policy", "install", "uninstall", "doctor", "recipe", "mcp",
                "setup-agent", "scan-git", "skill", "start", "overview", "completion", "update-check")

    def test_every_command_family_still_parses_and_has_help(self):
        choices = cli._build_parser()._subparsers._group_actions[0].choices
        self.assertGreaterEqual(len(choices), 60)
        for name in self.FAMILIES:
            self.assertIn(name, choices)
            r = subprocess.run([sys.executable, "-m", "stuntkey", name, "--help"], capture_output=True,
                               text=True, stdin=subprocess.DEVNULL, timeout=60)
            self.assertEqual(r.returncode, 0, name + r.stderr[-200:])

    def test_a_typo_still_gets_did_you_mean(self):
        r = subprocess.run([sys.executable, "-m", "stuntkey", "getx"], capture_output=True, text=True,
                           stdin=subprocess.DEVNULL, timeout=60)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("stuntkey get", r.stderr)


class TryNeverWaits(unittest.TestCase):
    def test_try_with_no_terminal_does_not_ask(self):
        asked = []
        orig = connect_try._has_terminal
        connect_try._has_terminal = lambda: False
        try:
            out = io.StringIO()
            code = connect_try.cmd_try(out=out)       # default `ask` is input()
        finally:
            connect_try._has_terminal = orig
        self.assertEqual(code, 0, out.getvalue()[-300:])
        self.assertIn("Done.", out.getvalue())
        self.assertEqual(asked, [])

    def test_try_from_a_closed_stdin_finishes(self):
        r = subprocess.run([sys.executable, "-m", "stuntkey", "try"], stdin=subprocess.DEVNULL,
                           capture_output=True, text=True, timeout=120)
        self.assertEqual(r.returncode, 0, r.stdout[-300:] + r.stderr[-300:])
        self.assertIn("Done.", r.stdout)


class ProtectedLine(unittest.TestCase):
    def test_all_green_says_protected_and_points_at_limits(self):
        line = fixcmd.protected_line([fixcmd.Item("k", fixcmd.GREEN, "fine")])
        self.assertTrue(line.startswith("PROTECTED:"), line)
        self.assertIn("stuntkey limits", line)

    def test_a_problem_says_not_protected(self):
        line = fixcmd.protected_line([fixcmd.Item("k", fixcmd.RED, "broken", "Run `stuntkey fix`.")])
        self.assertTrue(line.startswith("NOT PROTECTED"), line)


if __name__ == "__main__":
    unittest.main()
