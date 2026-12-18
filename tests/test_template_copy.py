"""Setting a project up without a false alarm (asked about on r/SideProject, 2026-12).

A no-clobber copy of a template onto the real file is allowed as a whole command and
nothing else; a plain copy is refused with a reason that says "replace", not "read";
a sed or grep pattern with a dot and a star is not a wildcard into the store, in a
project kept directly under the home folder. The cases are data, in
tests/data/template_copy_cases.txt: verdict|tool|command.
"""
import json
import os
import tempfile
import unittest
from pathlib import Path

from stuntkey import hook

CASES = Path(__file__).parent / "data" / "template_copy_cases.txt"


def verdict(tool: str, command: str, cwd: str) -> str:
    """'' when the hook stays out of the way, else its reason."""
    payload = {"hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": {"command": command}, "cwd": cwd}
    _, out = hook.check(json.dumps(payload))
    if not out.strip():
        return ""
    return json.loads(out)["hookSpecificOutput"]["permissionDecisionReason"]


class TemplateCopy(unittest.TestCase):
    def setUp(self):
        # a project folder directly under the home folder: where the dot-star false alarm showed
        self._tmp = tempfile.TemporaryDirectory(dir=os.path.expanduser("~"), prefix="sk-test-proj-")
        self.cwd = self._tmp.name

    def tearDown(self):
        self._tmp.cleanup()

    def test_every_case_gets_its_verdict(self):
        rows = [line.rstrip("\n").split("|", 2) for line in CASES.read_text(encoding="utf-8").splitlines() if "|" in line]
        self.assertGreaterEqual(len(rows), 26)
        for want, tool, command in rows:
            with self.subTest(command=command, tool=tool):
                reason = verdict(tool, command, self.cwd)
                if want == "allow":
                    self.assertEqual(reason, "")
                elif want == "replace":
                    self.assertIn("would replace", reason)
                    self.assertNotIn("anything you read", reason)
                else:
                    self.assertTrue(reason)
                    self.assertNotIn("would replace", reason)

    def test_the_shape_checks_are_exact(self):
        self.assertTrue(hook.is_safe_template_copy("cp -n a/.env.sample a/.env"))
        self.assertFalse(hook.is_safe_template_copy("cp -n a/.env.sample a/.env\nid"))
        self.assertFalse(hook.is_safe_template_copy("cp -n a/.env.sample b.txt"))
        self.assertFalse(hook.is_safe_template_copy("cp -n README.md a/.env"))


if __name__ == "__main__":
    unittest.main()
