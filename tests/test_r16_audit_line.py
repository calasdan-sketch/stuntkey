"""Round 16: `audit show` prints a hook note as words, not as "None - -- -> 0 (HOOK-POST-SHAPE-UNVE)"."""
import unittest

import _isolation  # noqa: F401
from stuntkey import cmds


class AuditLine(unittest.TestCase):
    def test_hook_note_row(self):
        line = cmds.audit_line({"result": "HOOK-POST-SHAPE-UNVERIFIED", "ts": 0}, "2026-11-27 17:08")
        self.assertNotIn("None", line)
        self.assertNotIn("--", line)
        self.assertIn("HOOK-POST-SHAPE-UNVERIFIED", line)

    def test_call_row_unchanged(self):
        line = cmds.audit_line({"service": "github", "method": "GET", "host": "api.github.com",
                                "path": "/user", "status": 200, "result": "ok"}, "T")
        self.assertEqual(line, "T  github  GET api.github.com/user  -> 200 (ok)")


if __name__ == "__main__":
    unittest.main()
