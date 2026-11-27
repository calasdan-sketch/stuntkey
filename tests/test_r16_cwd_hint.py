"""Round 16: `run` does not search the current folder; when the name is a file there, say how to run it."""
import os
import tempfile
import unittest

import _isolation  # noqa: F401
from stuntkey import keychain


class CwdHint(unittest.TestCase):
    def test_bare_name_that_is_a_file_here_gets_a_hint(self):
        old = os.getcwd()
        with tempfile.TemporaryDirectory() as d:
            open(os.path.join(d, "tool.bat"), "w").close()
            os.chdir(d)
            try:
                with self.assertRaises(keychain.CannotRun) as cm:
                    keychain.locate_program("tool.bat", env={"PATH": ""})
            finally:
                os.chdir(old)
        self.assertEqual(cm.exception.code, 127)
        self.assertIn("command not found: tool.bat", str(cm.exception))
        self.assertIn("." + os.sep + "tool.bat", str(cm.exception))

    def test_plain_missing_name_has_no_hint(self):
        with self.assertRaises(keychain.CannotRun) as cm:
            keychain.locate_program("nosuchcmd-xyz", env={"PATH": ""})
        self.assertNotIn("this folder", str(cm.exception))


if __name__ == "__main__":
    unittest.main()
