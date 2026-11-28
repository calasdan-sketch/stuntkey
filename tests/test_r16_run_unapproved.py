"""Round 16: `run` on a recipe that is saved but not approved says so (it used to say "No key saved")."""
import contextlib
import io
import os
import sys
import unittest
from unittest import mock

import _isolation  # noqa: F401
from stuntkey import cli, keychain, recipetrust

PROBLEM = ("The recipe 'github' was made by a person or program on this computer and has not "
           "been approved yet, so stuntkey will not use it. Only you can approve it: run "
           "`stuntkey recipe approve github` in a terminal.")


class RunUnapproved(unittest.TestCase):
    def test_run_names_the_approval_step_not_a_missing_key(self):
        old = os.environ.get("STUNTKEY_KEYCHAIN")
        os.environ["STUNTKEY_KEYCHAIN"] = "memory"
        out, err = io.StringIO(), io.StringIO()
        try:
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), \
                    mock.patch.object(recipetrust, "use_problem", return_value=PROBLEM):
                code = cli.main(["run", "github", "--", sys.executable, "-c", "pass"])
        finally:
            keychain._memory.clear()
            if old is None:
                os.environ.pop("STUNTKEY_KEYCHAIN", None)
            else:
                os.environ["STUNTKEY_KEYCHAIN"] = old
        self.assertEqual(code, 1)
        self.assertIn("stuntkey recipe approve github", err.getvalue())
        self.assertNotIn("No key saved", err.getvalue())


if __name__ == "__main__":
    unittest.main()
