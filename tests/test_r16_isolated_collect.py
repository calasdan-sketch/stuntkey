"""Round 16: `python -I -m pytest tests` (isolated mode: no current folder on sys.path) must still collect.
Tests import the repo-root package `leakbench`, which is not in the wheel."""
import importlib.util
import os
import subprocess
import sys
import unittest

import _isolation  # noqa: F401
from _isolation import REPO


@unittest.skipUnless(importlib.util.find_spec("pytest"), "pytest not installed")
class IsolatedCollect(unittest.TestCase):
    def test_collects_with_dash_I(self):
        r = subprocess.run([sys.executable, "-I", "-m", "pytest", "--collect-only", "-q",
                            os.path.join("tests", "test_expert_round2.py")],
                           cwd=REPO, capture_output=True, text=True, timeout=180)
        self.assertEqual(r.returncode, 0, (r.stdout + r.stderr)[-600:])


if __name__ == "__main__":
    unittest.main()
