"""Round 16: `python -I -m pytest tests` (isolated mode: no current folder on sys.path) must still collect.
Tests import the repo-root package `leakbench`, which is not in the wheel."""
import importlib.util
import os
import subprocess
import sys
import unittest

import _isolation  # noqa: F401
from _isolation import REPO


def _pytest_importable_in_isolated_mode() -> bool:
    """`-I` also drops the per-user site folder, so a pytest installed with `pip install
    --user` is invisible to it. Then this test cannot run here; it is not a stuntkey fault."""
    try:
        return subprocess.run([sys.executable, "-I", "-c", "import pytest"],
                              capture_output=True, timeout=60).returncode == 0
    except Exception:
        return False


@unittest.skipUnless(importlib.util.find_spec("pytest") and _pytest_importable_in_isolated_mode(),
                     "pytest is not importable under `python -I` here (installed in the user site only)")
class IsolatedCollect(unittest.TestCase):
    def test_collects_with_dash_I(self):
        r = subprocess.run([sys.executable, "-I", "-m", "pytest", "--collect-only", "-q",
                            os.path.join("tests", "test_expert_round2.py")],
                           cwd=REPO, capture_output=True, text=True, timeout=180)
        self.assertEqual(r.returncode, 0, (r.stdout + r.stderr)[-600:])


if __name__ == "__main__":
    unittest.main()
