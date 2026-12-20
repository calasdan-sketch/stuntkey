"""The suite never touches the real ~/.stuntkey, and no STUNTKEY_* variable crosses a test boundary."""
import os
import unittest

import _isolation


class TestIsolationGuard(unittest.TestCase):
    def test_real_stuntkey_folder_is_unchanged(self):
        # compared read-only: sizes, mtimes and the sha256 of index.json (this includes
        # the activity log) as they were when the first test module was imported
        now = _isolation.real_stuntkey_state(_isolation.REAL_HOME)
        self.assertEqual(now, _isolation.REAL_STATE_AT_START)

    def test_home_is_not_the_real_one(self):
        self.assertNotEqual(os.path.normcase(os.path.expanduser("~")),
                            os.path.normcase(_isolation.REAL_HOME))

    def test_exported_stuntkey_variables_never_reach_a_test(self):
        leftovers = [k for k in os.environ
                     if k.startswith("STUNTKEY_") and k != "STUNTKEY_TEST_HOME"]
        self.assertEqual(leftovers, [])

    def test_restore_env_undoes_what_a_test_sets(self):
        snap = _isolation.snapshot_env()
        os.environ["STUNTKEY_KEYCHAIN"] = "memory"
        _isolation.restore_env(snap)
        self.assertNotIn("STUNTKEY_KEYCHAIN", os.environ)

    def test_a_helper_process_does_not_delete_the_shared_home_when_it_exits(self):
        # A test that starts helper processes (multiprocessing with spawn or forkserver)
        # makes each of them import this helper too. Each one then removed the PARENT's
        # shared home at exit, mid-run: later tests found a signing secret with no signed
        # state and were refused ("treating itself as stopped"). GitHub, 2026-12-10:
        # Windows (all Pythons) and Linux with Python 3.14, on and off.
        import subprocess
        import sys
        here = os.path.dirname(os.path.abspath(__file__))
        marker = os.path.join(_isolation.FAKE_HOME, "still-here.txt")
        with open(marker, "w") as f:
            f.write("x")
        self.addCleanup(lambda: os.path.exists(marker) and os.remove(marker))
        done = subprocess.run([sys.executable, "-c", "import _isolation"], cwd=here,
                              env=dict(os.environ, PYTHONPATH=_isolation.REPO),
                              capture_output=True, timeout=120)
        self.assertEqual(done.returncode, 0, done.stderr.decode("utf-8", "replace")[-400:])
        self.assertTrue(os.path.exists(marker), "a helper process removed the shared test home")

    def test_scrub_env_removes_exported_values(self):
        snap = _isolation.snapshot_env()
        try:
            os.environ["STUNTKEY_KEYCHAIN"] = "memory"
            _isolation.scrub_env()
            self.assertNotIn("STUNTKEY_KEYCHAIN", os.environ)
        finally:
            _isolation.restore_env(snap)


if __name__ == "__main__":
    unittest.main()
