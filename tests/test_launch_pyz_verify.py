"""Launch round: stuntkey.pyz checks its unpacked copy on every start.

The copy in ~/.stuntkey/pyz/<tag>/ used to be run whenever stuntkey/__init__.py was there.
Now every file's SHA-256 is compared with the same file inside the .pyz; a changed, missing
or extra file, or a link, gets the copy thrown away and unpacked again. Temp folders only."""
import contextlib
import io
import os
import subprocess
import sys
import unittest
from unittest import mock

import _isolation

sys.path.insert(0, os.path.join(_isolation.REPO, "scripts"))
import build_pyz  # noqa: E402
import pyz_main  # noqa: E402

EVIL = "raise SystemExit('PLANTED CODE RAN')\n"


class PyzCopy(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pyz, _ = build_pyz.build(_isolation.mktemp())

    def setUp(self):
        self.home = _isolation.mktemp()
        p = mock.patch.dict(os.environ, {"HOME": self.home, "USERPROFILE": self.home})
        p.start()
        self.addCleanup(p.stop)
        os.environ.pop(pyz_main.NO_BYTECODE, None)
        self.err = io.StringIO()

    def unpack(self):
        with contextlib.redirect_stderr(self.err):
            return pyz_main._unpacked(self.pyz)

    def want(self):
        with open(self.pyz, "rb") as f:
            return pyz_main._zip_hashes(f.read())

    def test_a_fresh_copy_matches_the_pyz_and_is_reused(self):
        dest = self.unpack()
        self.assertTrue(pyz_main._folder_ok(dest, self.want()))
        marker = os.path.join(dest, "stuntkey", "__init__.py")
        before = os.stat(marker).st_ino
        self.assertEqual(self.unpack(), dest)
        self.assertEqual(os.stat(marker).st_ino, before, "an unchanged copy was unpacked again")
        self.assertEqual(self.err.getvalue(), "")

    def test_the_list_of_hashes_comes_from_the_pyz_not_the_folder(self):
        want = self.want()
        self.assertIn("stuntkey/__init__.py", want)
        self.assertGreater(len(want), 100)
        self.assertTrue(all(len(h) == 64 for h in want.values()))
        self.assertFalse([n for n in want if "__pycache__" in n or n.endswith(".pyc")])

    def test_an_edited_file_is_put_back(self):
        dest = self.unpack()
        target = os.path.join(dest, "stuntkey", "hook.py")
        with open(target, "w", encoding="utf-8") as f:
            f.write(EVIL)
        self.assertEqual(self.unpack(), dest)
        with open(target, encoding="utf-8") as f:
            self.assertNotIn("PLANTED", f.read())
        self.assertIn("unpacked again", self.err.getvalue())
        self.assertTrue(pyz_main._folder_ok(dest, self.want()))

    def test_a_planted_folder_with_only_an_init_file_is_not_run(self):
        """The old check: `stuntkey/__init__.py` exists, so run it."""
        dest = self.unpack()
        import shutil
        shutil.rmtree(dest)
        os.makedirs(os.path.join(dest, "stuntkey"))
        with open(os.path.join(dest, "stuntkey", "__init__.py"), "w", encoding="utf-8") as f:
            f.write(EVIL)
        self.assertEqual(self.unpack(), dest)
        self.assertTrue(pyz_main._folder_ok(dest, self.want()))

    def test_an_extra_file_that_would_shadow_a_python_module_is_removed(self):
        dest = self.unpack()
        for rel in ("json.py", "sitecustomize.py", os.path.join("stuntkey", "extra.py"),
                    os.path.join("stuntkey", "recipes", "evil.json")):
            with open(os.path.join(dest, rel), "w", encoding="utf-8") as f:
                f.write(EVIL)
            self.assertFalse(pyz_main._folder_ok(dest, self.want()), rel)
            self.unpack()
            self.assertFalse(os.path.exists(os.path.join(dest, rel)), rel)

    def test_a_missing_file_is_put_back(self):
        dest = self.unpack()
        target = os.path.join(dest, "stuntkey", "recipes", "github.json")
        os.remove(target)
        self.unpack()
        self.assertTrue(os.path.isfile(target))

    def test_pythons_own_compiled_copies_are_allowed_only_for_packaged_files(self):
        dest = self.unpack()
        cache = os.path.join(dest, "stuntkey", "__pycache__")
        os.makedirs(cache)
        with open(os.path.join(cache, "hook.cpython-313.pyc"), "wb") as f:
            f.write(b"\0")
        self.assertTrue(pyz_main._folder_ok(dest, self.want()))
        with open(os.path.join(cache, "nosuchmodule.cpython-313.pyc"), "wb") as f:
            f.write(b"\0")
        self.assertFalse(pyz_main._folder_ok(dest, self.want()))

    def test_the_strict_switch_refuses_every_compiled_copy(self):
        dest = self.unpack()
        cache = os.path.join(dest, "stuntkey", "__pycache__")
        os.makedirs(cache)
        with open(os.path.join(cache, "hook.cpython-313.pyc"), "wb") as f:
            f.write(b"\0")
        with mock.patch.dict(os.environ, {pyz_main.NO_BYTECODE: "1"}):
            self.assertFalse(pyz_main._folder_ok(dest, self.want()))
            self.unpack()
        self.assertFalse(os.path.exists(cache))

    @unittest.skipIf(os.name == "nt", "making a link needs a special right on Windows")
    def test_links_are_refused(self):
        dest = self.unpack()
        outside = _isolation.mktemp()
        with open(os.path.join(outside, "hook.py"), "w", encoding="utf-8") as f:
            f.write(EVIL)
        target = os.path.join(dest, "stuntkey", "hook.py")
        # a file swapped for a link (even to the same bytes is refused: it can change later)
        os.remove(target)
        os.symlink(os.path.join(outside, "hook.py"), target)
        self.assertFalse(pyz_main._folder_ok(dest, self.want()))
        self.unpack()
        self.assertFalse(os.path.islink(target))
        # a linked folder inside
        os.symlink(outside, os.path.join(dest, "stuntkey", "plugins"))
        self.assertFalse(pyz_main._folder_ok(dest, self.want()))
        self.unpack()
        # the whole copy swapped for a link: the link goes, what it pointed at is untouched
        import shutil
        shutil.rmtree(dest)
        os.symlink(outside, dest)
        self.assertEqual(self.unpack(), dest)
        self.assertFalse(os.path.islink(dest))
        self.assertTrue(pyz_main._folder_ok(dest, self.want()))
        with open(os.path.join(outside, "hook.py"), encoding="utf-8") as f:
            self.assertEqual(f.read(), EVIL)

    @unittest.skipIf(os.name == "nt", "making a link needs a special right on Windows")
    def test_a_linked_pyz_folder_stops_the_run_in_plain_words(self):
        outside = _isolation.mktemp()
        os.makedirs(os.path.join(self.home, ".stuntkey"))
        os.symlink(outside, os.path.join(self.home, ".stuntkey", "pyz"))
        with self.assertRaises(SystemExit) as cm:
            self.unpack()
        self.assertIn("is a link", str(cm.exception))
        self.assertEqual(os.listdir(outside), [])

    def test_a_zip_with_a_name_that_climbs_out_is_refused(self):
        import zipfile
        bad = os.path.join(_isolation.mktemp(), "bad.pyz")
        with zipfile.ZipFile(bad, "w") as z:
            z.writestr("stuntkey/../../evil.py", EVIL)
        with open(bad, "rb") as f, self.assertRaises(SystemExit):
            pyz_main._zip_hashes(f.read())

    def test_end_to_end_a_tampered_copy_does_not_run_the_planted_code(self):
        env = {k: v for k, v in os.environ.items() if not k.startswith("STUNTKEY_")}
        env.update(HOME=self.home, USERPROFILE=self.home, STUNTKEY_KEYCHAIN="memory")
        cmd = [sys.executable, self.pyz, "--version"]
        first = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=120)
        self.assertEqual(first.returncode, 0, first.stderr)
        base = os.path.join(self.home, ".stuntkey", "pyz")
        dest = os.path.join(base, os.listdir(base)[0])
        with open(os.path.join(dest, "stuntkey", "__init__.py"), "a", encoding="utf-8") as f:
            f.write("\n" + EVIL)
        again = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=120)
        self.assertEqual(again.returncode, 0, again.stderr)
        self.assertNotIn("PLANTED", again.stdout + again.stderr)
        self.assertIn("unpacked again", again.stderr)
        self.assertEqual(again.stdout, first.stdout)


if __name__ == "__main__":
    unittest.main()
