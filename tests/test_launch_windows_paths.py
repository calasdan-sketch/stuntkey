"""Windows paths in the hook's `cd` handling (found on a real Windows run).

`cd C:\\proj && cat .e$(foo)nv` was read with POSIX rules: the drive path became a
relative one, the project's .env was never looked at, and the command passed.
The Windows rules are exercised here on any system by asking for them."""
import os
import tempfile
import unittest

from stuntkey import hooksec


class WindowsPaths(unittest.TestCase):
    def test_backslash_drive_path_is_absolute(self):
        self.assertEqual(hooksec._join("C:\\work", "C:\\proj\\app", windows=True), "C:\\proj\\app")

    def test_forward_slash_drive_path_is_absolute(self):
        self.assertEqual(hooksec._join("C:\\work", "D:/proj/app", windows=True), "D:\\proj\\app")

    def test_git_bash_path(self):
        self.assertEqual(hooksec._join("C:\\work", "/c/Users/me/app", windows=True),
                         "C:\\Users\\me\\app")
        self.assertEqual(hooksec._join("C:\\work", "/d", windows=True), "D:\\")

    def test_dot_dot_goes_up_one_folder(self):
        self.assertEqual(hooksec._join("C:\\a\\b", "..", windows=True), "C:\\a")
        self.assertEqual(hooksec._join("C:\\a\\b", "..\\..\\c", windows=True), "C:\\c")

    def test_relative_name_goes_below_the_working_folder(self):
        self.assertEqual(hooksec._join("C:\\a", "sub\\x", windows=True), "C:\\a\\sub\\x")

    def test_ancestors_walk_up_to_the_drive_root(self):
        self.assertEqual(hooksec._ancestors("C:\\a\\b\\c", windows=True),
                         ["C:\\a\\b\\c", "C:\\a\\b", "C:\\a", "C:\\"])
        self.assertEqual(hooksec._ancestors("C:\\", windows=True), ["C:\\"])

    def test_posix_rules_unchanged(self):
        self.assertEqual(hooksec._join("/a/b", "..", windows=False), "/a")
        self.assertEqual(hooksec._join("/a", "/etc", windows=False), "/etc")
        self.assertEqual(hooksec._ancestors("/a/b", windows=False), ["/a/b", "/a", "/"])

    @unittest.skipUnless(os.name == "nt", "needs a real Windows path")
    def test_real_windows_folder_with_dotenv_is_found_through_cd(self):
        proj = tempfile.mkdtemp()
        with open(os.path.join(proj, ".env"), "w") as f:
            f.write("X=1\n")
        elsewhere = tempfile.mkdtemp()
        dirs, unsure = hooksec.candidate_dirs("cd %s && cat .e nv" % proj, elsewhere)
        self.assertFalse(unsure)
        self.assertIn(os.path.normpath(proj), [os.path.normpath(d) for d in dirs])


if __name__ == "__main__":
    unittest.main()
