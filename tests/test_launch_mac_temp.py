"""A Mac's per-user temp folder is /var/folders/xx/hash/T/ - the hook must treat it as a temp folder."""
import unittest
from stuntkey import hook


class MacTempFolder(unittest.TestCase):
    def test_var_folders_is_temp(self):
        for p in ("/var/folders/ab/c1d2e3f4/T/build/out.txt",
                  "/private/var/folders/ab/c1d2e3f4/T/x.env",
                  "/var/folders/zz/yy/T/TemporaryItems/a"):
            self.assertTrue(hook._TEMP_PATH_RE.search(p), p)

    def test_ordinary_paths_are_not(self):
        for p in ("/home/me/project/main.py", "/Users/me/folders/a.txt", "/usr/var/foldersx"):
            self.assertFalse(hook._TEMP_PATH_RE.search(p), p)


if __name__ == "__main__":
    unittest.main()
