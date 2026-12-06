"""Windows cases the first GitHub run showed: a path with no drive letter, and file:// with a drive."""
import json
import unittest

from stuntkey import hook, hooksec


class DriveLessPaths(unittest.TestCase):
    def test_root_means_the_drive_of_the_working_folder(self):
        f = lambda p, cwd: hooksec._on_cwd_drive(p, cwd, windows=True)
        self.assertEqual(f("/", r"C:\Users\x\proj"), "C:/")
        self.assertEqual(f("\\data", r"E:\work"), "E:\\data")
        self.assertEqual(f("/data/x", r"E:\work"), "E:/data/x")

    def test_left_alone_when_it_is_not_that_case(self):
        f = lambda p, cwd: hooksec._on_cwd_drive(p, cwd, windows=True)
        self.assertEqual(f(r"D:\x", r"C:\proj"), r"D:\x")                 # has a drive
        self.assertEqual(f("//server/share", r"C:\proj"), "//server/share")  # a network path
        self.assertEqual(f("rel/x", r"C:\proj"), "rel/x")
        self.assertEqual(hooksec._on_cwd_drive("/", "/home/me", windows=False), "/")


class FileUris(unittest.TestCase):
    def denied(self, uri):
        payload = {"tool_name": "mcp__fs__read_file", "tool_input": {"uri": uri}, "cwd": "/tmp"}
        code, out = hook._check(json.dumps(payload))
        return bool(out) and '"permissionDecision": "deny"' in out

    def test_drive_after_the_slashes_is_a_path_not_a_host(self):
        for uri in (r"file://C:\Users\me\proj\.env", "file://C:/Users/me/proj/.env",
                    "file:///C:/Users/me/proj/.env", "file://localhost/C:/Users/me/proj/.env"):
            with self.subTest(uri=uri):
                self.assertTrue(self.denied(uri), uri)

    def test_an_ordinary_file_is_fine(self):
        self.assertFalse(self.denied("file://C:/Users/me/proj/readme.txt"))


if __name__ == "__main__":
    unittest.main()
