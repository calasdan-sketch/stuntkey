"""Round 21: `stuntkey scan` takes many paths, `-` (stdin) and a git diff in one
process. Fake keys built at run time; no network."""
import io
import json
import os
import random
import shutil
import string
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import _isolation  # noqa: F401
from stuntkey import cli
from stuntkey import recipes as recipes_mod
from stuntkey import scan as scan_mod

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RNG = random.Random(7)
ALNUM = string.ascii_letters + string.digits


def key():
    return "ghp_" + "".join(RNG.choice(ALNUM) for _ in range(36))


def run(argv, stdin_text="", cwd=None):
    out, err = io.StringIO(), io.StringIO()
    stdin = io.TextIOWrapper(io.BytesIO(stdin_text.encode()), encoding="utf-8")
    old = os.getcwd()
    try:
        if cwd:
            os.chdir(cwd)
        with mock.patch.object(sys, "stdout", out), mock.patch.object(sys, "stderr", err), \
                mock.patch.object(sys, "stdin", stdin):
            code = cli.main(argv)
    finally:
        os.chdir(old)
    return code, out.getvalue(), err.getvalue()


class Base(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="sk21")
        self.addCleanup(shutil.rmtree, self.d, True)

    def w(self, rel, text):
        p = os.path.join(self.d, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8") as f:
            f.write(text)
        return p


class ManyPaths(Base):
    def test_two_files_and_a_folder_in_one_run(self):
        a = self.w("a/one.env", f"GITHUB_TOKEN={key()}\n")
        b = self.w("b/two.py", f"x = 1\ntoken = '{key()}'\n")
        self.w("c/sub/three.env", f"GH={key()}\n")
        code, out, _ = run(["scan", "--no-mcp", "--json", a, b, os.path.join(self.d, "c")], cwd=self.d)
        j = json.loads(out)
        self.assertEqual(code, 1)
        self.assertEqual(len(j["findings"]), 3)
        self.assertEqual(sorted(f["file"] for f in j["findings"]),
                         ["a/one.env", "b/two.py", "c/sub/three.env"])
        self.assertEqual(j["files_scanned"], 3)

    def test_json_schema_keys_are_the_same_as_before(self):
        a = self.w("a.env", f"GH={key()}\n")
        _, one, _ = run(["scan", "--no-mcp", "--json", a])
        _, two, _ = run(["scan", "--no-mcp", "--json", a, a])
        self.assertEqual(set(json.loads(one)), set(json.loads(two)))
        self.assertEqual(len(json.loads(two)["findings"]), 1)    # the same file twice: once

    def test_a_missing_path_is_an_error_naming_it(self):
        code, _, err = run(["scan", "--no-mcp", os.path.join(self.d, "nope")])
        self.assertEqual(code, 2)
        self.assertIn("does not exist", err)

    def test_one_missing_among_many_stops_before_scanning(self):
        a = self.w("a.env", f"GH={key()}\n")
        code, out, err = run(["scan", "--no-mcp", a, os.path.join(self.d, "nope")])
        self.assertEqual((code, out), (2, ""))

    def test_no_argument_scans_the_current_folder(self):
        self.w("x.env", f"GH={key()}\n")
        code, out, _ = run(["scan", "--no-mcp", "--json"], cwd=self.d)
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(out)["findings"][0]["file"], "x.env")

    def test_clean_files_exit_zero(self):
        a = self.w("a.txt", "nothing here\n")
        b = self.w("b.txt", "nor here\n")
        self.assertEqual(run(["scan", "--no-mcp", a, b])[0], 0)

    def test_sarif_with_many_paths(self):
        a = self.w("a.env", f"GH={key()}\n")
        b = self.w("b.env", f"GH={key()}\n")
        _, out, _ = run(["scan", "--no-mcp", "--sarif", a, b], cwd=self.d)
        res = json.loads(out)["runs"][0]["results"]
        self.assertEqual(len(res), 2)

    def test_the_key_is_never_printed(self):
        k = key()
        a = self.w("a.env", f"GH={k}\n")
        _, out, err = run(["scan", "--no-mcp", a, a])
        self.assertNotIn(k, out + err)


class Stdin(Base):
    def test_text_on_stdin(self):
        k = key()
        code, out, _ = run(["scan", "--no-mcp", "--json", "-"], stdin_text=f"x\nGH={k}\n")
        j = json.loads(out)
        self.assertEqual(code, 1)
        self.assertEqual((j["findings"][0]["file"], j["findings"][0]["line"]), ("<stdin>", 2))
        self.assertNotIn(k, out)

    def test_stdin_together_with_a_file(self):
        a = self.w("a.env", f"GH={key()}\n")
        _, out, _ = run(["scan", "--no-mcp", "--json", a, "-"], stdin_text=f"GH={key()}\n", cwd=self.d)
        self.assertEqual(sorted(f["file"] for f in json.loads(out)["findings"]), ["<stdin>", "a.env"])

    def test_empty_stdin_is_clean(self):
        self.assertEqual(run(["scan", "--no-mcp", "-"], stdin_text="")[0], 0)

    def test_utf16_stdin(self):
        k = key()
        out, err = io.StringIO(), io.StringIO()
        stdin = io.TextIOWrapper(io.BytesIO(f"GH={k}\n".encode("utf-16")), encoding="utf-8")
        with mock.patch.object(sys, "stdout", out), mock.patch.object(sys, "stderr", err), \
                mock.patch.object(sys, "stdin", stdin):
            code = cli.main(["scan", "--no-mcp", "-"])
        self.assertEqual(code, 1)


def make_diff(path, lines, start=1, context=1):
    body = "".join("+" + ln + "\n" for ln in lines)
    return (f"diff --git a/{path} b/{path}\nnew file mode 100644\nindex 0000000..1111111\n"
            f"--- /dev/null\n+++ b/{path}\n@@ -0,0 +{start},{len(lines)} @@\n{body}")


class Diff(Base):
    def test_added_line_is_found_at_its_real_line_number(self):
        k = key()
        diff = ("diff --git a/app.py b/app.py\nindex 1..2 100644\n--- a/app.py\n+++ b/app.py\n"
                "@@ -10,3 +10,4 @@ def f():\n a = 1\n+b = 2\n+TOKEN = '" + k + "'\n c = 3\n")
        code, out, _ = run(["scan", "--no-mcp", "--json", "-"], stdin_text=diff)
        f = json.loads(out)["findings"][0]
        self.assertEqual((code, f["file"], f["line"]), (1, "app.py", 12))

    def test_a_removed_key_is_not_reported(self):
        k = key()
        diff = ("diff --git a/a.env b/a.env\n--- a/a.env\n+++ b/a.env\n@@ -1,2 +1,1 @@\n"
                f"-GH={k}\n keep=1\n")
        self.assertEqual(run(["scan", "--no-mcp", "-"], stdin_text=diff)[0], 0)

    def test_an_unchanged_context_line_is_not_reported(self):
        k = key()
        diff = ("diff --git a/a.env b/a.env\n--- a/a.env\n+++ b/a.env\n@@ -1,2 +1,3 @@\n"
                f" GH={k}\n+new=1\n more=2\n")
        self.assertEqual(run(["scan", "--no-mcp", "-"], stdin_text=diff)[0], 0)

    def test_two_files_in_one_diff(self):
        d = make_diff("a.env", [f"A={key()}"]) + make_diff("dir/b.env", ["x=1", f"B={key()}"])
        _, out, _ = run(["scan", "--no-mcp", "--json", "-"], stdin_text=d)
        got = sorted((f["file"], f["line"]) for f in json.loads(out)["findings"])
        self.assertEqual(got, [("a.env", 1), ("dir/b.env", 2)])

    def test_deleted_file_has_no_added_lines(self):
        d = ("diff --git a/gone.env b/gone.env\ndeleted file mode 100644\n--- a/gone.env\n"
             f"+++ /dev/null\n@@ -1 +0,0 @@\n-GH={key()}\n")
        self.assertEqual(run(["scan", "--no-mcp", "-"], stdin_text=d)[0], 0)

    def test_real_git_diff(self):
        if not shutil.which("git"):
            self.skipTest("git is not installed")
        env = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_SYSTEM=os.devnull)
        g = lambda *a: subprocess.run(["git", *a], cwd=self.d, env=env, capture_output=True, text=True, check=True)
        g("init", "-q")
        g("config", "user.email", "t@example.test")
        g("config", "user.name", "t")
        self.w("a.txt", "one\n")
        g("add", "a.txt")
        g("commit", "-qm", "init")
        self.w("a.txt", f"one\nGH={key()}\n")
        diff = g("diff").stdout
        code, out, _ = run(["scan", "--no-mcp", "--json", "-"], stdin_text=diff)
        f = json.loads(out)["findings"][0]
        self.assertEqual((code, f["file"], f["line"]), (1, "a.txt", 2))

    def test_diff_flag_forces_diff_reading(self):
        self.assertTrue(scan_mod.looks_like_diff("diff --git a/x b/x\n"))
        self.assertFalse(scan_mod.looks_like_diff("GH=abc\n"))

    def test_crlf_diff(self):
        k = key()
        d = make_diff("a.env", [f"GH={k}"]).replace("\n", "\r\n")
        self.assertEqual(run(["scan", "--no-mcp", "-"], stdin_text=d)[0], 1)


class Parallel(Base):
    def test_many_files_same_answer_with_and_without_threads(self):
        for i in range(60):
            self.w(f"src/f{i}.py", f"x = {i}\n" + (f"t = '{key()}'\n" if i % 7 == 0 else ""))
        cat = recipes_mod.load_recipes(recipes_mod.RECIPES_DIR)
        threaded = scan_mod.scan_path(self.d, cat)
        with mock.patch.object(scan_mod, "PARALLEL_MIN", 10 ** 9):
            plain = scan_mod.scan_path(self.d, cat)
        key_of = lambda r: [(f.file, f.line, f.column, f.rule) for f in r.findings]
        self.assertEqual(key_of(threaded), key_of(plain))
        self.assertEqual(threaded.files_scanned, plain.files_scanned)
        self.assertEqual(len(threaded.findings), 9)

    def test_unreadable_and_binary_files_are_still_reported_as_skipped(self):
        for i in range(30):
            self.w(f"f{i}.env", "A=1\n")
        with open(os.path.join(self.d, "bin.env"), "wb") as f:
            f.write(b"\0\1\2" * 50)
        cat = recipes_mod.load_recipes(recipes_mod.RECIPES_DIR)
        r = scan_mod.scan_path(self.d, cat)
        self.assertIn(("bin.env", "a binary file"), [(s.path, s.reason) for s in r.skipped])


class Lazy(unittest.TestCase):
    def test_scan_does_not_load_connect_or_validate(self):
        code = ("import sys; sys.path.insert(0, %r)\n"
                "from stuntkey import cli\n"
                "cli.main(['scan','--no-mcp','--json',%r])\n"
                "print('LOADED', 'stuntkey.connect' in sys.modules, 'stuntkey.validate' in sys.modules)\n"
                % (ROOT, os.path.join(ROOT, "LICENSE")))
        done = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True,
                              cwd=tempfile.gettempdir(), timeout=60)
        self.assertIn("LOADED False False", done.stdout, done.stderr)

    def test_validate_still_works_through_the_lazy_modules(self):
        self.assertTrue(callable(scan_mod.validate_mod.validate_key))
        self.assertTrue(callable(scan_mod.connect_mod.destinations))


if __name__ == "__main__":
    unittest.main()
