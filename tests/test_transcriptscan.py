"""`stuntkey scan --transcripts` and the sandbox entry `doctor` suggests. Made-up keys only."""
import contextlib
import io
import json
import os
import shutil
import tempfile
import unittest
from unittest import mock

import _isolation  # noqa: F401
from stuntkey import cli, sandboxcheck, scrub, transcriptscan

STORED = "lb77aa0912bbcdef99aa12cd34ef5678"
INENV = "Zq9abcDEF12345xyzzz1"
FORMAT = "ghp_" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5"


class Transcripts(unittest.TestCase):
    def setUp(self):
        self.home = tempfile.mkdtemp(prefix="sktr")
        self.addCleanup(shutil.rmtree, self.home, True)
        self.proj = os.path.join(self.home, "work")
        os.makedirs(self.proj)
        env = {"HOME": self.home, "USERPROFILE": self.home, "MY_API_KEY": INENV,
               "STUNTKEY_KEYCHAIN": "file:" + os.path.join(self.home, "kc")}
        p = mock.patch.dict(os.environ, env)
        p.start()
        self.addCleanup(p.stop)
        for name in ("CLAUDE_CONFIG_DIR", "CODEX_HOME"):
            os.environ.pop(name, None)
        old = os.getcwd()
        os.chdir(self.proj)
        self.addCleanup(os.chdir, old)
        scrub.remember_key("other/OTHER_KEY", STORED)

    def chat(self, name, text, folder=(".claude", "projects", "p")):
        path = os.path.join(self.home, *folder, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(json.dumps({"type": "user"}) + "\n" + json.dumps({"out": text}) + "\n")
        return path

    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(["scan", "--transcripts", *argv])
        for key in (STORED, INENV, FORMAT):
            self.assertNotIn(key, out.getvalue() + err.getvalue())
        return code, out.getvalue()

    def test_clean(self):
        self.chat("a.jsonl", "nothing here, sk-xxxxxxxxxxxxxxxxxxxxxxxx is a stand-in")
        code, out = self.run_cli()
        self.assertEqual(code, 0)
        self.assertIn("No key found", out)

    def test_each_kind_is_found(self):
        self.chat("a.jsonl", f"curl said {STORED} is wrong")
        self.chat("b.jsonl", f"token {FORMAT}", (".codex", "sessions", "2026"))
        self.chat("c.txt", f"Error: {INENV}", (".claude", "projects", "p", "s1", "tool-results"))
        self.chat("d.jsonl", "fine")
        code, out = self.run_cli("--json")
        self.assertEqual(code, 1)
        got = json.loads(out)["transcripts"]
        self.assertEqual(got["files"], 4)
        kinds = {os.path.basename(f["file"]): f["kinds"] for f in got["findings"]}
        self.assertEqual(kinds, {"a.jsonl": [transcriptscan.KINDS[0]], "b.jsonl": [transcriptscan.KINDS[1]],
                                 "c.txt": [transcriptscan.KINDS[2]]})
        self.assertTrue(all(f["lines"] == 1 for f in got["findings"]))

    def test_stuntkeys_own_log_is_looked_at(self):
        path = transcriptscan.own_log()
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(json.dumps({"path": "/v1/" + STORED}) + "\n")
        code, out = self.run_cli()
        self.assertEqual(code, 1)
        self.assertIn("leave this file", out)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "no pipes in folders here")
    def test_a_pipe_is_left_out(self):
        self.chat("a.jsonl", "fine")
        os.mkfifo(os.path.join(self.home, ".claude", "projects", "p", "x.log"))
        self.assertEqual(self.run_cli()[0], 0)

    def test_no_limit_that_is_never_reached(self):
        for argv in (["--seconds", "nan"], ["--seconds", "0"], ["--seconds", "-1"], ["."+os.sep+"x"], ["--agent-configs"], ["--sarif"]):
            self.assertEqual(self.run_cli(*argv)[0], 2, argv)
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(cli.main(["scan", "--seconds", "5"]), 2)

    def test_a_key_across_the_edge_of_a_piece(self):
        self.chat("long.jsonl", "a " * ((transcriptscan.CHUNK - 40) // 2) + STORED + " b" * 9000)
        self.assertEqual(self.run_cli()[0], 1)

    def test_other_folders_and_the_newest_first(self):
        old = self.chat("old.jsonl", "fine", ("elsewhere", "projects", "p"))
        self.chat("new.jsonl", "fine", ("codexhome", "sessions"))
        os.utime(old, (1, 1))
        where = {"CLAUDE_CONFIG_DIR": os.path.join(self.home, "elsewhere"), "CODEX_HOME": os.path.join(self.home, "codexhome")}
        got = transcriptscan.files(transcriptscan.roots(self.home, where))
        self.assertEqual([os.path.basename(p) for p in got], ["new.jsonl", "old.jsonl"])

    def test_one_that_cannot_be_opened_is_not_clean(self):
        self.chat("a.jsonl", "fine")
        with mock.patch.object(transcriptscan, "_pieces", side_effect=OSError):
            code, out = self.run_cli()
        self.assertEqual(code, 2)
        self.assertIn("Could not be opened: 1", out)

    def test_no_chats_at_all_is_said(self):
        self.assertIn("No saved chats", self.run_cli()[1])

    def test_out_of_time_is_not_clean(self):
        self.chat("a.jsonl", "fine")
        code, out = self.run_cli("--seconds", "0.0000001")
        self.assertEqual(code, 2)
        self.assertIn("NOT LOOKED AT, or only in part: 1", out)


class SandboxEntry(unittest.TestCase):
    def test_names_and_paths_only(self):
        d = tempfile.mkdtemp(prefix="sksb")
        self.addCleanup(shutil.rmtree, d, True)
        for name in (".env", ".env.example"):
            with open(os.path.join(d, name), "w", encoding="utf-8") as f:
                f.write("A=1\n")
        text = sandboxcheck.suggestion(d, {"MY_API_KEY": INENV, "LANG": "C"})
        self.assertNotIn(INENV, text)
        creds = json.loads(text)["sandbox"]["credentials"]
        self.assertEqual(creds, {"files": [{"path": os.path.join(d, ".env"), "mode": "deny"}],
                                 "envVars": [{"name": "MY_API_KEY", "mode": "deny"}]})
        self.assertEqual(sandboxcheck.suggestion(os.path.join(d, "none"), {}), "")

    def test_the_printed_setting_is_only_json(self):
        d = tempfile.mkdtemp(prefix="sksb a folder with spaces ")
        self.addCleanup(shutil.rmtree, d, True)
        with open(os.path.join(d, ".env"), "w", encoding="utf-8") as f:
            f.write("A=1\n")
        out, err = io.StringIO(), io.StringIO()
        old = os.getcwd()
        os.chdir(d)
        self.addCleanup(os.chdir, old)
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            self.assertEqual(cli.main(["doctor", "--sandbox-setting"]), 0)
        paths = [f["path"] for f in json.loads(out.getvalue())["sandbox"]["credentials"]["files"]]
        self.assertEqual([os.path.basename(p) for p in paths], [".env"])
        self.assertIn("merge", err.getvalue())


if __name__ == "__main__":
    unittest.main()
