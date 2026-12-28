"""Round 21 features: pre-push hook, SARIF structure, `log verify` / `log
checkpoint`, the doctor row about Claude Code's sandbox credentials. Fake keys
built at run time; the git tests use a throwaway repo and a local bare remote."""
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
from stuntkey import broker, cli, gitscan, logreport, sandboxcheck
from stuntkey import recipes as recipes_mod
from stuntkey import scan as scan_mod

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RNG = random.Random(11)
ALNUM = string.ascii_letters + string.digits


def key():
    return "ghp_" + "".join(RNG.choice(ALNUM) for _ in range(36))


def run(argv, cwd=None, stdin_text=""):
    out, err = io.StringIO(), io.StringIO()
    old = os.getcwd()
    try:
        if cwd:
            os.chdir(cwd)
        with mock.patch.object(sys, "stdout", out), mock.patch.object(sys, "stderr", err), \
                mock.patch.object(sys, "stdin", io.StringIO(stdin_text)):
            code = cli.main(argv)
    finally:
        os.chdir(old)
    return code, out.getvalue(), err.getvalue()


GIT_ENV = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_SYSTEM=os.devnull,
               GIT_TERMINAL_PROMPT="0")


def git(cwd, *args, check=True, env=None):
    return subprocess.run(["git", *args], cwd=cwd, env=env or GIT_ENV, capture_output=True,
                          text=True, check=check)


@unittest.skipUnless(shutil.which("git"), "git is not installed")
class PrePush(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="sk21pp")
        self.addCleanup(shutil.rmtree, self.d, True)
        self.remote = os.path.join(self.d, "remote.git")
        self.work = os.path.join(self.d, "work")
        os.makedirs(self.work)
        git(self.d, "init", "-q", "--bare", self.remote)
        git(self.work, "init", "-q")
        git(self.work, "config", "user.email", "t@example.test")
        git(self.work, "config", "user.name", "t")
        git(self.work, "remote", "add", "origin", self.remote)
        self.env = dict(GIT_ENV, PYTHONPATH=ROOT)

    def commit(self, name, text):
        with open(os.path.join(self.work, name), "w") as f:
            f.write(text)
        git(self.work, "add", name)
        git(self.work, "commit", "-qm", "add " + name)

    def install(self):
        path = gitscan.install_hook(self.work, "pre-push")
        with open(path, encoding="utf-8") as f:
            text = f.read()
        # the source checkout is not installed: let the hook's python find it
        for flag in (" -I ", " -P "):
            text = text.replace(flag + "-m stuntkey", " -m stuntkey").replace(flag + ROOT, " " + ROOT)
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
        return path

    def test_install_writes_an_executable_marked_hook(self):
        path = gitscan.install_hook(self.work, "pre-push")
        self.assertEqual(os.path.basename(path), "pre-push")
        text = open(path, encoding="utf-8").read()
        self.assertIn(gitscan.PUSH_HOOK_MARK, text)
        self.assertIn("scan-git --pre-push", text)
        if os.name == "posix":
            self.assertTrue(os.access(path, os.X_OK))
        self.assertFalse(os.path.exists(os.path.join(self.work, ".git", "hooks", "pre-commit")))

    def test_install_through_the_cli(self):
        code, out, _ = run(["scan-git", "--install-hook", "--pre-push", self.work])
        self.assertEqual(code, 0)
        self.assertTrue(os.path.isfile(os.path.join(self.work, ".git", "hooks", "pre-push")))

    def test_install_twice_is_fine_but_a_foreign_hook_is_not_overwritten(self):
        gitscan.install_hook(self.work, "pre-push")
        gitscan.install_hook(self.work, "pre-push")
        p = os.path.join(self.work, ".git", "hooks", "pre-push")
        with open(p, "w") as f:
            f.write("#!/bin/sh\necho mine\n")
        with self.assertRaises(OSError):
            gitscan.install_hook(self.work, "pre-push")
        self.assertIn("echo mine", open(p).read())

    def test_clean_push_goes_through_and_a_key_push_is_blocked(self):
        self.commit("a.txt", "hello\n")
        self.install()
        ok = git(self.work, "push", "origin", "HEAD:refs/heads/main", env=self.env, check=False)
        self.assertEqual(ok.returncode, 0, ok.stderr)
        self.commit("k.env", f"GH={key()}\n")
        bad = git(self.work, "push", "origin", "HEAD:refs/heads/main", env=self.env, check=False)
        self.assertNotEqual(bad.returncode, 0)
        self.assertIn("blocked", bad.stderr)
        # the remote did not get the commit
        heads = git(self.remote, "log", "--oneline", "main").stdout.strip().splitlines()
        self.assertEqual(len(heads), 1)

    def test_a_brand_new_branch_is_scanned_back_to_what_the_remote_has(self):
        self.commit("a.txt", "hello\n")
        self.install()
        git(self.work, "push", "origin", "HEAD:refs/heads/main", env=self.env)
        git(self.work, "fetch", "origin", env=self.env)
        git(self.work, "checkout", "-q", "-b", "feature")
        self.commit("k.env", f"GH={key()}\n")
        bad = git(self.work, "push", "origin", "feature", env=self.env, check=False)
        self.assertNotEqual(bad.returncode, 0)

    def test_deleting_a_remote_branch_is_not_blocked(self):
        self.commit("a.txt", "hello\n")
        self.install()
        git(self.work, "push", "origin", "HEAD:refs/heads/main", "HEAD:refs/heads/extra", env=self.env)
        gone = git(self.work, "push", "origin", ":extra", env=self.env, check=False)
        self.assertEqual(gone.returncode, 0, gone.stderr)

    def test_an_old_key_already_on_the_remote_does_not_block_a_new_push(self):
        self.commit("k.env", f"GH={key()}\n")
        git(self.work, "push", "origin", "HEAD:refs/heads/main", env=self.env)       # no hook yet
        self.install()
        git(self.work, "fetch", "origin", env=self.env)
        self.commit("b.txt", "fine\n")
        ok = git(self.work, "push", "origin", "HEAD:refs/heads/main", env=self.env, check=False)
        self.assertEqual(ok.returncode, 0, ok.stderr)

    def test_push_ranges_parsing(self):
        sha, other = "a" * 40, "b" * 40
        zero = "0" * 40
        lines = (f"refs/heads/x {sha} refs/heads/x {other}\n"
                 f"refs/heads/n {sha} refs/heads/n {zero}\n"
                 f"(delete) {zero} refs/heads/d {other}\nnot a ref line\n")
        self.assertEqual(gitscan.push_ranges(lines),
                         [[f"{other}..{sha}"], [sha, "--not", "--remotes"]])

    def test_scan_git_pre_push_command_reports_a_key_and_never_prints_it(self):
        self.commit("a.txt", "hello\n")
        base = git(self.work, "rev-parse", "HEAD").stdout.strip()
        k = key()
        self.commit("k.env", f"GH={k}\n")
        head = git(self.work, "rev-parse", "HEAD").stdout.strip()
        line = f"refs/heads/main {head} refs/heads/main {base}\n"
        code, out, err = run(["scan-git", "--pre-push", self.work], stdin_text=line)
        self.assertEqual(code, 1)
        self.assertNotIn(k, out + err)


class Sarif(unittest.TestCase):
    """The shape GitHub code scanning needs (SARIF 2.1.0)."""

    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="sk21sa")
        self.addCleanup(shutil.rmtree, self.d, True)
        self.k = key()
        with open(os.path.join(self.d, "a.env"), "w") as f:
            f.write(f"GH={self.k}\n")
        os.makedirs(os.path.join(self.d, "src dir"))
        with open(os.path.join(self.d, "src dir", "b.py"), "w") as f:
            f.write(f"x=1\ntoken = '{key()}'\n")

    def doc(self):
        code, out, _ = run(["scan", "--no-mcp", "--sarif", self.d])
        self.assertEqual(code, 1)
        return json.loads(out)

    def test_top_level_shape(self):
        d = self.doc()
        self.assertEqual(d["version"], "2.1.0")
        self.assertTrue(d["$schema"].endswith("sarif-2.1.0.json"))
        self.assertEqual(len(d["runs"]), 1)
        drv = d["runs"][0]["tool"]["driver"]
        self.assertEqual(drv["name"], "stuntkey")
        self.assertTrue(drv["version"])

    def test_every_result_points_at_a_declared_rule_and_a_real_location(self):
        run_ = self.doc()["runs"][0]
        rules = run_["tool"]["driver"]["rules"]
        self.assertTrue(run_["results"])
        for r in run_["results"]:
            self.assertEqual(rules[r["ruleIndex"]]["id"], r["ruleId"])
            self.assertIn(r["level"], ("error", "warning", "note", "none"))
            self.assertTrue(r["message"]["text"])
            loc = r["locations"][0]["physicalLocation"]
            self.assertGreaterEqual(loc["region"]["startLine"], 1)
            self.assertGreaterEqual(loc["region"]["startColumn"], 1)
            self.assertNotIn(" ", loc["artifactLocation"]["uri"])        # URI-encoded
            self.assertFalse(loc["artifactLocation"]["uri"].startswith("/"))
            self.assertEqual(len(r["partialFingerprints"]["stuntkeyKey/v1"]), 64)

    def test_the_key_is_not_in_the_document(self):
        code, out, err = run(["scan", "--no-mcp", "--sarif", self.d])
        self.assertNotIn(self.k, out + err)

    def test_rules_have_unique_ids(self):
        ids = [r["id"] for r in self.doc()["runs"][0]["tool"]["driver"]["rules"]]
        self.assertEqual(len(ids), len(set(ids)))

    def test_clean_scan_is_valid_sarif_with_no_results(self):
        clean = tempfile.mkdtemp(prefix="sk21cl")
        self.addCleanup(shutil.rmtree, clean, True)
        code, out, _ = run(["scan", "--no-mcp", "--sarif", clean])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["runs"][0]["results"], [])

    def test_sarif_is_pure_json_on_stdout_with_many_paths_and_stdin(self):
        code, out, _ = run(["scan", "--no-mcp", "--sarif", self.d, "-"], stdin_text="nothing\n")
        json.loads(out)


class LogVerify(unittest.TestCase):
    def setUp(self):
        self.home = _isolation.mktemp()
        self.path = os.path.join(self.home, "audit.log")
        self.log = broker.AuditLog(self.path)
        for i in range(5):
            self.log.write({"service": "github", "method": "GET", "host": "api.github.com",
                            "path": f"/user/{i}", "status": 200, "bytes": 10, "result": "ok", "ms": 1})

    def call(self, *argv):
        args = cli._build_parser().parse_args(["log", *argv])
        out = io.StringIO()
        code = logreport.cmd_log(args, out=out, home=self.home)
        return code, out.getvalue()

    def test_verify_intact_prints_the_head(self):
        code, text = self.call("verify")
        self.assertEqual(code, 0)
        self.assertIn("LOG INTACT: 5 entries", text)
        self.assertIn("Chain head: ", text)
        head = [ln for ln in text.splitlines() if ln.startswith("Chain head")][0].split()[-1]
        self.assertEqual(len(head), 64)

    def test_verify_json(self):
        code, text = self.call("verify", "--json")
        j = json.loads(text)
        self.assertEqual((code, j["intact"], j["entries"]), (0, True, 5))
        self.assertEqual(len(j["head"]), 64)

    def test_checkpoint_roundtrip(self):
        cp = os.path.join(_isolation.mktemp(), "cp.json")
        code, _ = self.call("checkpoint", "--out", cp)
        self.assertEqual(code, 0)
        doc = json.load(open(cp))
        self.assertEqual((doc["kind"], doc["entries"], len(doc["head"])), ("log-checkpoint", 5, 64))
        self.assertNotIn("github", json.dumps(doc))                 # no entry content
        self.log.write({"service": "github", "method": "GET", "host": "h", "path": "/x",
                        "status": 200, "bytes": 1, "result": "ok", "ms": 1})   # the log grows
        code, text = self.call("verify", "--against", cp)
        self.assertEqual(code, 0, text)
        self.assertIn("CHECKPOINT OK", text)

    def test_checkpoint_to_stdout(self):
        code, text = self.call("checkpoint")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(text)["entries"], 5)

    def test_a_log_cut_back_is_caught_by_the_checkpoint(self):
        cp = os.path.join(_isolation.mktemp(), "cp.json")
        self.call("checkpoint", "--out", cp)
        with open(self.path, "rb") as f:
            lines = f.read().splitlines(True)
        with open(self.path, "wb") as f:                 # the last two entries are cut off
            f.writelines(lines[:3])
        code, text = self.call("verify", "--against", cp)
        self.assertEqual(code, 1)
        self.assertTrue("CHECKPOINT MISSING" in text or "DOES NOT CHECK OUT" in text, text)

    def test_an_edited_log_fails_verify_and_no_checkpoint_is_written(self):
        with open(self.path, "rb") as f:
            data = f.read()
        with open(self.path, "wb") as f:
            f.write(data.replace(b"/user/2", b"/user/9", 1))
        self.assertEqual(self.call("verify")[0], 1)
        code, text = self.call("checkpoint")
        self.assertEqual(code, 1)
        self.assertIn("no checkpoint", text)

    def test_against_a_file_that_is_not_a_checkpoint(self):
        bad = os.path.join(_isolation.mktemp(), "x.json")
        open(bad, "w").write("{}")
        self.assertEqual(self.call("verify", "--against", bad)[0], 2)

    def test_empty_log_verifies(self):
        os.remove(self.path)
        for extra in (self.path + ".head", self.path + ".lock"):
            if os.path.exists(extra):
                os.remove(extra)
        code, text = self.call("verify")
        self.assertIn("0 entries", text)


class SandboxDoctorRow(unittest.TestCase):
    def setUp(self):
        self.home = tempfile.mkdtemp(prefix="sk21h")
        self.proj = tempfile.mkdtemp(prefix="sk21p")
        for d in (self.home, self.proj):
            self.addCleanup(shutil.rmtree, d, True)
        # these are about the settings files; Windows itself has its own answer (test_transcriptscan.py)
        p = mock.patch.object(sandboxcheck, "native_windows", return_value=False)
        p.start()
        self.addCleanup(p.stop)

    def settings(self, base, data, name="settings.json"):
        os.makedirs(os.path.join(base, ".claude"), exist_ok=True)
        with open(os.path.join(base, ".claude", name), "w") as f:
            json.dump(data, f)

    def test_nothing_configured(self):
        detail, fix = sandboxcheck.advisory(self.proj, self.home)
        self.assertIn("not set", detail)
        self.assertIn("FROM-DOCS", detail)
        self.assertIn("2026-12-22", detail)

    def test_user_settings_with_deny_and_mask(self):
        self.settings(self.home, {"sandbox": {"enabled": True, "network": {"tlsTerminate": {}},
                                              "credentials": {"envVars": [
                                                  {"name": "GH_TOKEN", "mode": "mask"},
                                                  {"name": "NPM_TOKEN", "mode": "deny"}],
                                                  "files": [{"path": "~/.ssh", "mode": "deny"}]}}})
        detail, _ = sandboxcheck.advisory(self.proj, self.home)
        self.assertIn("deny NPM_TOKEN", detail)
        self.assertIn("mask GH_TOKEN", detail)
        self.assertIn("1 file(s) denied", detail)
        self.assertNotIn("tlsTerminate, which is not set", detail)

    def test_mask_in_project_settings_is_said_to_be_ignored(self):
        self.settings(self.proj, {"sandbox": {"credentials": {"envVars": [
            {"name": "GH_TOKEN", "mode": "mask"}]}}})
        detail, _ = sandboxcheck.advisory(self.proj, self.home)
        self.assertIn("ignored by Claude Code", detail)

    def test_mask_without_tls_terminate_in_user_settings_is_flagged(self):
        self.settings(self.home, {"sandbox": {"credentials": {"envVars": [
            {"name": "GH_TOKEN", "mode": "mask"}]}}})
        detail, _ = sandboxcheck.advisory(self.proj, self.home)
        self.assertIn("needs network.tlsTerminate", detail)

    def test_broken_json_and_odd_shapes_do_not_crash(self):
        os.makedirs(os.path.join(self.home, ".claude"))
        open(os.path.join(self.home, ".claude", "settings.json"), "w").write("{nope")
        self.settings(self.proj, {"sandbox": {"credentials": {"envVars": "x", "files": [1, None]}}})
        self.assertTrue(sandboxcheck.advisory(self.proj, self.home)[0])

    def test_values_are_never_printed(self):
        self.settings(self.home, {"sandbox": {"credentials": {"envVars": [
            {"name": "GH_TOKEN", "mode": "mask", "value": "SECRETVALUE123"}]}}})
        self.assertNotIn("SECRETVALUE123", sandboxcheck.advisory(self.proj, self.home)[0])

    def test_the_settings_files_are_not_changed(self):
        self.settings(self.home, {"sandbox": {"enabled": True}})
        p = os.path.join(self.home, ".claude", "settings.json")
        before = (open(p).read(), os.stat(p).st_mtime_ns)
        sandboxcheck.advisory(self.proj, self.home)
        self.assertEqual(before, (open(p).read(), os.stat(p).st_mtime_ns))

    def test_the_row_is_in_the_doctor_checks_and_is_only_info(self):
        res = gitscan.doctor()
        rows = [c for c in res["checks"] if c["check"] == "Claude Code sandbox"]
        self.assertEqual(len(rows), 1)
        self.assertTrue(rows[0]["ok"] and rows[0]["info"])


if __name__ == "__main__":
    unittest.main()
