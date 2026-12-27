"""0.9.12: clean_env, an opt-in in ~/.stuntkey/hook.json. The hook starts the agent's Bash and
PowerShell commands without the environment variables that hold keys (cleanenv.py): the call
comes back with `unset -v NAMES; ` (Bash) or `$env:NAME = $null; ` (PowerShell) in front, and no
permission decision. Off, nothing changes. Made-up keys only."""
import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

import _isolation  # noqa: F401
from stuntkey import cleanenv, cli, configcheck, hook, sandboxcheck, scrub

FAKE_OPENAI = "sk-" + "FAKEq8Wd2Lk9Xv3Rt7Yp1Mn5Bc6Zf4Hj0Gs"
FAKE_GH = "ghp_" + "FAKEaB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1x"
FAKE_ODD = "lb" + "77aa0912bbcdef99aa12cd34ef5678"      # stored with stuntkey, under a name that says nothing
FAKES = (FAKE_OPENAI, FAKE_GH, FAKE_ODD)
GONE = ["GH_TOKEN", "LB_PAYLOAD", "OPENAI_API_KEY"]
CORPUS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "benign_commands.txt")


def corpus():
    with open(CORPUS, encoding="utf-8") as f:
        return [ln.rstrip("\n").replace("<NL>", "\n") for ln in f
                if ln.strip() and not ln.startswith(("#", "@"))]


class Base(unittest.TestCase):
    def setUp(self):
        self.outside = dict(os.environ)          # for the programs started below (Windows needs SystemRoot ...)
        self.home = tempfile.mkdtemp(prefix="skce")
        self.addCleanup(shutil.rmtree, self.home, True)
        self.work = os.path.join(self.home, "work")
        os.makedirs(os.path.join(self.work, "sub"))
        os.makedirs(os.path.join(self.home, "kc"))
        self.env = {"HOME": self.home, "USERPROFILE": self.home, "PATH": os.environ.get("PATH", ""),
                    "LANG": "C.UTF-8", "OPENAI_API_KEY": FAKE_OPENAI, "GH_TOKEN": FAKE_GH,
                    "LB_PAYLOAD": FAKE_ODD, "MY_LABEL": "hello", "CACHE_KEY": "v2",
                    "STUNTKEY_KEYCHAIN": "file:" + os.path.join(self.home, "kc")}
        p = mock.patch.dict(os.environ, self.env, clear=True)
        p.start()
        self.addCleanup(p.stop)
        scrub.remember_key("other/OTHER_KEY", FAKE_ODD)       # its fingerprint is what finds LB_PAYLOAD

    def setting(self, value):
        folder = os.path.join(self.home, ".stuntkey")
        os.makedirs(folder, exist_ok=True)
        with open(os.path.join(folder, "hook.json"), "w", encoding="utf-8") as f:
            f.write(value if isinstance(value, str) else json.dumps(value))

    def answer(self, tool, command, **extra):
        payload = {"hook_event_name": "PreToolUse", "tool_name": tool, "cwd": self.work,
                   "tool_input": {"command": command, **extra}}
        status, out = hook.check(json.dumps(payload))
        self.assertEqual(status, 0)
        for fake in FAKES:
            self.assertNotIn(fake, out)                   # names only, never a value
        return json.loads(out)["hookSpecificOutput"] if out else None


class Off(Base):
    def test_off_unless_turned_on(self):
        commands = corpus()
        self.assertGreater(len(commands), 200)

        def answers(tools=("Bash", "PowerShell"), some=None):
            return [hook.check(json.dumps({"hook_event_name": "PreToolUse", "tool_name": tool, "cwd": self.work,
                                           "tool_input": {"command": c}}))
                    for c in (some or commands) for tool in tools]
        self.assertTrue(all(out == "" for _status, out in answers(("Bash",))))    # the corpus runs as it is
        some = commands[:40] + ["npm test", "python app.py"]
        before = answers(some=some)                                               # no hook.json at all
        for value in ({}, {"clean_env": False}, {"clean_env": "yes"}, {"clean_env": 1},
                      {"clean_env": None}, "not json"):
            self.setting(value)
            got = answers(some=some)
            self.assertEqual(got, before, value)
            self.assertFalse(any("updatedInput" in out for _status, out in got), value)


class On(Base):
    def setUp(self):
        super().setUp()
        self.setting({"clean_env": True})

    def test_the_key_variables_go_first_and_nothing_else_changes(self):
        got = self.answer("Bash", "npm test", description="run the tests", timeout=120000,
                          run_in_background=False)
        self.assertEqual(got["hookEventName"], "PreToolUse")
        self.assertNotIn("permissionDecision", got)       # your own permission rules still decide
        self.assertEqual(got["updatedInput"], {"command": "unset -v " + " ".join(GONE) + "; npm test",
                                               "description": "run the tests", "timeout": 120000,
                                               "run_in_background": False})
        self.assertIn("GH_TOKEN, LB_PAYLOAD, OPENAI_API_KEY", got["additionalContext"])
        self.assertIn("stuntkey run", got["additionalContext"])

    def test_powershell(self):
        got = self.answer("PowerShell", "Get-ChildItem")
        self.assertEqual(got["updatedInput"]["command"],
                         "".join(f"$env:{n} = $null; " for n in GONE) + "Get-ChildItem")
        for first in ("param($Path)\nGet-Item $Path", "using namespace System.IO\n[Path]::GetTempPath()",
                      "# a note\n[CmdletBinding()]\nparam()", "begin { 1 } end { 2 }"):
            self.assertIsNone(self.answer("PowerShell", first), first)   # nothing may come before these

    @unittest.skipUnless(shutil.which("bash") and os.name != "nt", "no bash here (on Windows it may be WSL's)")
    def test_the_changed_command_runs_without_them(self):
        # (a test of each name, not a print of it: the hook rightly refuses a command that prints a key)
        command = ("cd sub\n"
                   '[ -n "${OPENAI_API_KEY+x}" ] && echo has-openai\n'
                   '[ -n "${GH_TOKEN+x}" ] && echo has-gh\n'
                   '[ -n "${LB_PAYLOAD+x}" ] && echo has-lb\n'
                   '[ -n "${MY_LABEL+x}" ] && echo has-label\n'
                   'basename "$PWD"\n'
                   "bash -c '[ -n \"${OPENAI_API_KEY+x}\" ] && echo child-has-openai; "
                   "[ -n \"${PATH+x}\" ] && echo child-has-path'\n"
                   "cat <<'EOT'\nheredoc fine\nEOT\n"
                   "false")
        new = self.answer("Bash", command)["updatedInput"]["command"]
        for text, want in ((command, ["has-openai", "has-gh", "has-lb", "has-label", "sub", "child-has-openai",
                                      "child-has-path", "heredoc fine"]),
                           (new, ["has-label", "sub", "child-has-path", "heredoc fine"])):
            done = subprocess.run(["bash", "-c", text], cwd=self.work, env={**self.outside, **self.env},
                                  capture_output=True, text=True, timeout=60)
            self.assertEqual(done.returncode, 1, done.stderr)          # the last command's status, as before
            self.assertEqual(done.stdout.splitlines(), want)           # a program it starts sees the same
            self.assertEqual(done.stderr, "")

    def test_the_changed_powershell_command_runs_without_them(self):
        ps = shutil.which("pwsh") or shutil.which("powershell")
        exe = (ps or "powershell").replace("\\", "/")
        command = ("if (Test-Path Env:OPENAI_API_KEY) { 'has-openai' }\n"
                   "if (Test-Path Env:GH_TOKEN) { 'has-gh' }\n"
                   "if (Test-Path Env:MY_LABEL) { 'has-label' }\n"
                   f"& '{exe}' -NoProfile -NonInteractive -Command "
                   "'if (Test-Path Env:OPENAI_API_KEY) { ''child-has-openai'' } else { ''child-gone'' }'")
        new = self.answer("PowerShell", command)["updatedInput"]["command"]     # (checked everywhere)
        self.assertTrue(new.endswith(command))
        if not ps:
            self.skipTest("no PowerShell here: the changed command is not run")
        for text, want in ((command, ["has-openai", "has-gh", "has-label", "child-has-openai"]),
                           (new, ["has-label", "child-gone"])):
            done = subprocess.run([ps, "-NoProfile", "-NonInteractive", "-Command", text], cwd=self.work,
                                  env={**self.outside, **self.env}, capture_output=True, text=True, timeout=120)
            self.assertEqual([ln.strip() for ln in done.stdout.splitlines() if ln.strip()], want, done.stderr)

    def test_a_refused_call_is_still_refused(self):
        with open(os.path.join(self.work, ".env"), "w", encoding="utf-8") as f:
            f.write("OPENAI_API_KEY=" + FAKE_OPENAI + "\n")
        got = self.answer("Bash", "cat .env")
        self.assertEqual(got["permissionDecision"], "deny")
        self.assertNotIn("updatedInput", got)

    def test_only_bash_and_powershell(self):
        for tool, args in (("Monitor", {"command": "tail -f app.log"}), ("Read", {"file_path": "/tmp/x.txt"}),
                           ("Grep", {"pattern": "todo", "path": "."}), ("mcp__x__y", {"q": "hi"})):
            status, out = hook.check(json.dumps({"hook_event_name": "PreToolUse", "tool_name": tool,
                                                 "cwd": self.work, "tool_input": args}))
            self.assertEqual((status, out), (0, ""), tool)

    def test_keep(self):
        self.setting({"clean_env": {"keep": ["gh_token"]}})
        self.assertEqual(self.answer("Bash", "gh pr list")["updatedInput"]["command"],
                         "unset -v LB_PAYLOAD OPENAI_API_KEY; gh pr list")

    def test_nothing_to_remove_is_no_change(self):
        for name in GONE:
            os.environ.pop(name)
        self.assertIsNone(self.answer("Bash", "npm test"))

    def test_the_changed_call_sent_again_is_left_as_it_is(self):
        new = self.answer("Bash", "npm test")["updatedInput"]["command"]
        self.assertIsNone(self.answer("Bash", new))

    def test_what_a_program_needs_to_start_stays(self):
        environ = {n: "x" * 30 + "Ab1" for n in ("PATH", "SystemRoot", "ComSpec", "TEMP", "LC_ALL", "PSModulePath",
                                               "STUNTKEY_ENV_FILE", "HTTPS_PROXY", "SSH_AUTH_SOCK")}
        environ.update({"DB_PASSWORD": "hunter2hunter2", "MYSQL_PWD": "x1", "STRIPE_KEY": "y", "EMPTY_TOKEN": "",
                        "PUBLIC_KEY": "z", "BAD-NAME_TOKEN": "w"})
        self.assertEqual(cleanenv.to_remove(environ), ["DB_PASSWORD", "MYSQL_PWD", "STRIPE_KEY"])
        self.assertEqual(cleanenv.to_remove({"LB_PAYLOAD": FAKE_ODD}, lambda v: v == FAKE_ODD), ["LB_PAYLOAD"])

    def test_windows_names_keep_their_spelling(self):
        fake_nt = mock.Mock(environ={"My_Api_Token": "at start", "Path": "C:\\Windows"})
        now = {"MY_API_TOKEN": FAKE_GH, "PATH": "C:\\Windows", "ADDED_LATER_TOKEN": FAKE_OPENAI}
        with mock.patch.dict(sys.modules, {"nt": fake_nt}):
            environ = cleanenv._environ(now, windows=True)
        self.assertEqual(environ, {"My_Api_Token": FAKE_GH, "Path": "C:\\Windows", "ADDED_LATER_TOKEN": FAKE_OPENAI})
        self.assertEqual(cleanenv.to_remove(environ), ["ADDED_LATER_TOKEN", "My_Api_Token"])
        self.assertIs(cleanenv._environ(now, windows=False), now)

    def test_a_locked_fingerprint_file_still_removes_by_name(self):
        with mock.patch.object(scrub, "load_fingerprints", side_effect=scrub.FingerprintLocked("locked")):
            got = self.answer("Bash", "npm test")
        self.assertEqual(got["updatedInput"]["command"], "unset -v GH_TOKEN OPENAI_API_KEY; npm test")

    def test_a_problem_here_leaves_the_call_as_it_was(self):
        err = io.StringIO()
        with mock.patch.object(cleanenv, "rewrite", side_effect=RuntimeError("bug")), \
                contextlib.redirect_stderr(err):
            self.assertIsNone(self.answer("Bash", "npm test"))
        self.assertIn("it runs as it was", err.getvalue())

    def test_it_is_quick(self):
        for i in range(300):
            os.environ[f"SOME_SETTING_{i}"] = f"value-{i}-" + "abcdefgh" * 4
        started = time.perf_counter()
        for _ in range(20):
            self.answer("Bash", "npm test")
        self.assertLess((time.perf_counter() - started) / 20, 0.25)


class ConfigCheck(Base):
    def problems(self, value):
        self.setting(value)
        path = os.path.join(self.home, ".stuntkey", "hook.json")
        return configcheck.check_file(path, "hook")

    def test_good_and_bad_values(self):
        for good in ({"clean_env": True}, {"clean_env": False}, {"clean_env": {"keep": ["GH_TOKEN", "NPM_TOKEN"]}},
                     {"clean_env": {}}, {"clean_env": {"keep": "GH_TOKEN"}}):
            self.assertEqual(self.problems(good), [], good)
        for bad in ({"clean_env": "yes"}, {"clean_env": 1}, {"clean_env": {"keep": [1]}},
                    {"clean_env": {"keep": ["GH TOKEN"]}}, {"clean_env": {"keeps": ["GH_TOKEN"]}}):
            got = self.problems(bad)
            self.assertTrue(got, bad)
            self.assertIn("clean_env", got[0][1])

    def test_the_cli_says_it(self):
        self.setting({"clean_env": "yes"})
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = cli.main(["config", "validate"])
        self.assertNotEqual(code, 0)
        self.assertIn("clean_env must be true, false", out.getvalue())


class Doctor(Base):
    def test_windows_points_at_it_and_says_when_it_is_on(self):
        with mock.patch.object(sandboxcheck, "native_windows", return_value=True):
            detail, fix = sandboxcheck.advisory(self.work, self.home)
            self.assertTrue(detail.startswith(sandboxcheck.NOT_COVERED))
            self.assertIn('{"clean_env": true}', fix)
            self.setting({"clean_env": True})
            detail, fix = sandboxcheck.advisory(self.work, self.home)
        self.assertTrue(detail.startswith(sandboxcheck.NOT_COVERED))     # still not covered: .env files
        self.assertIn("clean_env is on", detail)
        self.assertNotIn("clean_env", fix)


if __name__ == "__main__":
    unittest.main()
