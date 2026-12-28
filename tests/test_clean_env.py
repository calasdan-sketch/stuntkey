"""0.9.12: clean_env, an opt-in in ~/.stuntkey/hook.json (cleanenv.py). When a session starts the
hook appends `export NAME=''` for each key variable to CLAUDE_ENV_FILE, which Claude Code runs
before each Bash command, so Bash commands are never changed. PowerShell never runs that file, so
a PowerShell call comes back with `$env:NAME = $null; ` in front. No permission decision either
way. Off, nothing changes and nothing is read. Made-up keys only."""
import contextlib
import io
import json
import os
import re
import shlex
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

import _isolation  # noqa: F401
from stuntkey import cleanenv, cli, configcheck, fixcmd, gitscan, hook, sandboxcheck, scrub

FAKE_OPENAI = "sk-" + "FAKEq8Wd2Lk9Xv3Rt7Yp1Mn5Bc6Zf4Hj0Gs"
FAKE_GH = "ghp_" + "FAKEaB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1x"
FAKE_ODD = "lb" + "77aa0912bbcdef99aa12cd34ef5678"      # stored with stuntkey, under a name that says nothing
FAKES = (FAKE_OPENAI, FAKE_GH, FAKE_ODD)
GONE = ["GH_TOKEN", "LB_PAYLOAD", "OPENAI_API_KEY"]
CORPUS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "benign_commands.txt")
# every PowerShell here (pwsh 7 and Windows PowerShell 5.1 on a Windows runner), found with this
# computer's own environment: the tests below clear it, and shutil.which needs PATHEXT on Windows
POWERSHELLS = list(dict.fromkeys(p for p in (shutil.which("pwsh"), shutil.which("powershell")) if p))
# FROM-DOCS (https://code.claude.com/docs/en/hooks, "Persisted variables in PowerShell commands",
# read 2026-12-27): the kinds of line that still let PowerShell commands get the file's variables
PLAIN = re.compile(r"\A(?:|#.*|(?:export |declare -x )?[A-Za-z_][A-Za-z0-9_]*="
                   r"""(?:[A-Za-z0-9_@%+=:,./-]|'[^']*'|"(?:[^"$`\\]|\\.)*")*)\Z""")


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
        os.makedirs(os.path.join(self.home, "session-env"))
        self.env_file = os.path.join(self.home, "session-env", "sessionstart-hook-1.sh")
        self.env = {"HOME": self.home, "USERPROFILE": self.home, "PATH": os.environ.get("PATH", ""),
                    "LANG": "C.UTF-8", "OPENAI_API_KEY": FAKE_OPENAI, "GH_TOKEN": FAKE_GH,
                    "LB_PAYLOAD": FAKE_ODD, "MY_LABEL": "hello", "CACHE_KEY": "v2",
                    "STUNTKEY_KEYCHAIN": "file:" + os.path.join(self.home, "kc"),
                    "CLAUDE_ENV_FILE": self.env_file}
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

    def told(self, said):
        """(for Claude's context, for the person) in a SessionStart answer."""
        if not said:
            return "", ""
        got = json.loads(said)
        return got.get("hookSpecificOutput", {}).get("additionalContext", ""), got.get("systemMessage", "")

    def session(self, **extra):
        """(the hook's answer, stderr) for one session start."""
        payload = {"hook_event_name": "SessionStart", "source": "startup", "session_id": "s1",
                   "cwd": self.work, **extra}
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            status, out = hook.check(json.dumps(payload))
        self.assertEqual(status, 0)
        for fake in FAKES:
            self.assertNotIn(fake, out + err.getvalue() + self.file())
        return out, err.getvalue()

    def file(self) -> str:
        try:
            with open(self.env_file, encoding="utf-8", newline="") as f:
                return f.read()
        except FileNotFoundError:
            return ""

    def call(self, tool, command="npm test", session_id="s1"):
        """The hook's whole answer (parsed) to one call with a session id, or {}."""
        status, out = hook.check(json.dumps({"hook_event_name": "PreToolUse", "tool_name": tool,
                                             "session_id": session_id, "cwd": self.work,
                                             "tool_input": {"command": command}}))
        self.assertEqual(status, 0)
        for fake in FAKES:
            self.assertNotIn(fake, out)
        return json.loads(out) if out else {}

    def ps_answers(self, commands):
        return [hook.check(json.dumps({"hook_event_name": "PreToolUse", "tool_name": "PowerShell",
                                       "cwd": self.work, "tool_input": {"command": c}})) for c in commands]


class Off(Base):
    OFF = ({}, {"clean_env": False}, {"clean_env": "yes"}, {"clean_env": 1}, {"clean_env": None}, "not json",
           {"clean_env": {"enabled": False}}, {"clean_env": {"keep": ["GH_TOKEN"], "mode": "all"}})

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
        for value in self.OFF:
            self.setting(value)
            got = answers(some=some)
            self.assertEqual(got, before, value)
            self.assertFalse(any("updatedInput" in out for _status, out in got), value)

    def test_an_object_with_another_setting_leaves_it_off(self):
        for value in ({"enabled": False}, {"enabled": True}, {"keep": [], "extra": 1}, {"Keep": ["GH_TOKEN"]}):
            self.setting({"clean_env": value})
            self.assertIsNone(cleanenv.setting(self.home), value)
        self.setting({"clean_env": {}})
        self.assertEqual(cleanenv.setting(self.home), frozenset())

    def test_a_session_start_does_nothing_and_reads_nothing(self):
        for value in self.OFF:
            self.setting(value)
            with mock.patch.object(scrub, "load_fingerprints", side_effect=AssertionError("read")), \
                    mock.patch.object(hook, "_stored_value_test", side_effect=AssertionError("read")):
                self.assertEqual(self.session(), ("", ""), value)
            self.assertFalse(os.path.exists(self.env_file), value)
            self.assertFalse(os.path.exists(cleanenv.status_path(self.home)), value)
            self.assertFalse(os.path.exists(cleanenv._sessions_dir(self.home)), value)


class Session(Base):
    """Bash: the key variables are emptied when the session starts, through CLAUDE_ENV_FILE."""

    def setUp(self):
        super().setUp()
        self.setting({"clean_env": True})

    def test_a_line_for_each_key_variable(self):
        said, err = self.session()
        self.assertEqual(err, "")
        lines = [ln for ln in self.file().split("\n") if ln.startswith("export ")]
        self.assertEqual(lines, [f"export {n}=''" for n in GONE] + ["export STUNTKEY_ENV_FILE_SEEN='s1'"])
        self.assertIn(cleanenv.ENV_HEADER, self.file())
        context, person = self.told(said)
        self.assertEqual(json.loads(said)["hookSpecificOutput"]["hookEventName"], "SessionStart")
        self.assertIn("GH_TOKEN, LB_PAYLOAD, OPENAI_API_KEY empty", context)        # for Claude's context
        self.assertIn("stuntkey run", context)
        self.assertEqual(person, "")                          # nothing went wrong: nothing to show
        last = cleanenv.last_session(self.home)
        self.assertEqual((last["env_file"], last["found"], last["written"], last["problem"]), (True, 3, True, ""))

    def test_every_line_is_a_plain_assignment(self):
        # so PowerShell commands still get the variables other hooks put in the file
        self.session()
        for line in self.file().split("\n"):
            self.assertRegex(line, PLAIN)

    def test_appended_after_what_other_hooks_wrote(self):
        with open(self.env_file, "w", encoding="utf-8", newline="") as f:
            f.write("export NODE_ENV=production\nexport DEBUG_LOG=true")          # no newline at the end
        self.session()
        text = self.file()
        self.assertTrue(text.startswith("export NODE_ENV=production\nexport DEBUG_LOG=true\n"))
        self.assertNotIn("\r", text)
        self.assertIn("\nexport GH_TOKEN=''\n", text)

    def test_twice_is_once(self):
        self.session()
        first = self.file()
        self.session(source="resume")
        self.session(source="compact")
        self.assertEqual(self.file(), first)
        os.environ["NEW_API_KEY"] = "made-up-value-1234"
        self.session(source="clear")
        self.assertEqual(self.file(), first + "\nexport NEW_API_KEY=''\n")         # only what is new

    def test_the_sessions_line_comes_once_and_follows_a_new_id(self):
        self.session()
        first = self.file()
        self.assertEqual(first.count(cleanenv.SEEN_ENV), 1)
        self.session(source="resume")                                    # the same session: nothing new
        self.assertEqual(self.file(), first)
        self.session(source="clear", session_id="s2")                    # a new id, the same file
        self.assertEqual(self.file(), first + "\nexport STUNTKEY_ENV_FILE_SEEN='s2'\n")
        self.session(source="resume")                                    # back to s1: its line is last again
        self.assertTrue(self.file().endswith("\nexport STUNTKEY_ENV_FILE_SEEN='s1'\n"))
        for line in self.file().split("\n"):
            self.assertRegex(line, PLAIN)
        facts = cleanenv.session_facts(self.home, "s1")
        self.assertEqual((facts["found"], facts["written"], facts["seen"], facts["names"]), (3, True, True, GONE))
        self.assertNotIn("names", cleanenv.last_session(self.home))      # the last-start file: counts only
        self.assertNotIn("started", cleanenv.last_session(self.home))

    def test_an_odd_session_id_still_makes_a_plain_line(self):
        for sid in ("a/b\\c", "it's", "x y;z", "$(touch pwned)", "\u00e9" * 3, "a" * 300, "\n"):
            self.assertRegex(cleanenv.seen_line(sid), PLAIN, sid)
            self.assertNotRegex(cleanenv.seen_value(sid), r"[/\\'\s]", sid)   # Windows leaves out / and \
            self.assertLessEqual(len(cleanenv.seen_value(sid)), 100)
        real = "0b6f3c1e-9d2a-4c8e-b1f0-7a5e2d9c4b31"
        self.assertEqual(cleanenv.seen_value(real), real)                 # a real id stays as it is
        self.session(session_id="x'; touch pwned; '")
        self.assertIn("export STUNTKEY_ENV_FILE_SEEN='x___touch_pwned___'", self.file())

    @unittest.skipUnless(shutil.which("bash") and os.name != "nt", "no bash here (on Windows it may be WSL's)")
    def test_the_commands_of_the_session_run_without_them(self):
        with open(self.env_file, "w", encoding="utf-8") as f:
            f.write("export NODE_ENV=production\n")                  # another hook's line
        self.session()
        # (a test of each name, not a print of it)
        command = ("cd sub\n"
                   '[ -n "$OPENAI_API_KEY" ] && echo has-openai\n'
                   '[ -n "$GH_TOKEN" ] && echo has-gh\n'
                   '[ -n "$LB_PAYLOAD" ] && echo has-lb\n'
                   '[ -n "$MY_LABEL" ] && echo has-label\n'
                   'echo "node=$NODE_ENV"\n'
                   'basename "$PWD"\n'
                   "bash -c '[ -n \"$OPENAI_API_KEY\" ] && echo child-has-openai; "
                   "[ -n \"$PATH\" ] && echo child-has-path'\n"
                   "cat <<'EOT'\nheredoc fine\nEOT\n"
                   "false")
        # FROM-DOCS (env-vars page): the file's contents run before each Bash command, in the same shell
        as_claude_runs_it = "source " + shlex.quote(self.env_file) + "\n" + command
        for text, want in ((command, ["has-openai", "has-gh", "has-lb", "has-label", "node=", "sub",
                                      "child-has-openai", "child-has-path", "heredoc fine"]),
                           (as_claude_runs_it, ["has-label", "node=production", "sub", "child-has-path",
                                                "heredoc fine"])):
            done = subprocess.run(["bash", "-c", text], cwd=self.work, env={**self.outside, **self.env},
                                  capture_output=True, text=True, timeout=60)
            self.assertEqual(done.returncode, 1, done.stderr)          # the last command's status, as before
            self.assertEqual(done.stdout.splitlines(), want)
            self.assertEqual(done.stderr, "")

    def test_bash_calls_are_never_changed(self):
        commands = corpus()[:60] + ["npm test", "gh pr list"]
        on = [hook.check(json.dumps({"hook_event_name": "PreToolUse", "tool_name": "Bash", "cwd": self.work,
                                     "tool_input": {"command": c}})) for c in commands]
        self.setting({"clean_env": False})
        off = [hook.check(json.dumps({"hook_event_name": "PreToolUse", "tool_name": "Bash", "cwd": self.work,
                                      "tool_input": {"command": c}})) for c in commands]
        self.assertEqual(on, off)
        self.assertTrue(all(out == "" for _status, out in on))

    def test_keep(self):
        self.setting({"clean_env": {"keep": ["gh_token"]}})
        self.session()
        self.assertNotIn("GH_TOKEN", self.file())
        self.assertIn("export OPENAI_API_KEY=''", self.file())

    def test_nothing_to_empty_writes_nothing(self):
        for name in GONE:
            os.environ.pop(name)
        self.assertEqual(self.session(), ("", ""))
        self.assertEqual(self.file(), "")
        self.assertEqual(cleanenv.last_session(self.home)["found"], 0)

    def test_no_env_file_is_said(self):
        os.environ.pop("CLAUDE_ENV_FILE")
        said, err = self.session()
        context, person = self.told(said)
        self.assertEqual(context, "")
        self.assertIn("gave this session-start step no CLAUDE_ENV_FILE", person)     # shown to the person
        self.assertIn("gave this session-start step no CLAUDE_ENV_FILE", err)
        last = cleanenv.last_session(self.home)
        self.assertEqual((last["env_file"], last["found"], last["written"]), (False, 3, False))

    def test_a_file_that_cannot_be_written_is_said(self):
        os.environ["CLAUDE_ENV_FILE"] = os.path.join(self.home, "session-env")     # a folder
        said, err = self.session()
        context, person = self.told(said)
        self.assertEqual(context, "")
        self.assertIn("could not add to CLAUDE_ENV_FILE", person)
        self.assertIn("could not add to CLAUDE_ENV_FILE", err)
        self.assertTrue(cleanenv.last_session(self.home)["problem"])

    def test_a_problem_here_leaves_the_session_as_it_was(self):
        with mock.patch.object(cleanenv, "session_start", side_effect=RuntimeError("bug")):
            said, err = self.session()
        self.assertEqual(said, "")
        self.assertIn("could not empty the key variables", err)

    def test_hostile_names_never_reach_the_file_or_a_command(self):
        hostile = {"X;touch pwned_TOKEN": "a1", "$(touch pwned)_TOKEN": "a2", "A`id`_SECRET": "a3",
                   "a.b_TOKEN": "a4", "MY-API-TOKEN": "a5", "B'C_API_KEY": "a6"}
        for name, value in hostile.items():
            try:
                os.environ[name] = value
            except (ValueError, OSError):           # a name this system will not hold
                pass
        said, err = self.session()
        lines = [ln for ln in self.file().split("\n") if ln.startswith("export ")]
        self.assertEqual(lines, [f"export {n}=''" for n in GONE] + ["export STUNTKEY_ENV_FILE_SEEN='s1'"])
        for line in self.file().split("\n"):
            self.assertRegex(line, PLAIN)
        self.assertIn("MY-API-TOKEN", self.told(said)[1])            # shown to the person, names only
        self.assertIn("MY-API-TOKEN", err)                          # named, so the person knows it stays
        self.assertIn("A.B_TOKEN" if os.name == "nt" else "a.b_TOKEN", err)   # Windows: names in capitals
        self.assertIn("clean_env can remove", err)
        with contextlib.redirect_stderr(io.StringIO()) as ps_err:
            new = self.answer("PowerShell", "Get-ChildItem")["updatedInput"]["command"]
        self.assertEqual(new, cleanenv.prefix(GONE) + "Get-ChildItem")
        self.assertIn("MY-API-TOKEN", ps_err.getvalue())
        self.assertFalse(os.path.exists(os.path.join(self.work, "pwned")))

    def test_a_name_shown_on_stderr_is_printable(self):
        try:
            os.environ["BAD\x1b[2J-NAME_TOKEN"] = "x1"
        except (ValueError, OSError):
            self.skipTest("this system does not hold such a name")
        _said, err = self.session()
        self.assertNotIn("\x1b", err)
        self.assertIn("BAD?[2J-NAME_TOKEN", err)

    def bash(self, session_id="s1", command="npm test"):
        status, out = hook.check(json.dumps({"hook_event_name": "PreToolUse", "tool_name": "Bash",
                                             "session_id": session_id, "cwd": self.work,
                                             "tool_input": {"command": command}}))
        self.assertEqual(status, 0)
        return out

    def test_a_session_without_the_step_is_told_once(self):
        with mock.patch.object(hook, "session_entry_installed", return_value=False):
            first = json.loads(self.bash())
            self.assertEqual(first, {"systemMessage": cleanenv.MISSING_STEP})     # a message, never a decision
            self.assertIn("stuntkey fix", first["systemMessage"])
            self.assertEqual(self.bash(), "")                                    # once per session
            self.assertEqual(self.bash(command="git status"), "")
        with mock.patch.object(hook, "session_entry_installed", return_value=True):
            self.assertEqual(json.loads(self.bash("s2")), {"systemMessage": cleanenv.LATE_STEP})
        self.session(session_id="s3")
        self.assertEqual(self.bash("s3"), "")                           # the step ran for that session
        self.assertEqual(hook.check(json.dumps({"hook_event_name": "PreToolUse", "tool_name": "Bash",
                                                "cwd": self.work, "tool_input": {"command": "ls"}})), (0, ""))

    def test_off_a_bash_call_reads_and_writes_nothing_more(self):
        self.setting({"clean_env": False})
        with mock.patch.object(hook, "session_entry_installed", side_effect=AssertionError("read")):
            self.assertEqual(self.bash(), "")
        self.assertFalse(os.path.exists(cleanenv.status_path(self.home)))
        self.assertFalse(os.path.exists(cleanenv._sessions_dir(self.home)))

    def test_a_session_is_not_forgotten_when_others_start(self):
        self.session(session_id="mine")
        for i in range(40):
            self.session(session_id=f"other-{i}")
        with mock.patch.object(hook, "session_entry_installed", return_value=True):
            self.assertEqual(self.bash("mine"), "")                       # 40 starts later: still known
            self.assertEqual(self.bash("other-0"), "")
            self.assertEqual(json.loads(self.bash("never")), {"systemMessage": cleanenv.LATE_STEP})
        names = sorted(os.listdir(cleanenv._sessions_dir(self.home)))
        self.assertEqual(len([n for n in names if n.endswith(".start")]), 41)
        for name in names:
            with open(os.path.join(cleanenv._sessions_dir(self.home), name), encoding="utf-8") as f:
                text = f.read()
            for fake in FAKES:
                self.assertNotIn(fake, text)                              # names and counts, never a value

    def test_a_session_is_forgotten_after_seven_days(self):
        self.session(session_id="old")
        path = cleanenv._session_path(self.home, "old", "start")
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        data["when"] -= 8 * 86400
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f)
        self.assertIsNone(cleanenv.session_facts(self.home, "old"))
        with mock.patch.object(hook, "session_entry_installed", return_value=True):
            self.assertEqual(json.loads(self.bash("old")), {"systemMessage": cleanenv.LATE_STEP})
        self.session(session_id="old", source="resume")                  # a resume starts its days again
        self.assertIsNotNone(cleanenv.session_facts(self.home, "old"))

    def test_files_of_forgotten_sessions_are_swept_at_most_once_an_hour(self):
        self.session(session_id="old")
        old = cleanenv._session_path(self.home, "old", "start")
        long_ago = time.time() - 8 * 86400
        os.utime(old, (long_ago, long_ago))
        self.session(session_id="new")                                   # swept less than an hour ago: kept
        self.assertTrue(os.path.exists(old))
        stamp = os.path.join(cleanenv._sessions_dir(self.home), ".swept")
        os.utime(stamp, (time.time() - 7200,) * 2)
        self.session(session_id="newer")
        self.assertFalse(os.path.exists(old))
        for sid in ("new", "newer"):
            self.assertTrue(os.path.exists(cleanenv._session_path(self.home, sid, "start")), sid)

    def old_files(self, folder):
        """A file of a forgotten session, named as stuntkey names them, and one of somebody else's."""
        ours = os.path.join(folder, "0" * 32 + ".start")
        theirs = os.path.join(folder, "notes.txt")
        for path in (ours, theirs):
            with open(path, "w", encoding="utf-8") as f:
                f.write("{}")
            os.utime(path, (time.time() - 30 * 86400,) * 2)
        return ours, theirs

    def test_the_sweep_takes_only_its_own_names(self):
        folder = cleanenv._sessions_dir(self.home)
        os.makedirs(folder)
        ours, theirs = self.old_files(folder)
        cleanenv._sweep(self.home, time.time())
        self.assertFalse(os.path.exists(ours))
        self.assertTrue(os.path.exists(theirs))                         # not a name stuntkey makes

    def test_the_sweep_never_follows_a_linked_folder(self):
        elsewhere = os.path.join(self.home, "elsewhere")
        os.makedirs(elsewhere)
        ours, theirs = self.old_files(elsewhere)
        os.makedirs(os.path.join(self.home, ".stuntkey"), exist_ok=True)
        try:
            os.symlink(elsewhere, cleanenv._sessions_dir(self.home), target_is_directory=True)
        except (OSError, NotImplementedError):
            self.skipTest("links cannot be made here")
        cleanenv._sweep(self.home, time.time())
        self.session(session_id="through-the-link")                     # a session start sweeps too
        self.assertTrue(os.path.exists(ours) and os.path.exists(theirs))

    @unittest.skipUnless(os.name == "nt", "a junction is made on Windows only")
    def test_the_sweep_never_follows_a_junction(self):
        import _winapi                                                  # (no admin rights needed)
        elsewhere = os.path.join(self.home, "elsewhere")
        os.makedirs(elsewhere)
        ours, theirs = self.old_files(elsewhere)
        os.makedirs(os.path.join(self.home, ".stuntkey"), exist_ok=True)
        _winapi.CreateJunction(elsewhere, cleanenv._sessions_dir(self.home))
        cleanenv._sweep(self.home, time.time())
        self.session(session_id="through-the-junction")
        self.assertTrue(os.path.exists(ours) and os.path.exists(theirs))

    def test_a_reparse_point_is_never_swept(self):
        # what a junction looks like to lstat() on Windows, on any system
        folder = cleanenv._sessions_dir(self.home)
        os.makedirs(folder)
        ours, _theirs = self.old_files(folder)
        real = os.lstat(folder)
        junction = mock.Mock(st_mode=real.st_mode, st_file_attributes=0x400, st_mtime=real.st_mtime)
        with mock.patch.object(cleanenv.os, "lstat", lambda p, *a, **k: junction if p == folder else real):
            cleanenv._sweep(self.home, time.time())
        self.assertTrue(os.path.exists(ours))

    def test_a_linked_mark_is_never_written_through(self):
        folder = cleanenv._sessions_dir(self.home)
        os.makedirs(folder)
        victim = os.path.join(self.home, "victim.txt")
        with open(victim, "w", encoding="utf-8") as f:
            f.write("keep me")
        os.utime(victim, (time.time() - 7200,) * 2)                     # (a mark old enough for a sweep)
        ours, _theirs = self.old_files(folder)
        try:
            os.symlink(victim, os.path.join(folder, ".swept"))
        except (OSError, NotImplementedError):
            self.skipTest("links cannot be made here")
        cleanenv._sweep(self.home, time.time())
        with open(victim, encoding="utf-8") as f:
            self.assertEqual(f.read(), "keep me")
        self.assertTrue(os.path.exists(ours))                           # and no sweep then

    def test_told_once_even_when_two_calls_come_at_once(self):
        # the mark that says so is made with O_EXCL: the second call finds it there
        self.assertTrue(cleanenv._first_time(self.home, "s9", "bash"))
        self.assertFalse(cleanenv._first_time(self.home, "s9", "bash"))
        self.assertTrue(cleanenv._first_time(self.home, "s9", "powershell"))     # each kind on its own

    def test_it_is_quick(self):
        for i in range(300):
            os.environ[f"SOME_SETTING_{i}"] = f"value-{i}-" + "abcdefgh" * 4
        started = time.perf_counter()
        self.session()
        self.assertLess(time.perf_counter() - started, 1.0)       # once per session, with room for a slow disk


class Values(Base):
    """A value is checked against the stored keys by fingerprint; one that was not checked is
    judged by its name, never removed for that alone."""

    def test_out_of_time_removes_nothing_more(self):
        more = {"JAVA_HOME": "/usr/lib/jvm/java-17", "SSH_AUTH_SOCK": "/tmp/ssh-x/agent.1",
                "VIRTUAL_ENV": "/home/me/venv", "PYTHONPATH": "/home/me/lib", "KUBECONFIG": "/home/me/.kube/c"}
        more.update({f"SOME_SETTING_{i}": f"value-{i}-" + "abcdefgh" * 4 for i in range(300)})
        environ = {**os.environ, **more}
        holds = hook._stored_value_test(0)          # the time is up before the first value
        found = cleanenv.plan(environ, holds)
        self.assertEqual(found.names, ["GH_TOKEN", "OPENAI_API_KEY"])         # by name only
        self.assertIn("LB_PAYLOAD", found.unchecked)
        self.assertIn("SOME_SETTING_7", found.unchecked)
        for name in ("JAVA_HOME", "SSH_AUTH_SOCK", "VIRTUAL_ENV", "PYTHONPATH", "KUBECONFIG"):
            self.assertNotIn(name, found.names)
            self.assertNotIn(name, found.unchecked)     # shorter than any stored key: it cannot hold one
        self.assertTrue(any("judged by name only" in line for line in cleanenv.notes(found)))
        self.assertTrue(all(len(line) < 600 for line in cleanenv.notes(found)))   # a few names, then a count

    def test_out_of_time_in_a_session_is_said_with_names_only(self):
        self.setting({"clean_env": True})
        real = hook._stored_value_test
        with mock.patch.object(hook, "_stored_value_test", lambda seconds=None: real(0)):
            _said, err = self.session()
        self.assertIn("LB_PAYLOAD", err)
        self.assertIn("not checked", err)
        self.assertNotIn("export LB_PAYLOAD", self.file())
        self.assertIn("export GH_TOKEN=''", self.file())

    def test_in_time_the_value_decides(self):
        holds = hook._stored_value_test(5)
        self.assertEqual(cleanenv.plan(dict(os.environ), holds).names, GONE)
        self.assertTrue(holds(FAKE_ODD))
        self.assertFalse(holds("an ordinary value of some length"))

    def test_a_value_too_short_for_any_stored_key_is_not_checked(self):
        holds = hook._stored_value_test(5)
        with mock.patch.object(scrub, "stored_key_in", side_effect=AssertionError("checked")):
            self.assertFalse(holds(FAKE_ODD[:-1]))
            self.assertFalse(holds("hello"))

    def test_a_very_long_value_is_judged_by_its_name(self):
        holds = hook._stored_value_test(5)
        self.assertIsNone(holds("x" * (cleanenv.VALUE_CAP + 1) + FAKE_ODD))
        found = cleanenv.plan({"LONG_THING": "x" * (cleanenv.VALUE_CAP + 1), "LONG_TOKEN": "y" * 20000}, holds)
        self.assertEqual((found.names, found.unchecked), (["LONG_TOKEN"], ["LONG_THING"]))

    def test_the_check_out_of_time_is_none_not_yes(self):
        prints = scrub.load_fingerprints()
        self.assertIsNone(scrub.stored_key_in("text " + FAKE_ODD, prints, time.monotonic() - 1))
        self.assertTrue(scrub.has_stored_key("text " + FAKE_ODD, prints, time.monotonic() - 1))   # as before
        self.assertTrue(scrub.stored_key_in("text " + FAKE_ODD, prints))
        self.assertFalse(scrub.stored_key_in("nothing here", prints))
        self.assertEqual(prints[1].shortest, len(FAKE_ODD))

    def test_a_locked_fingerprint_file_still_removes_by_name(self):
        self.setting({"clean_env": True})
        with mock.patch.object(scrub, "load_fingerprints", side_effect=scrub.FingerprintLocked("locked")):
            self.session()
        self.assertIn("export GH_TOKEN=''", self.file())
        self.assertNotIn("LB_PAYLOAD", self.file())

    def test_what_a_program_needs_to_start_stays(self):
        environ = {n: "x" * 30 + "Ab1" for n in ("PATH", "SystemRoot", "ComSpec", "TEMP", "LC_ALL", "PSModulePath",
                                               "STUNTKEY_ENV_FILE", "HTTPS_PROXY", "SSH_AUTH_SOCK")}
        environ.update({"DB_PASSWORD": "hunter2hunter2", "MYSQL_PWD": "x1", "STRIPE_KEY": "y", "EMPTY_TOKEN": "",
                        "PUBLIC_KEY": "z", "BAD-NAME_TOKEN": "w"})
        self.assertEqual(cleanenv.to_remove(environ), ["DB_PASSWORD", "MYSQL_PWD", "STRIPE_KEY"])
        self.assertEqual(cleanenv.plan(environ).odd, ["BAD-NAME_TOKEN"])
        self.assertEqual(cleanenv.to_remove({"LB_PAYLOAD": FAKE_ODD}, lambda v: v == FAKE_ODD), ["LB_PAYLOAD"])

    def test_claude_codes_own_variables_stay_and_account_credentials_go(self):
        own = {"CLAUDE_CODE_MESSAGING_TOKEN": "made-up-messaging-token-1234567", "CLAUDECODE": "1",
               "CLAUDE_CODE_MESSAGING_SOCKET": "/tmp/cc-socks-1/s.sock", "CLAUDE_CODE_SESSION_ID": "abc-123",
               "CLAUDE_PID": "4242", "CLAUDE_CODE_CHILD_SESSION": "1"}
        account = {"CLAUDE_CODE_OAUTH_TOKEN": "made-up-oauth-token-123456789",
                   "ANTHROPIC_API_KEY": "made-up-api-key-123456789012", "ANTHROPIC_AUTH_TOKEN": "made-up-auth-123456"}
        found = cleanenv.plan({**own, **account})
        self.assertEqual(found.names, sorted(account))
        self.assertEqual(cleanenv.plan({**own, **account}, keep=frozenset({"ANTHROPIC_API_KEY"})).names,
                         ["ANTHROPIC_AUTH_TOKEN", "CLAUDE_CODE_OAUTH_TOKEN"])
        for name in own:
            self.assertIn(name, cleanenv.CLAUDE_PLUMBING)
        self.assertFalse({"CLAUDE_CODE_OAUTH_TOKEN", "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN"} & cleanenv.KEEP)
        # through the session step too: the messaging token is not emptied
        self.setting({"clean_env": True})
        os.environ.update({**own, **account})
        self.session()
        self.assertNotIn("CLAUDE_CODE_MESSAGING_TOKEN", self.file())
        for name in account:
            self.assertIn(f"export {name}=''", self.file())

    def test_windows_names_keep_their_spelling(self):
        fake_nt = mock.Mock(environ={"My_Api_Token": "at start", "Path": "C:\\Windows", "Ebay_Cert_Id": "x"})
        now = {"MY_API_TOKEN": FAKE_GH, "PATH": "C:\\Windows", "ADDED_LATER_TOKEN": FAKE_OPENAI,
               "EBAY_CERT_ID": FAKE_ODD}
        with mock.patch.dict(sys.modules, {"nt": fake_nt}):
            environ = cleanenv._environ(now, windows=True)
        self.assertEqual(environ, {"My_Api_Token": FAKE_GH, "Path": "C:\\Windows", "ADDED_LATER_TOKEN": FAKE_OPENAI,
                                   "Ebay_Cert_Id": FAKE_ODD})
        # a name known only from the table of key names is found in any spelling
        self.assertEqual(cleanenv.to_remove(environ), ["ADDED_LATER_TOKEN", "Ebay_Cert_Id", "My_Api_Token"])
        self.setting({"clean_env": {"keep": ["my_api_token", "Ebay_Cert_ID"]}})          # keep: any spelling too
        self.assertEqual(cleanenv.to_remove(environ, keep=cleanenv.setting(self.home)), ["ADDED_LATER_TOKEN"])
        self.assertIs(cleanenv._environ(now, windows=False), now)


class PowerShell(Base):
    """PowerShell never runs CLAUDE_ENV_FILE, so the call itself is changed."""

    def setUp(self):
        super().setUp()
        self.setting({"clean_env": True})

    def test_the_key_variables_go_first_and_nothing_else_changes(self):
        got = self.answer("PowerShell", "Get-ChildItem", description="list", timeout=120000)
        self.assertEqual(got["hookEventName"], "PreToolUse")
        self.assertNotIn("permissionDecision", got)       # your own permission rules still decide
        self.assertEqual(got["updatedInput"], {"command": "".join(f"$env:{n} = $null; " for n in GONE)
                                               + "$env:STUNTKEY_SHELL = 'powershell'; Get-ChildItem",
                                               "description": "list", "timeout": 120000})
        self.assertIn("GH_TOKEN, LB_PAYLOAD, OPENAI_API_KEY", got["additionalContext"])
        self.assertIn("stuntkey run", got["additionalContext"])

    def changed(self, command):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            got = self.answer("PowerShell", command)
        self.assertIsNotNone(got, command)
        self.assertNotIn("permissionDecision", got)
        self.assertEqual(err.getvalue(), "", command)                 # nothing said where nobody sees it
        return got["updatedInput"]["command"]

    def test_a_script_that_must_start_with_param_runs_inside_a_script_block(self):
        head = cleanenv.prefix(GONE)
        keeping = (cleanenv.PS_OPEN_KEEPING_STATUS, cleanenv.PS_CLOSE_KEEPING_STATUS)   # its status kept
        blocks = (cleanenv.PS_OPEN, cleanenv.PS_CLOSE)
        for first, lead, (opening, closing) in (
                ("param()\nnpm test", "", keeping),
                ("[CmdletBinding()]param()\nnode build.js", "", keeping),
                ("param($Path)\nGet-Item $Path", "", keeping),
                ("[OutputType([string])]\nparam([string]$Name)\n$Name", "", keeping),
                ("[CmdletBinding()][OutputType([int], [string])] param()", "", keeping),
                ("Param\n(\n  $x\n)", "", keeping),
                ("param([string]$s = ')')\n$s", "", keeping),                 # a bracket in a string
                ("param([string]$s = \"$(')')\")\n$s", "", keeping),
                ("end { npm test }", "", blocks),                              # named blocks
                ("begin { 1 } end { 2 }", "", blocks),
                ("param($x)\nbegin {}\nend { $x }", "", blocks),
                ("param(", "", blocks),                                        # cannot be read for sure
                ("# a note\n[CmdletBinding()]\nparam()", "# a note\n", keeping),  # comments at the top stay
                ("<# help #> param($x)", "<# help #>", keeping),
                ("#Requires -Version 5\nparam()\n'x'", "#Requires -Version 5\n", keeping)):
            new = self.changed(first)
            self.assertEqual(new, lead + head + opening + first[len(lead):] + closing, first)
            self.assertIsNone(self.answer("PowerShell", new), first)          # sent again: as it is
        for first in ("\ufeffparam($x)\n$x", "\ufeff[OutputType([string])]\nparam()"):
            self.assertEqual(self.changed(first), "\ufeff" + head + keeping[0] + first[1:] + keeping[1], first)

    def test_using_lines_stay_first(self):
        head = cleanenv.prefix(GONE)
        open_, close = cleanenv.PS_OPEN_KEEPING_STATUS, cleanenv.PS_CLOSE_KEEPING_STATUS
        for first, new in (("using namespace System\nnpm test", "using namespace System\n" + head + "npm test"),
                           ("using namespace System.IO\n[Path]::GetTempPath()",
                            "using namespace System.IO\n" + head + "[Path]::GetTempPath()"),
                           ("using namespace System.IO\n[CmdletBinding()]\nparam()\n'x'",
                            "using namespace System.IO\n" + head + open_ + "[CmdletBinding()]\nparam()\n'x'" + close),
                           ("using namespace System; param()", "using namespace System;" + head + open_ + " param()" + close),
                           ("# top\nusing namespace System\nusing namespace System.IO\nnpm test",
                            "# top\nusing namespace System\nusing namespace System.IO\n" + head + "npm test")):
            self.assertEqual(self.changed(first), new, first)
            self.assertIsNone(self.answer("PowerShell", new), first)

    def test_only_the_first_statement_counts(self):
        head = cleanenv.prefix(GONE)
        for fine in ("function Get-Thing {\n    param($a)\n    $a\n}\nGet-Thing 1",     # a function's param()
                     "Get-ChildItem | Where-Object { $_.Name -like 'param*' }", "$using = 1; $using",
                     "[string]$x = 'a'; $x", "Write-Output 'end {'", "npm test\nfunction f { begin { 1 } }",
                     "  npm test", "# only a comment"):
            self.assertEqual(self.changed(fine), head + fine, fine)

    def test_a_using_line_that_cannot_be_read_is_left_and_said_once(self):
        first = self.call("PowerShell", "using\nnamespace System\nnpm test", session_id="s-using")
        self.assertEqual(set(first), {"systemMessage"})                    # no change, no decision
        self.assertIn("left as it was", first["systemMessage"])
        self.assertIn("starts with your keys", first["systemMessage"])
        self.assertEqual(self.call("PowerShell", "using module @{ModuleName='x'; X=@{}}\nnpm test",
                                   session_id="s-using"), {})                # once per session
        self.assertEqual(set(self.call("PowerShell", "using\nnamespace System", session_id="s-other")),
                         {"systemMessage"})

    def test_using_module_is_changed_and_said_once(self):
        head = cleanenv.prefix(GONE)
        got = self.call("PowerShell", "using module Foo\nnpm test", session_id="s-mod")
        self.assertEqual(set(got), {"systemMessage", "hookSpecificOutput"})
        self.assertIn("using module", got["systemMessage"])
        self.assertEqual(got["hookSpecificOutput"]["updatedInput"]["command"], "using module Foo\n" + head + "npm test")
        again = self.call("PowerShell", "USING assembly System.Web\nnpm test", session_id="s-mod")
        self.assertEqual(set(again), {"hookSpecificOutput"})                # said once per session
        self.assertEqual(self.changed("using module Foo"), "using module Foo\n" + head)

    def test_a_mark_at_the_start_stays_at_the_start(self):
        got = self.answer("PowerShell", "\ufeffGet-ChildItem")
        self.assertEqual(got["updatedInput"]["command"], "\ufeff" + cleanenv.prefix(GONE) + "Get-ChildItem")
        self.assertIsNone(self.answer("PowerShell", got["updatedInput"]["command"]))   # sent again: as it is

    def test_the_changed_call_sent_again_is_left_as_it_is(self):
        new = self.answer("PowerShell", "Get-ChildItem")["updatedInput"]["command"]
        self.assertIsNone(self.answer("PowerShell", new))

    def test_doctor_is_changed_like_any_command(self):
        # no command keeps its variables because of what it says: doctor gets the whole prefix too
        for command in ("stuntkey doctor", "STUNTKEY DOCTOR --json", "stuntkey\ndoctor", "stuntkey doctor\n--json",
                        "stuntkey\u00a0doctor", "stuntkey\u2007doctor", "  stuntkey.exe   doctor  --sandbox-setting ",
                        "stuntkey doctor > out.txt", "& stuntkey doctor", "stuntkey doctor; npm test"):
            got = self.answer("PowerShell", command)
            self.assertNotIn("permissionDecision", got, command)
            self.assertEqual(got["updatedInput"]["command"], cleanenv.prefix(GONE) + command, command)
            self.assertIsNone(self.answer("PowerShell", got["updatedInput"]["command"]), command)   # sent again
        self.assertEqual(self.answer("PowerShell", "stuntkey doctor; Get-ChildItem Env:")["permissionDecision"],
                         "deny")                                                     # an env dump is refused

    def test_a_command_that_starts_with_the_mark_still_gets_the_prefix(self):
        old_mark = "$env:STUNTKEY_CLEAN_ENV_CHECK = 'powershell'; "                 # the mark of 1d08af2
        for command in (cleanenv.SHELL_MARK + "npm test", old_mark + "npm test", old_mark + "stuntkey doctor",
                        cleanenv.SHELL_MARK + cleanenv.SHELL_MARK + "Get-ChildItem",
                        "$env:OPENAI_API_KEY = $null; " + cleanenv.SHELL_MARK + "npm test",   # a part of the prefix
                        "\ufeff" + cleanenv.SHELL_MARK + "npm test"):
            got = self.answer("PowerShell", command)
            bom = "\ufeff" if command.startswith("\ufeff") else ""
            self.assertEqual(got["updatedInput"]["command"], bom + cleanenv.prefix(GONE) + command[len(bom):],
                             command)

    def test_the_change_can_be_turned_off(self):
        self.setting({"clean_env": {"powershell": False}})
        for command in ("Get-ChildItem", "stuntkey doctor", cleanenv.SHELL_MARK + "npm test"):
            self.assertIsNone(self.answer("PowerShell", command), command)      # every command alike
        self.session()
        self.assertIn("export GH_TOKEN=''", self.file())                          # Bash: as before
        for value in ("no", 0, None, "false"):                                    # only a real false
            self.setting({"clean_env": {"powershell": value}})
            self.assertTrue(cleanenv.powershell_change(self.home), value)
            self.assertIsNotNone(cleanenv.setting(self.home), value)

    def test_turned_off_a_session_without_the_steps_lines_is_told_once(self):
        self.setting({"clean_env": {"powershell": False}})
        with mock.patch.object(hook, "session_entry_installed", return_value=True):
            first = self.call("PowerShell", session_id="late")
            self.assertEqual(set(first), {"systemMessage"})          # a message: no decision, no change
            self.assertIn('"powershell": false', first["systemMessage"])
            self.assertIn("did not run when this session started", first["systemMessage"])
            self.assertIn("still get your keys", first["systemMessage"])
            self.assertEqual(self.call("PowerShell", session_id="late"), {})                 # once per session
            self.assertEqual(self.call("PowerShell", "Get-ChildItem", session_id="late"), {})
            self.assertEqual(self.call("Bash", session_id="late"), {"systemMessage": cleanenv.LATE_STEP})  # its own
        with mock.patch.object(hook, "session_entry_installed", return_value=False):
            self.assertIn("stuntkey fix", self.call("PowerShell", session_id="unset")["systemMessage"])
        self.session(session_id="fine")
        self.assertEqual(self.call("PowerShell", session_id="fine"), {})          # its lines are in the file
        os.environ.pop("CLAUDE_ENV_FILE")
        self.session(session_id="nofile")
        self.assertIn("no CLAUDE_ENV_FILE", self.call("PowerShell", session_id="nofile")["systemMessage"])

    def test_no_notice_with_the_change_on_or_nothing_to_remove(self):
        with mock.patch.object(hook, "session_entry_installed", return_value=True):
            self.assertEqual(set(self.call("PowerShell", session_id="late")), {"hookSpecificOutput"})
            self.setting({"clean_env": {"powershell": False}})
            for name in GONE:
                os.environ.pop(name)
            self.assertEqual(self.call("PowerShell", session_id="late2"), {})
        self.assertFalse(os.path.exists(cleanenv._session_path(self.home, "late2", "powershell")))

    def test_nothing_to_remove_is_no_change(self):
        for name in GONE:
            os.environ.pop(name)
        self.assertIsNone(self.answer("PowerShell", "Get-ChildItem"))

    def test_keep(self):
        self.setting({"clean_env": {"keep": ["gh_token"]}})
        self.assertEqual(self.answer("PowerShell", "gh pr list")["updatedInput"]["command"],
                         "$env:LB_PAYLOAD = $null; $env:OPENAI_API_KEY = $null; $env:STUNTKEY_SHELL = 'powershell'; "
                         "gh pr list")

    def test_the_changed_powershell_command_runs_without_them(self):
        for ps in POWERSHELLS or ["powershell"]:
            exe = ps.replace("\\", "/")
            command = ("if (Test-Path Env:OPENAI_API_KEY) { 'has-openai' }\n"
                       "if (Test-Path Env:GH_TOKEN) { 'has-gh' }\n"
                       "if (Test-Path Env:MY_LABEL) { 'has-label' }\n"
                       f"& '{exe}' -NoProfile -NonInteractive -Command "
                       "'if (Test-Path Env:OPENAI_API_KEY) { ''child-has-openai'' } else { ''child-gone'' }'")
            new = self.answer("PowerShell", command)["updatedInput"]["command"]     # (checked everywhere)
            self.assertTrue(new.endswith(command))
            if not POWERSHELLS:
                self.skipTest("no PowerShell here: the changed command is not run (it is on Windows CI)")
            for text, want in ((command, ["has-openai", "has-gh", "has-label", "child-has-openai"]),
                               (new, ["has-label", "child-gone"])):
                done = subprocess.run([ps, "-NoProfile", "-NonInteractive", "-Command", text], cwd=self.work,
                                      env={**self.outside, **self.env}, capture_output=True, text=True,
                                      timeout=180)
                self.assertEqual([ln.strip() for ln in done.stdout.splitlines() if ln.strip()], want,
                                 (ps, done.stderr))

    def test_a_refused_call_is_still_refused(self):
        with open(os.path.join(self.work, ".env"), "w", encoding="utf-8") as f:
            f.write("OPENAI_API_KEY=" + FAKE_OPENAI + "\n")
        got = self.answer("PowerShell", "Get-Content .env")
        self.assertEqual(got["permissionDecision"], "deny")
        self.assertNotIn("updatedInput", got)

    def test_only_powershell_calls(self):
        for tool, args in (("Bash", {"command": "npm test"}), ("Monitor", {"command": "tail -f app.log"}),
                           ("Read", {"file_path": "/tmp/x.txt"}), ("Grep", {"pattern": "todo", "path": self.work}),
                           ("mcp__x__y", {"q": "hi"})):
            status, out = hook.check(json.dumps({"hook_event_name": "PreToolUse", "tool_name": tool,
                                                 "cwd": self.work, "tool_input": args}))
            self.assertEqual((status, out), (0, ""), tool)

    def test_a_problem_here_leaves_the_call_as_it_was(self):
        err = io.StringIO()
        with mock.patch.object(cleanenv, "powershell_answer", side_effect=RuntimeError("bug")), \
                contextlib.redirect_stderr(err):
            self.assertIsNone(self.answer("PowerShell", "Get-ChildItem"))
        self.assertIn("it runs as it was", err.getvalue())

    def test_it_is_quick(self):
        for i in range(300):
            os.environ[f"SOME_SETTING_{i}"] = f"value-{i}-" + "abcdefgh" * 4
        times = []
        for _ in range(21):
            started = time.perf_counter()
            self.answer("PowerShell", "Get-ChildItem")
            times.append(time.perf_counter() - started)
        # the middle of 21 calls, so one call slowed by a virus scanner or a busy disk does not
        # decide; Windows starts and reads files more slowly, so it gets more room
        self.assertLess(statistics.median(times), 0.5 if os.name == "nt" else 0.25)


@unittest.skipUnless(POWERSHELLS, "no PowerShell here: these run where pwsh or powershell is (Windows CI)")
class PowerShellRuns(Base):
    """The changed scripts, run by each PowerShell found: the keys are gone, in the command and in
    the programs it starts, and the output and the exit code are what they were."""

    def setUp(self):
        super().setUp()
        self.setting({"clean_env": True})

    def run_ps(self, exe, text):
        done = subprocess.run([exe, "-NoProfile", "-NonInteractive", "-Command", text], cwd=self.work,
                              env={**self.outside, **self.env}, capture_output=True, text=True, timeout=180)
        return done.returncode, [ln.strip() for ln in done.stdout.splitlines() if ln.strip()], done.stderr

    def scripts(self, exe):
        path = exe.replace("\\", "/")
        probe = "if (Test-Path Env:OPENAI_API_KEY) { 'has-key' } else { 'no-key' }"
        child = (f"& '{path}' -NoProfile -NonInteractive -Command "
                 "'if (Test-Path Env:OPENAI_API_KEY) { ''child-has'' } else { ''child-gone'' }'")
        native = f"& '{path}' -NoProfile -NonInteractive -Command"
        return (f"param()\n{probe}\n{child}\n'tail'",
                f"using namespace System.Text\n{probe}\n[StringBuilder]::new('sb').ToString()",
                f"[CmdletBinding()]\nparam([string]$Name = 'dflt')\n{probe}\n$Name",
                f"function Get-It {{\n    param($x)\n    $x\n}}\n{probe}\nGet-It 'fn'",
                f"end {{\n{probe}\n'in-end'\n}}",
                f"begin {{ 'b' }}\nend {{\n{probe}\n{child}\n}}",
                f"<#\n.SYNOPSIS\nhelp\n#>\nparam($x = 'x')\n{probe}\n$x",
                f"param()\n{probe}\nexit 3",                                          # its exit code
                f"param()\n{probe}\n{native} 'exit 5'",                               # a failing program last
                f"param()\n{probe}\nGet-Item -LiteralPath './stuntkey-no-such-file'",  # a failing cmdlet last
                f"param()\n{probe}\n{native} 'exit 4'\n'code=' + $LASTEXITCODE",      # $LASTEXITCODE
                f"param()\n{probe}\n'fine'")

    def test_each_shape_runs_without_the_keys_and_as_before(self):
        for exe in POWERSHELLS:
            for text in self.scripts(exe):
                new = self.answer("PowerShell", text)["updatedInput"]["command"]
                self.assertNotEqual(new, text)
                code, out, err = self.run_ps(exe, text)
                new_code, new_out, new_err = self.run_ps(exe, new)
                self.assertIn("has-key", out, (exe, text, err))               # the original has the key
                self.assertEqual(new_out, [{"has-key": "no-key", "child-has": "child-gone"}.get(x, x) for x in out],
                                 (exe, text, new_err))
                self.assertEqual(new_code, code, (exe, text, new_err))


class Install(Base):
    """`stuntkey hook install` (and so `stuntkey setup` and `fix`) registers the session step."""

    def mine(self, data, event):
        return [h for _g, h in hook._our_handlers(hook._pretool_list(data, create=False, event=event) or [])]

    def test_added_once_with_no_matcher_and_no_on_failure(self):
        data = {}
        self.assertEqual(hook.merge_install(data, hook.hook_handler(), session=True), "added")
        groups = data["hooks"]["SessionStart"]
        self.assertEqual(len(groups), 1)
        self.assertNotIn("matcher", groups[0])                 # every start: new, resumed, cleared, compacted
        self.assertNotIn("onFailure", groups[0]["hooks"][0])
        self.assertEqual(groups[0]["hooks"][0]["statusMessage"], hook.MARKER)
        self.assertEqual(hook.merge_install(data, hook.hook_handler(), session=True), "unchanged")
        self.assertEqual(len(data["hooks"]["SessionStart"]), 1)

    def test_only_when_clean_env_is_on(self):
        data = {}
        self.assertEqual(hook.merge_install(data, hook.hook_handler()), "added")      # off: no step
        self.assertNotIn("SessionStart", data["hooks"])
        self.setting({"clean_env": True})
        self.assertEqual(hook.merge_install(data, hook.hook_handler()), "updated")
        self.assertEqual(len(self.mine(data, "SessionStart")), 1)
        theirs = {"matcher": "startup", "hooks": [{"type": "command", "command": "echo hi"}]}
        data["hooks"]["SessionStart"].append(theirs)
        self.setting({"clean_env": False})
        self.assertEqual(hook.merge_install(data, hook.hook_handler()), "updated")     # turned off: taken out
        self.assertEqual(data["hooks"]["SessionStart"], [theirs])                      # theirs stays
        self.assertEqual(hook.merge_install(data, hook.hook_handler()), "unchanged")

    def test_other_session_hooks_are_left_alone(self):
        theirs = {"matcher": "startup", "hooks": [{"type": "command", "command": "echo hi"}]}
        shared = {"hooks": [{"type": "command", "command": "direnv export bash"}, hook.hook_handler()]}
        data = {"hooks": {"SessionStart": [json.loads(json.dumps(theirs)), shared]}}
        self.assertEqual(hook.merge_install(data, hook.hook_handler(), session=True), "added")
        groups = data["hooks"]["SessionStart"]
        self.assertEqual(groups[0], theirs)
        self.assertEqual(groups[1], {"hooks": [{"type": "command", "command": "direnv export bash"}]})
        self.assertEqual(len(self.mine(data, "SessionStart")), 1)
        self.assertEqual(hook.merge_uninstall(data), 3)
        self.assertEqual(data["hooks"]["SessionStart"], [theirs, {"hooks": [{"type": "command",
                                                                              "command": "direnv export bash"}]}])

    def test_an_old_install_gets_it_on_update(self):
        data = {"hooks": {"PreToolUse": [hook.hook_entry()],
                          "PostToolUse": [hook.post_entry(hook.hook_handler())]}}
        self.assertEqual(hook.merge_install(data, hook.hook_handler()), "unchanged")    # off: nothing to add
        self.setting({"clean_env": True})
        self.assertEqual(hook.merge_install(data, hook.hook_handler()), "updated")
        self.assertEqual(len(self.mine(data, "SessionStart")), 1)

    def test_uninstall_takes_it_out(self):
        data = {"theme": "dark"}
        hook.merge_install(data, hook.hook_handler(), session=True)
        self.assertEqual(hook.merge_uninstall(data), 3)
        self.assertEqual(data, {"theme": "dark"})

    def test_fix_says_when_clean_env_needs_it(self):
        path = os.path.join(self.home, ".claude", "settings.json")
        os.makedirs(os.path.dirname(path))
        with open(path, "w", encoding="utf-8") as f:
            json.dump({"hooks": {"PreToolUse": [hook.hook_entry()],
                                 "PostToolUse": [hook.post_entry(hook.hook_handler())]}}, f)
        self.assertEqual([i.level for i in fixcmd._hook_items(path, "user", True)], [fixcmd.GREEN])
        self.setting({"clean_env": True})
        items = fixcmd._hook_items(path, "user", True)
        self.assertEqual(items[0].level, fixcmd.YELLOW)
        self.assertIn("clean_env is on", items[0].text)
        with mock.patch.object(hook, "self_test", lambda handler, run=None: True):   # (no program run here)
            items[0].fixer()
        self.assertEqual([i.level for i in fixcmd._hook_items(path, "user", True)], [fixcmd.GREEN])
        # turned off again: the step is not needed, and fix takes it out
        self.setting({"clean_env": False})
        items = fixcmd._hook_items(path, "user", True)
        self.assertEqual(items[0].level, fixcmd.YELLOW)
        self.assertIn("only clean_env needs", items[0].text)
        with mock.patch.object(hook, "self_test", lambda handler, run=None: True):
            items[0].fixer()
        self.assertEqual([i.level for i in fixcmd._hook_items(path, "user", True)], [fixcmd.GREEN])

    def test_hook_status_and_doctor_read_the_local_settings_too(self):
        old = os.getcwd()
        os.chdir(self.work)
        self.addCleanup(os.chdir, old)
        local = hook.local_settings_path()
        os.makedirs(os.path.dirname(local))
        data = {}
        hook.merge_install(data, hook.hook_handler(), session=True)
        with open(local, "w", encoding="utf-8") as f:
            json.dump(data, f)
        self.assertIn(local, hook.claude_settings_paths())
        self.assertTrue(hook.session_entry_installed())
        self.assertTrue(hook.is_installed())
        self.setting({"clean_env": True})
        detail, _fix, _gap = {n: (d, f, g) for n, d, f, g in cleanenv.doctor_rows(
            self.home, entry=hook.session_entry_installed, windows=False)}["clean_env"]
        self.assertNotIn("not in Claude Code's settings", detail)
        out = io.StringIO()
        with mock.patch.object(hook, "self_test", lambda handler, run=None: True):
            hook._status(mock.Mock(settings=None), out, None)
        self.assertIn("settings.local.json: installed", out.getvalue())
        self.assertNotIn("stuntkey fix", out.getvalue())

    def test_hook_status_tells_to_run_fix(self):
        self.setting({"clean_env": True})
        path = hook.user_settings_path()
        os.makedirs(os.path.dirname(path), exist_ok=True)
        data = {}
        hook.merge_install(data, hook.hook_handler(), session=False)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f)
        out = io.StringIO()
        with mock.patch.object(hook, "self_test", lambda handler, run=None: True):
            hook._status(mock.Mock(settings=path), out, None)
        self.assertIn("run `stuntkey fix`, then start a new session", out.getvalue())

    def test_a_session_start_payload_was_already_quiet(self):
        # with clean_env off the answer is what it was before 0.9.12: nothing
        self.assertEqual(hook.check(json.dumps({"hook_event_name": "SessionStart", "source": "startup"})), (0, ""))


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
        self.assertIn("stays off", self.problems({"clean_env": {"enabled": False}})[0][1])
        self.assertEqual(self.problems({"clean_env": {"powershell": False, "keep": ["GH_TOKEN"]}}), [])
        self.assertIn("powershell must be true or false", self.problems({"clean_env": {"powershell": "no"}})[0][1])

    def test_the_cli_says_it(self):
        self.setting({"clean_env": "yes"})
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = cli.main(["config", "validate"])
        self.assertNotEqual(code, 0)
        self.assertIn("clean_env must be true, false", out.getvalue())


class Doctor(Base):
    def rows(self, **kw):
        return {name: (detail, fix, gap) for name, detail, fix, gap in cleanenv.doctor_rows(self.home, **kw)}

    def test_windows_points_at_it_and_says_what_it_does_not_stop(self):
        with mock.patch.object(sandboxcheck, "native_windows", return_value=True):
            detail, fix = sandboxcheck.advisory(self.work, self.home)
            self.assertTrue(detail.startswith(sandboxcheck.NOT_COVERED))
            self.assertIn('{"clean_env": true}', fix)
            self.assertIn("saved user variables", fix)
            self.assertIn("stuntkey run", fix)
            self.setting({"clean_env": True})
            detail, fix = sandboxcheck.advisory(self.work, self.home)
        self.assertTrue(detail.startswith(sandboxcheck.NOT_COVERED))     # still not covered
        self.assertIn("clean_env is on", detail)
        self.assertIn("reads or prints its own environment", detail)
        self.assertIn("another process", detail)
        self.assertIn("HKCU\\Environment", detail)
        self.assertNotIn("clean_env", fix)
        self.assertIn("saved user variables", fix)

    def test_off_and_not_windows_says_nothing(self):
        self.assertEqual(self.rows(windows=False, entry=lambda: True), {})

    def test_on_says_what_the_last_session_start_did(self):
        self.setting({"clean_env": True})
        detail, _fix, gap = self.rows(windows=False, entry=lambda: True)["clean_env"]
        self.assertIn("takes effect at the next one", detail)
        self.assertFalse(gap)
        self.assertIn("/proc/<pid>/environ", detail)
        self.session()
        detail, _fix, gap = self.rows(windows=False, entry=lambda: True)["clean_env"]
        self.assertIn("3 variables were emptied", detail)
        self.assertFalse(gap)
        os.environ.pop("CLAUDE_ENV_FILE")
        self.session()
        detail, fix, gap = self.rows(windows=False, entry=lambda: True)["clean_env"]
        self.assertIn("gave the hook no CLAUDE_ENV_FILE", detail)
        self.assertTrue(gap)
        self.assertIn("stuntkey run", fix)

    def test_on_without_the_session_step_is_a_gap(self):
        self.setting({"clean_env": True})
        detail, fix, gap = self.rows(windows=False, entry=lambda: False)["clean_env"]
        self.assertTrue(gap)
        self.assertIn("not in Claude Code's settings", detail)
        self.assertIn("stuntkey fix", fix)

    def powershell_env(self, command, copy=True):
        """The environment `stuntkey doctor` starts with when Claude runs it with its PowerShell tool
        and the hook changed it: Claude Code's own, with the session file's variables copied in when
        `copy` (Claude Code 2.1.296 or later, every line in it plain: all of them, or none), then the
        assignments of the prefix run."""
        env = dict(os.environ)
        if copy:
            for line in self.file().split("\n"):
                m = re.match(r"export ([A-Za-z_][A-Za-z0-9_]*)='([^']*)'\Z", line)
                if m:
                    env[m.group(1)] = m.group(2)
        for name, value in re.findall(r"\$env:([A-Za-z_][A-Za-z0-9_]*) = (\$null|'[^']*'); ", command):
            if value == "$null":
                env.pop(name, None)
            else:
                env[name] = value.strip("'")
        env.update({"CLAUDE_CODE_CHILD_SESSION": "1", "CLAUDE_CODE_SESSION_ID": "s1"})
        return env

    def doctor_in_powershell(self, copy=True, command="stuntkey doctor", seen=None):
        """doctor's row when Claude runs `command` with its PowerShell tool in session s1. `seen`:
        the session's line the command sets itself, as a fake would."""
        got = self.call("PowerShell", command, session_id="s1").get("hookSpecificOutput")
        env = self.powershell_env(got["updatedInput"]["command"], copy)
        if seen:
            env[cleanenv.SEEN_ENV] = seen
        return self.rows(windows=True, entry=lambda: True, read_saved=lambda: [], environ=env)["clean_env"]

    def test_in_powershell_the_change_can_go_only_when_the_sessions_file_reached_it(self):
        self.setting({"clean_env": True})
        self.session()                                     # s1: its step emptied 3 variables
        detail, fix, gap = self.doctor_in_powershell(copy=True)
        self.assertIn("got this session's CLAUDE_ENV_FILE, with the 3 variables the session step emptied", detail)
        self.assertIn("may only add approval prompts", detail)
        self.assertTrue(fix.startswith("This is a hint, not proof"), fix)
        self.assertIn('{"clean_env": {"powershell": false}} turns that change off.', fix)
        self.assertIn("keeps the keys in any session whose CLAUDE_ENV_FILE does not reach it", fix)
        self.assertFalse(gap)
        detail, fix, gap = self.doctor_in_powershell(copy=False)      # an older Claude Code, or a line not plain
        self.assertIn("did not get this session's CLAUDE_ENV_FILE", detail)
        self.assertIn("is still needed", detail)
        self.assertNotIn("powershell", fix)
        self.assertFalse(gap)
        for fake in FAKES:
            self.assertNotIn(fake, detail + fix)

    def test_no_key_variable_set_alone_brings_no_advice(self):
        self.setting({"clean_env": True})
        # the prefix took every key away, but this session's file did not reach the command
        env = {k: v for k, v in os.environ.items() if k not in GONE}
        env.update({"CLAUDE_CODE_CHILD_SESSION": "1", "CLAUDE_CODE_SESSION_ID": "s1",
                    cleanenv.SHELL_ENV: "powershell"})
        for seen, words in ((None, "is still needed"), ("s0", "is still needed"),          # none, another session's
                            ("s1", "no record that the session step emptied")):          # no step for s1
            if seen:
                env[cleanenv.SEEN_ENV] = seen
            detail, fix, gap = self.rows(windows=False, entry=lambda: True, environ=env)["clean_env"]
            self.assertIn(words, detail, seen)
            self.assertNotIn("powershell", fix, seen)
            self.assertFalse(gap, seen)
        env.pop("CLAUDE_CODE_SESSION_ID")
        detail, fix, _gap = self.rows(windows=False, entry=lambda: True, environ=env)["clean_env"]
        self.assertIn("cannot tell which session", detail)
        self.assertNotIn("powershell", fix)
        for name in GONE:                                  # a session start with nothing to empty
            os.environ.pop(name)
        self.session()
        env.update({"CLAUDE_CODE_SESSION_ID": "s1", cleanenv.SEEN_ENV: "s1"})
        detail, fix, _gap = self.rows(windows=False, entry=lambda: True, environ=env)["clean_env"]
        self.assertIn("no record that the session step emptied", detail)
        self.assertNotIn("powershell", fix)

    def doctor_once(self, command):
        return self.rows(windows=True, entry=lambda: True, read_saved=lambda: [],
                         environ=self.powershell_env(command))["clean_env"]

    def test_the_hint_needs_a_fresh_ticket_from_the_hook(self):
        self.setting({"clean_env": True})
        self.session()
        ticket = cleanenv._session_path(self.home, "s1", "doctor")

        def changed():
            return self.call("PowerShell", "stuntkey doctor", session_id="s1")["hookSpecificOutput"][
                "updatedInput"]["command"]
        command = changed()
        self.assertTrue(command.startswith(cleanenv.prefix(GONE) + "$env:STUNTKEY_DOCTOR_TICKET = '"), command)
        self.assertTrue(command.endswith("'; stuntkey doctor"), command)
        _detail, fix, _gap = self.doctor_once(command)
        self.assertIn("This is a hint", fix)                             # exactly `stuntkey doctor`: a ticket
        self.assertFalse(os.path.exists(ticket))                         # used up
        detail, fix, _gap = self.doctor_once(command)                    # the same command again
        self.assertIn("was not one the hook saw as exactly `stuntkey doctor`", detail)
        self.assertNotIn("powershell", fix)
        command = changed()
        with open(ticket, encoding="utf-8") as f:
            data = json.load(f)
        data["when"] -= cleanenv.TICKET_SECONDS + 1
        with open(ticket, "w", encoding="utf-8") as f:
            json.dump(data, f)
        self.assertNotIn("powershell", self.doctor_once(command)[1])     # too old
        changed()                                                       # a fresh one, another number
        self.assertNotIn("powershell", self.doctor_once(command)[1])     # not this command's number
        self.assertFalse(os.path.exists(ticket))
        for other in ("stuntkey doctor --json", "stuntkey  doctor", "Stuntkey doctor", "stuntkey doctor; ls",
                      "stuntkey\ndoctor", "$env:STUNTKEY_ENV_FILE_SEEN = $env:CLAUDE_CODE_SESSION_ID; stuntkey doctor",
                      "$env:STUNTKEY_DOCTOR_TICKET = 'x'; stuntkey doctor"):
            got = self.call("PowerShell", other, session_id="s1")["hookSpecificOutput"]["updatedInput"]["command"]
            self.assertFalse(os.path.exists(ticket), other)              # any other text: no ticket
            self.assertEqual(got.count("STUNTKEY_DOCTOR_TICKET"), other.count("STUNTKEY_DOCTOR_TICKET"), other)
        self.assertEqual(self.answer("PowerShell", "stuntkey doctor")["updatedInput"]["command"],
                         cleanenv.prefix(GONE) + "stuntkey doctor")    # no session id: no ticket either
        self.assertFalse(os.path.exists(ticket))

    def test_a_powershell_command_that_sets_the_line_itself_brings_no_hint(self):
        # the fake from PowerShell: the file did not reach the command, which sets the session's line
        self.setting({"clean_env": True})
        self.session()
        detail, fix, _gap = self.doctor_in_powershell(
            copy=False, seen="s1", command="$env:STUNTKEY_ENV_FILE_SEEN = $env:CLAUDE_CODE_SESSION_ID; stuntkey doctor")
        self.assertIn("was not one the hook saw as exactly `stuntkey doctor`", detail)
        self.assertNotIn("powershell", fix)

    def test_the_mark_set_by_hand_in_bash_with_the_variables_unset_brings_no_hint(self):
        # the fake from Bash: `unset OPENAI_API_KEY ...; STUNTKEY_SHELL=powershell stuntkey doctor`
        self.setting({"clean_env": True})
        self.session()
        env = {k: v for k, v in os.environ.items() if k not in GONE}
        env.update({"CLAUDE_CODE_CHILD_SESSION": "1", "CLAUDE_CODE_SESSION_ID": "s1", cleanenv.SEEN_ENV: "s1",
                    cleanenv.SHELL_ENV: "powershell"})
        detail, fix, gap = self.rows(windows=False, entry=lambda: True, environ=env)["clean_env"]
        self.assertIn("was not one the hook saw as exactly `stuntkey doctor`", detail)
        self.assertNotIn("powershell", fix)
        self.assertFalse(gap)

    def test_the_mark_set_by_hand_in_bash_brings_no_advice(self):
        self.setting({"clean_env": True})
        self.session()
        # a Bash command of session s1: the file ran in its shell, so the variables are there, empty
        env = {**os.environ, **{name: "" for name in GONE}, "CLAUDE_CODE_CHILD_SESSION": "1",
               "CLAUDE_CODE_SESSION_ID": "s1", cleanenv.SEEN_ENV: "s1", cleanenv.SHELL_ENV: "powershell"}
        detail, fix, gap = self.rows(windows=False, entry=lambda: True, environ=env)["clean_env"]
        self.assertIn("is not taken for a PowerShell command", detail)
        self.assertNotIn("powershell", fix)
        self.assertFalse(gap)
        env.update({name: os.environ[name] for name in GONE})          # and with the keys still in it: a gap
        detail, fix, gap = self.rows(windows=False, entry=lambda: True, environ=env)["clean_env"]
        self.assertTrue(gap)
        self.assertIn("still has GH_TOKEN and OPENAI_API_KEY", detail)
        self.assertNotIn("powershell", fix)

    def test_turned_off_it_says_what_that_leaves(self):
        self.setting({"clean_env": {"powershell": False}})
        os.environ.update({"CLAUDE_CODE_CHILD_SESSION": "1", "CLAUDE_CODE_SESSION_ID": "s1"})
        for mark in ("", "powershell"):                    # with the change off, the mark is not the change's
            os.environ[cleanenv.SHELL_ENV] = mark
            detail, fix, gap = self.rows(windows=True, entry=lambda: True, read_saved=lambda: [])["clean_env"]
            self.assertTrue(gap)
            self.assertIn("still has GH_TOKEN and OPENAI_API_KEY", detail)
            self.assertIn("if Claude ran it with its PowerShell tool", detail)
            self.assertIn("you are told only about a session that did not get the session step", detail)
            self.assertEqual(fix, 'Start a new session. If it ran in PowerShell, take out "powershell": false.')
            self.assertNotIn(FAKE_GH, detail + fix)

    def test_a_new_session_is_said_once(self):
        self.setting({"clean_env": True})
        os.environ["CLAUDE_CODE_CHILD_SESSION"] = "1"
        _detail, fix, _gap = self.rows(windows=False, entry=lambda: False)["clean_env"]
        self.assertEqual(fix, "Run `stuntkey fix`. Then start a new session.")
        _detail, fix, _gap = self.rows(windows=False, entry=lambda: True)["clean_env"]
        self.assertEqual(fix, "Start a new session.")

    def test_run_by_claude_code_it_looks_at_its_own_environment(self):
        self.setting({"clean_env": True})
        os.environ["CLAUDE_CODE_CHILD_SESSION"] = "1"
        detail, _fix, gap = self.rows(windows=False, entry=lambda: True)["clean_env"]
        self.assertTrue(gap)
        self.assertIn("still has GH_TOKEN and OPENAI_API_KEY", detail)
        for name in GONE:
            os.environ[name] = ""                     # what the session's file does
        detail, _fix, gap = self.rows(windows=False, entry=lambda: True)["clean_env"]
        self.assertIn("has no key variable left", detail)

    def test_saved_user_variables_are_named_never_shown(self):
        saved = [("OPENAI_API_KEY", FAKE_OPENAI), ("Path", "C:\\Windows"), ("MY-API-TOKEN", "abc123"),
                 ("TEMP", "C:\\Temp"), ("SOMETHING", FAKE_ODD), ("EMPTY_TOKEN", "")]
        holds = hook._stored_value_test(5)
        detail, fix, gap = self.rows(windows=True, entry=lambda: True, read_saved=lambda: saved,
                                     holds_key=holds)["saved user variables"]
        self.assertTrue(gap)
        self.assertIn("3 variables saved for your Windows account hold keys: MY-API-TOKEN, OPENAI_API_KEY "
                      "and SOMETHING", detail)
        for fake in FAKES:
            self.assertNotIn(fake, detail + fix)
        self.assertIn("Edit environment variables for your account", fix)
        self.assertIn("stuntkey get", fix)
        detail, _fix, gap = self.rows(windows=True, read_saved=lambda: [("Path", "C:\\x")])["saved user variables"]
        self.assertFalse(gap)
        self.assertIn("none of the variables", detail)

    def test_the_registry_is_read_with_winreg(self):
        class FakeKey:
            values = [("GH_TOKEN", FAKE_GH, 1), ("Path", "%USERPROFILE%\\bin", 2), ("Count", 3, 4)]

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        def enum(key, i):
            if i >= len(key.values):
                raise OSError("no more")
            return key.values[i]
        opened = []
        fake = mock.Mock(HKEY_CURRENT_USER="HKCU", OpenKey=lambda root, sub: opened.append((root, sub)) or FakeKey(),
                         EnumValue=enum)
        with mock.patch.dict(sys.modules, {"winreg": fake}):
            self.assertEqual(cleanenv._read_saved(), [("GH_TOKEN", FAKE_GH), ("Path", "%USERPROFILE%\\bin"),
                                                      ("Count", "")])
        self.assertEqual(opened, [("HKCU", "Environment")])
        with mock.patch.object(cleanenv.os, "name", "posix"):
            self.assertIsNone(cleanenv.saved_user_variables())       # not Windows: not read

    def test_doctor_shows_the_rows(self):
        self.setting({"clean_env": True})
        with mock.patch.object(cleanenv, "saved_user_variables", return_value=["OPENAI_API_KEY"]), \
                mock.patch.object(cleanenv.os, "name", "nt"), \
                mock.patch.object(hook, "_stored_value_test", return_value=None), \
                mock.patch("stuntkey.selftest.checked", return_value=(1, 1, True)):
            got = gitscan.doctor()
        rows = {c["check"]: c for c in got["checks"]}
        self.assertIn("clean_env", rows)
        self.assertTrue(rows["clean_env"]["info"])
        self.assertIn("OPENAI_API_KEY", rows["saved user variables"]["detail"])
        self.assertFalse(rows["saved user variables"]["ok"])          # a gap, said as one


if __name__ == "__main__":
    unittest.main()
