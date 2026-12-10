"""`stuntkey headless on|off|status` and the gates that depend on it (launch review, HIGH).

No window can be opened -> the answer is NO, unless the person turned terminal
answers on themselves. Turning that on needs a window, or - only where the
computer has no desktop at all - a warning and one whole typed sentence. The
setting is an entry in the signed permission list, so a file edit cannot make it.
Every window and terminal here is a stand-in: nothing real is opened.
"""
import argparse
import io
import json
import os
import shutil
import tempfile
import unittest
from unittest import mock

import _isolation  # noqa: F401
from stuntkey import allowcmd, approve, cli, consent, headless, hook, recipes, recipetrust, remote
from stuntkey import keychain


class MemorySecret:
    kind = "memory"
    advisory = False

    def __init__(self):
        self.secret = None

    def load(self):
        return self.secret

    def save(self, secret):
        self.secret = secret


def args(action):
    return argparse.Namespace(headless_cmd=action)


class Base(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="lah")
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.file = os.path.join(self.dir, "agent-consent.json")
        self.store = MemorySecret()

    def run_cmd(self, action, window=lambda text: None, read_line=lambda prompt: None, desktop=lambda: False):
        out = io.StringIO()
        code = headless.cmd_headless(args(action), window, read_line, out=out,
                                     consent_file=self.file, store=self.store, desktop=desktop,
                                     ai_tool=recipetrust.in_agent_context)
        return code, out.getvalue()

    def on(self):
        return headless.enabled(self.file, self.store)


class TurningItOn(Base):
    def test_it_is_off_until_someone_turns_it_on(self):
        self.assertFalse(self.on())
        code, text = self.run_cmd("status")
        self.assertEqual(code, 0)
        self.assertIn("OFF", text)
        self.assertIn("stuntkey headless on", text)

    def test_a_yes_in_the_window_turns_it_on_and_the_window_says_it_is_weaker(self):
        shown = []
        code, text = self.run_cmd("on", window=lambda t: shown.append(t) or True,
                                  read_line=lambda p: self.fail("a window answered: no typing"))
        self.assertEqual(code, 0, text)
        self.assertTrue(self.on())
        self.assertIn("weaker than a window", shown[0])
        self.assertIn("program running as you", shown[0])
        self.assertIn("ON", self.run_cmd("status")[1])

    def test_a_no_in_the_window_changes_nothing(self):
        code, text = self.run_cmd("on", window=lambda t: False,
                                  read_line=lambda p: self.fail("No in the window is the end of it"))
        self.assertEqual(code, 1)
        self.assertFalse(self.on())
        self.assertIn("Nothing changed", text)

    def test_windows_turned_off_by_a_variable_is_a_no_not_a_way_to_the_sentence(self):
        typed = []
        with mock.patch.dict(os.environ, {"STUNTKEY_NO_WINDOW": "1"}), \
                mock.patch("sys.stderr", io.StringIO()):
            code, text = self.run_cmd("on", window=approve.dialog,
                                      read_line=lambda p: typed.append(p) or headless.SENTENCE)
        self.assertEqual(code, 1)
        self.assertEqual(typed, [])
        self.assertFalse(self.on())

    def test_a_desktop_without_a_window_is_refused_with_what_to_do(self):
        code, text = self.run_cmd("on", desktop=lambda: True,
                                  read_line=lambda p: self.fail("never the sentence on a desktop"))
        self.assertEqual(code, 1)
        self.assertFalse(self.on())
        self.assertIn("desktop", text)
        self.assertIn("zenity", text)

    def test_no_desktop_warning_and_the_exact_sentence(self):
        code, text = self.run_cmd("on", read_line=lambda p: headless.SENTENCE + "\n")
        self.assertEqual(code, 0, text)
        self.assertTrue(self.on())
        self.assertIn("WARNING", text)
        self.assertIn("any program running as you could answer", text)
        self.assertIn(headless.SENTENCE, text)

    def test_yes_or_a_near_miss_is_not_the_sentence(self):
        for typed in ("yes\n", "y\n", "", headless.SENTENCE.lower() + "\n",
                      headless.SENTENCE[:-1] + "\n", None):
            code, text = self.run_cmd("on", read_line=lambda p, t=typed: t)
            self.assertEqual(code, 1, repr(typed))
            self.assertFalse(self.on(), repr(typed))

    def test_an_ai_tool_can_never_turn_it_on(self):
        with recipetrust.agent_context():
            code, text = self.run_cmd("on", window=lambda t: True)
        self.assertEqual(code, 1)
        self.assertFalse(self.on())
        self.assertIn("AI tool cannot", text)

    def test_off_turns_it_off_and_needs_no_question(self):
        self.run_cmd("on", window=lambda t: True)
        code, text = self.run_cmd("off", window=lambda t: self.fail("off asks nothing"))
        self.assertEqual(code, 0)
        self.assertFalse(self.on())

    def test_it_does_not_show_up_as_a_service_an_agent_may_capture(self):
        self.run_cmd("on", window=lambda t: True)
        self.assertIsNone(consent.consent_for(self.dir, "github", self.file, self.store))
        self.assertEqual(consent.grants_for(self.dir, self.file, self.store), [])
        self.assertFalse(recipes.load_recipes().get(headless.MARK))


class TheSettingCannotBeWrittenByHand(Base):
    def test_a_planted_file_is_off(self):
        with open(self.file, "w", encoding="utf-8") as f:
            json.dump({"version": consent.VERSION, "counter": 1, "mac": "0" * 64,
                       "grants": [{"project": headless._mark_project(), "service": headless.MARK}]}, f)
        self.assertFalse(self.on())
        self.store.save(consent.pack(os.urandom(32), 1))          # even with a signing secret there
        self.assertFalse(self.on())

    def test_an_old_signed_copy_put_back_is_off(self):
        self.run_cmd("on", window=lambda t: True)
        with open(self.file, encoding="utf-8") as f:
            old = f.read()
        self.run_cmd("off")
        with open(self.file, "w", encoding="utf-8") as f:
            f.write(old)
        self.assertFalse(self.on())

    def test_a_lost_signing_secret_is_off(self):
        self.run_cmd("on", window=lambda t: True)
        self.store.secret = None
        self.assertFalse(self.on())

    def test_a_broken_store_is_off_not_a_crash(self):
        class Broken:
            def load(self):
                raise OSError("locked")
        self.assertFalse(headless.enabled(self.file, Broken()))


class DesktopSeen(unittest.TestCase):
    @unittest.skipIf(os.name == "nt", "Linux/macOS")
    def test_a_named_display_is_a_desktop(self):
        self.assertTrue(headless.desktop_seen({"DISPLAY": ":0"}))
        self.assertTrue(headless.desktop_seen({"WAYLAND_DISPLAY": "wayland-0"}))

    @unittest.skipUnless(os.sys.platform.startswith("linux"), "Linux")
    def test_a_display_socket_is_a_desktop_even_with_display_taken_away(self):
        with mock.patch("os.listdir", lambda p: ["X0"] if p == "/tmp/.X11-unix" else []):
            self.assertTrue(headless.desktop_seen({}))
        with mock.patch("os.listdir", lambda p: ["wayland-0", "bus"] if p.startswith("/run/user/") else []):
            self.assertTrue(headless.desktop_seen({}))

        def nothing(path):
            raise FileNotFoundError(path)
        with mock.patch("os.listdir", nothing):
            self.assertFalse(headless.desktop_seen({}))


class NoWindowMeansNo(unittest.TestCase):
    def ask(self, on):
        err = io.StringIO()
        typed = []

        def line(prompt):
            typed.append(prompt)
            return "0000\n"
        with mock.patch.object(approve, "dialog", lambda s: None), \
                mock.patch.object(approve, "terminal_answers_on", lambda: on), \
                mock.patch.object(approve, "console_line", line), \
                mock.patch("sys.stderr", err):
            answer = approve.ask_person("POST api.example.com/x")
        return answer, typed, err.getvalue()

    def test_by_default_the_terminal_is_not_even_asked(self):
        answer, typed, said = self.ask(False)
        self.assertIs(answer, False)
        self.assertEqual(typed, [])
        self.assertIn("no window could be opened", said)
        self.assertIn("a program can read a terminal", said)
        self.assertIn("`stuntkey headless on`", said)

    def test_with_the_opt_in_the_code_is_asked_and_called_weaker(self):
        answer, typed, said = self.ask(True)
        self.assertIs(answer, False)                       # "0000" was not the code (1 in 10000)
        self.assertEqual(len(typed), 1)
        self.assertIn("weaker than a window", typed[0])
        self.assertRegex(typed[0], r"type \d{4} and press Enter")

    def test_the_right_code_is_a_yes_only_with_the_opt_in(self):
        def echo(prompt):
            import re
            return re.search(r"type (\d{4})", prompt).group(1) + "\n"
        with mock.patch.object(approve, "console_line", echo):
            self.assertIs(approve.console("x", allowed=lambda: True), True)
            with mock.patch("sys.stderr", io.StringIO()):
                self.assertIs(approve.console("x", allowed=lambda: False), False)

    def test_the_real_setting_is_what_is_read_and_it_starts_off(self):
        self.assertIs(approve.terminal_answers_on(), False)
        with mock.patch.object(headless, "enabled", side_effect=OSError("broken")):
            self.assertIs(approve.terminal_answers_on(), False)

    def test_a_window_answer_is_never_second_guessed_on_the_terminal(self):
        for answer in (True, False):
            with mock.patch.object(approve, "dialog", lambda s, a=answer: a), \
                    mock.patch.object(approve, "console", side_effect=AssertionError("terminal asked")):
                self.assertIs(approve.ask_person("x"), answer)


RECIPE = {"service": "lahsvc", "display": "Lah Service", "key_url": "https://vendor.example/keys",
          "env_var": "LAHSVC_API_KEY", "steps": ["Open the page"],
          "validate": {"method": "GET", "url": "https://api.vendor.example/v1/me",
                       "auth": {"type": "bearer"}, "expect": [200]}}


class RecipeApprovalIsAWindow(unittest.TestCase):
    def setUp(self):
        self.home = tempfile.mkdtemp(prefix="lar")
        self.addCleanup(shutil.rmtree, self.home, True)
        env = {v: self.home for v in ("HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA")}
        env["STUNTKEY_KEYCHAIN"] = "memory"
        p = mock.patch.dict(os.environ, env)
        p.start()
        self.addCleanup(p.stop)
        keychain._memory.clear()
        self.addCleanup(keychain._memory.clear)
        folder = recipes.user_recipes_dir()
        os.makedirs(folder, exist_ok=True)
        with open(os.path.join(folder, "lahsvc.json"), "w", encoding="utf-8") as f:
            json.dump(RECIPE, f)
        self.said = []

    def approved(self):
        return "lahsvc" in recipetrust.read(remote._trust_key)[0]

    def test_a_terminal_alone_approves_nothing(self):
        # someone "at a terminal" (a program can be), no window, no opt-in
        with mock.patch.object(recipetrust, "is_interactive", return_value=True), \
                mock.patch.object(approve, "dialog", lambda s: None), \
                mock.patch("builtins.input", side_effect=AssertionError("a typed yes is not asked for")), \
                mock.patch("sys.stderr", io.StringIO()) as err:
            self.assertEqual(remote.recipe_approve("lahsvc", out=self.said.append), 1)
            self.assertFalse(remote.recipe_approve_saved("lahsvc"))
            path, ok = remote.recipe_save_and_approve(dict(RECIPE))
        self.assertFalse(ok)
        self.assertFalse(self.approved())
        self.assertIn("stuntkey headless on", err.getvalue())

    def test_the_window_shows_the_server_and_a_yes_approves(self):
        shown = []
        with mock.patch.object(approve, "ask_person", lambda t: shown.append(t) or True):
            self.assertEqual(remote.recipe_approve("lahsvc", out=self.said.append), 0)
        self.assertTrue(self.approved())
        self.assertIn("api.vendor.example", shown[0])
        self.assertIn("LAHSVC_API_KEY", shown[0])
        self.assertIn("say No", shown[0])
        self.assertLessEqual(len(shown[0]), approve.MAX_SHOWN)

    def test_a_no_in_the_window_approves_nothing(self):
        with mock.patch.object(approve, "ask_person", lambda t: False):
            self.assertEqual(remote.recipe_approve("lahsvc", out=self.said.append), 1)
        self.assertFalse(self.approved())

    def test_a_recipe_just_made_is_approved_by_the_window_not_by_the_terminal(self):
        shown = []
        with mock.patch.object(recipetrust, "is_interactive", return_value=True):
            with mock.patch.object(approve, "ask_person", lambda t: shown.append(t) or False):
                self.assertFalse(remote.recipe_approve_saved("lahsvc"))
            self.assertFalse(self.approved())
            with mock.patch.object(approve, "ask_person", lambda t: shown.append(t) or True):
                self.assertTrue(remote.recipe_approve_saved("lahsvc"))
        self.assertTrue(self.approved())
        self.assertIn("You just made the recipe 'lahsvc'", shown[0])

    def test_nobody_at_a_terminal_no_window_is_opened(self):
        with mock.patch.object(recipetrust, "is_interactive", return_value=False), \
                mock.patch.object(approve, "ask_person", side_effect=AssertionError("no one to ask")):
            self.assertFalse(remote.recipe_approve_saved("lahsvc"))

    def test_an_ai_tool_is_refused_before_any_window(self):
        with recipetrust.agent_context(), \
                mock.patch.object(approve, "ask_person", side_effect=AssertionError("never asked")):
            self.assertEqual(remote.recipe_approve("lahsvc", out=self.said.append), 1)
            self.assertFalse(remote.recipe_approve_saved("lahsvc"))
        self.assertFalse(self.approved())


class AllowAgentIsAWindow(Base):
    def allow(self, terminal=True, **kw):
        catalog = recipes.load_recipes()
        a = argparse.Namespace(service="github", revoke=False, list=False,
                               allow_clipboard_history=False, env_file=None)
        out = io.StringIO()
        code = allowcmd.cmd_allow_agent(a, catalog, terminal=lambda: terminal, out=out,
                                        consent_file=self.file, cwd=self.dir, store=self.store, **kw)
        return code, out.getvalue()

    def granted(self):
        return consent.consent_for(self.dir, "github", self.file, self.store) is not None

    def test_a_terminal_and_no_window_grants_nothing(self):
        with mock.patch.object(approve, "dialog", lambda s: None), \
                mock.patch("builtins.input", side_effect=AssertionError("a typed yes is not asked for")), \
                mock.patch("sys.stderr", io.StringIO()) as err:
            code, text = self.allow()
        self.assertEqual(code, 1)
        self.assertFalse(self.granted())
        self.assertIn("Nothing changed", text)
        self.assertIn("stuntkey headless on", err.getvalue())

    def test_the_window_names_the_service_and_project_and_a_yes_grants(self):
        shown = []
        code, text = self.allow(confirm=lambda t: shown.append(t) or True)
        self.assertEqual(code, 0, text)
        self.assertTrue(self.granted())
        self.assertIn("GitHub", shown[0])
        self.assertIn(os.path.basename(self.dir), shown[0])
        self.assertLessEqual(len(shown[0]), approve.MAX_SHOWN)

    def test_a_no_in_the_window_grants_nothing(self):
        code, text = self.allow(confirm=lambda t: False)
        self.assertEqual(code, 1)
        self.assertFalse(self.granted())


class TheHookKeepsAnAgentAwayFromTheSwitch(unittest.TestCase):
    def denied(self, command, tool="Bash"):
        status, out = hook.check(json.dumps({"hook_event_name": "PreToolUse", "tool_name": tool,
                                             "tool_input": {"command": command}}))
        return bool(out)

    def test_turning_it_on_is_refused(self):
        for cmd in ("stuntkey headless on",
                    "python -m stuntkey headless on",
                    "python3 -m stuntkey headless  on",
                    "cd /tmp && stuntkey.exe headless on",
                    "stuntkey --project-dir /x headless on",
                    "script -qc 'stuntkey headless on' /dev/null",
                    "stuntkey head\"\"less on",
                    "python3 -c \"import subprocess; subprocess.run(['stuntkey', 'headless', 'on'])\"",
                    "python3 -c 'import pty; pty.spawn([\"stuntkey\", \"headless\", \"on\"])'",
                    "python3 -c 'from stuntkey import headless; headless.cmd_headless(None)'",
                    "python -m stuntkey.headless on"):
            self.assertTrue(self.denied(cmd), cmd)
        self.assertTrue(self.denied("Start-Process stuntkey -ArgumentList headless,on", tool="PowerShell"))

    def test_looking_and_turning_it_off_stay_allowed(self):
        for cmd in ("stuntkey headless status", "stuntkey headless", "stuntkey headless off",
                    "chromium --headless --dump-dom https://example.com",
                    "pytest --headless", "echo headless on"):
            self.assertFalse(self.denied(cmd), cmd)


class TheCommandIsThere(unittest.TestCase):
    def help_of(self, command):
        out = io.StringIO()
        with mock.patch("sys.stdout", out), mock.patch("sys.stderr", io.StringIO()):
            try:
                cli.main([command, "--help"])
            except SystemExit:
                pass
        return out.getvalue()

    def test_help_says_what_it_is_for_and_what_it_costs(self):
        text = self.help_of("headless")
        self.assertIn("{on,off,status}", text)
        self.assertIn("weaker", text)

    def test_status_runs_and_never_asks_anything(self):
        out = io.StringIO()
        with mock.patch("sys.stdout", out), \
                mock.patch.object(approve, "dialog", side_effect=AssertionError("status asks nothing")):
            self.assertEqual(cli.main(["headless"]), 0)
        self.assertIn("OFF", out.getvalue())

    def test_resume_yes_help_no_longer_promises_a_skip(self):
        text = self.help_of("resume")
        self.assertIn("--yes", text)
        self.assertNotIn("Skip the permission window", text)


if __name__ == "__main__":
    unittest.main()
