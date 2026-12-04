"""Launch UX: one table of exit codes, one JSON shape for status / test / doctor, typo
suggestions only when close, one list of AI apps for `install` and `setup-agent`, and
one message when a window cannot take typing.

Everything runs in the throwaway home from tests/_isolation.py, with made-up keys.
"""
import argparse
import contextlib
import io
import json
import os
import unittest
from unittest import mock

import _isolation
from stuntkey import (agentsetup, aiapps, cli, clients, connect, exitcodes, fixcmd, ostext,
                      recipes, selftest, ui, views)

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FAKE = "sk-" + "FAKE-launch-ux-" + "0123456789abcdef"       # made up


def run(argv, cwd=None):
    out, err = io.StringIO(), io.StringIO()
    here = os.getcwd()
    os.chdir(cwd or _isolation.mktemp())
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), \
                mock.patch.dict(os.environ, {"NO_COLOR": "1", "COLUMNS": "80"}):
            try:
                code = cli.main(argv)
            except SystemExit as e:
                code = e.code if isinstance(e.code, int) else (0 if e.code is None else 1)
                if isinstance(e.code, str):
                    err.write(e.code)
    finally:
        os.chdir(here)
    return code, out.getvalue(), err.getvalue()


def item(key, level, text="a check", step="Run `stuntkey fix`."):
    return fixcmd.Item(key, level, text, "" if level == fixcmd.GREEN else step)


GREEN = [item("keychain", fixcmd.GREEN), item("log", fixcmd.GREEN)]
YELLOW = GREEN + [item("keys", fixcmd.YELLOW, "No key is saved yet.", "Run `stuntkey get github`.")]
RED = YELLOW + [item("hook:user", fixcmd.RED, "The safety check is off.")]


# ------------------------------------------------------------------ 2. exit codes

class OneTableOfExitCodes(unittest.TestCase):
    def test_the_table(self):
        self.assertEqual((exitcodes.OK, exitcodes.ATTENTION, exitcodes.USAGE), (0, 1, 2))
        self.assertEqual([row[:2] for row in exitcodes.TABLE],
                         [(0, "all good"), (1, "needs attention"), (2, "wrong usage")])
        self.assertEqual(exitcodes.COMMANDS, ("status", "test", "doctor", "selftest", "verify"))

    def test_red_is_one_and_yellow_is_advice(self):
        self.assertEqual(exitcodes.from_level(ui.SAFE), 0)
        self.assertEqual(exitcodes.from_level(ui.REVIEW), 0)      # advice, not a fault
        self.assertEqual(exitcodes.from_level(ui.BLOCKED), 1)
        self.assertEqual(exitcodes.from_level(ui.UNKNOWN), 1)     # nothing checked is not "all good"

    def test_status_follows_its_headline(self):
        for items, want in ((GREEN, 0), (YELLOW, 0), (RED, 1)):
            with mock.patch.object(cli, "_status_items", lambda a, c, items=items: items):
                code, out, _ = run(["status"])
                jcode, jout, _ = run(["status", "--json"])
            self.assertEqual(code, want, out)
            self.assertEqual(jcode, want)
            doc = json.loads(jout)
            self.assertEqual(doc["exit_code"], want)
            self.assertEqual(doc["ok"], want == 0)
            self.assertEqual("NOT PROTECTED" in out, items is RED)

    def test_not_protected_is_never_exit_zero(self):
        # the reviewer's case: a fresh computer said NOT PROTECTED and ended with 0
        code, out, _ = run(["status"])
        self.assertEqual(code, 1 if "NOT PROTECTED" in out else 0, out)
        with mock.patch.object(cli, "_status_items", lambda a, c: RED):
            code, out, _ = run(["status"])
        self.assertIn("NOT PROTECTED", out)
        self.assertEqual(code, 1)

    def test_status_test_and_doctor_agree_on_a_fresh_computer(self):
        codes = {}
        for cmd in ("status", "test", "doctor"):
            code, out, _err = run([cmd, "--json"])
            doc = json.loads(out)
            self.assertEqual(doc["exit_code"], code, cmd)
            self.assertEqual(doc["ok"], code == 0, cmd)
            if doc["headline"] == "NOT PROTECTED":
                self.assertEqual(code, 1, cmd)
            codes[cmd] = code
        self.assertIn(codes["status"], (0, 1))

    def test_a_yellow_file_store_computer_can_still_pass(self):
        # no OS keychain, keys in an owner-only file: yellow for good, and not a failure
        store = [item("keychain", fixcmd.YELLOW, "File storage: weaker than a keychain.",
                      "To get a keychain later: install libsecret-tools.")]
        with mock.patch.object(cli, "_status_items", lambda a, c: GREEN + store):
            code, out, _ = run(["status"])
            _c, raw, _ = run(["status", "--json"])
        self.assertIn("NEEDS A LOOK", out)
        self.assertEqual(code, 0)
        doc = json.loads(raw)
        self.assertEqual((doc["level"], doc["exit_code"], doc["ok"]), ("REVIEW", 0, True))

    def test_a_project_key_that_is_missing_still_counts(self):
        d = _isolation.mktemp()
        with open(os.path.join(d, "stuntkey.json"), "w") as f:
            json.dump({"version": 1, "services": [{"service": "github"}]}, f)
        with mock.patch.object(cli, "_status_items", lambda a, c: GREEN):
            code, out, _ = run(["status", "--json"], cwd=d)
        doc = json.loads(out)
        self.assertEqual(code, 1)                    # the machine is green, the key is missing
        self.assertEqual(doc["exit_code"], 1)
        self.assertFalse(doc["ok"])

    def test_wrong_usage_is_two(self):
        for argv in (["status", "--no-such-flag"], ["doctor", "extra-word"], ["frobnicate"],
                     ["selftest", "--nope"], ["verify", "--nope"], ["test", "--nope"]):
            code, _out, _err = run(argv)
            self.assertEqual(code, 2, argv)

    def test_selftest_and_verify(self):
        code, out, _ = run(["selftest", "--json"])
        doc = json.loads(out)
        self.assertEqual((code, doc["exit_code"], doc["ok"]), (0, 0, True))
        with mock.patch.object(selftest, "run_all", lambda: [
                {"group": "g", "attack": "a", "pass": False, "detail": "got through"}]):
            code, out, _ = run(["selftest", "--json"])
        self.assertEqual((code, json.loads(out)["exit_code"], json.loads(out)["ok"]), (1, 1, False))
        code, out, _ = run(["verify", "--json"])
        doc = json.loads(out)
        self.assertEqual(doc["exit_code"], code)
        self.assertEqual(doc["ok"], code == 0)

    def test_help_all_prints_the_table(self):
        code, out, _ = run(["help", "--all"])
        self.assertEqual(code, 0)
        self.assertIn("Exit codes (status, test, doctor, selftest, verify)", out)
        for n, name, _why in exitcodes.TABLE:
            self.assertRegex(out, rf"\n\s+{n}\s+{name}\s")

    def test_each_command_help_says_it(self):
        for cmd in exitcodes.COMMANDS:
            _code, out, _ = run([cmd, "--help"])
            flat = " ".join(out.split())
            self.assertIn("0 all good", flat, cmd)
            self.assertIn("1 needs attention (something is red", flat, cmd)
            self.assertIn("2 wrong usage", flat, cmd)

    def test_the_guide_has_the_table(self):
        with open(os.path.join(REPO, "docs", "guide.md"), encoding="utf-8") as f:
            guide = f.read()
        self.assertIn("| 0 | all good |", guide)
        self.assertIn("| 1 | needs attention |", guide)
        self.assertIn("| 2 | wrong usage |", guide)
        self.assertIn("`stuntkey help --all` prints the same table", guide)

    def test_the_hook_does_not_use_this_table(self):
        # the program Claude Code starts keeps its own contract: a deny is exit 0 plus JSON
        from stuntkey import hook
        code, answer = hook.check(json.dumps({
            "hook_event_name": "PreToolUse", "tool_name": "Bash",
            "tool_input": {"command": "cat .env"}, "cwd": _isolation.mktemp()}))
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(answer)["hookSpecificOutput"]["permissionDecision"], "deny")


# ------------------------------------------------------------------ 3. --json

SHARED = ("schema_version", "command", "ok", "exit_code", "level", "headline", "summary", "next")
PER_CHECK = ("name", "state", "text", "what_to_do")


class OneJsonShape(unittest.TestCase):
    def docs(self):
        found = {}
        for cmd in ("status", "test", "doctor"):
            code, out, _err = run([cmd, "--json"])
            found[cmd] = (code, json.loads(out), out)
        return found

    def test_the_three_share_one_shape(self):
        for cmd, (_code, doc, _raw) in self.docs().items():
            for key in SHARED:
                self.assertIn(key, doc, (cmd, key))
            self.assertEqual(doc["command"], cmd)
            self.assertEqual(doc["schema_version"], views.SCHEMA_VERSION)
            self.assertIn(doc["level"], ui.LEVELS)
            rows = doc["rows"] if cmd == "doctor" else doc["checks"]
            self.assertTrue(rows, cmd)
            for row in rows:
                for key in PER_CHECK:
                    self.assertIn(key, row, (cmd, key))
                self.assertIn(row["state"], ("green", "yellow", "red", "unknown"), cmd)
                self.assertTrue(row["name"] and row["text"], cmd)
                if row["state"] == "green":
                    self.assertEqual(row["what_to_do"], "", (cmd, row))
                # the older spelling is still there for scripts that read it
                self.assertEqual((row["id"], row["fix"]), (row["name"], row["what_to_do"]))
                self.assertEqual(exitcodes.state_of(row["level"]), row["state"])

    def test_status_json_has_the_checks_the_screen_shows(self):
        with mock.patch.object(cli, "_status_items", lambda a, c: RED):
            _c, shown, _ = run(["status"])
            _c, raw, _ = run(["status", "--json"])
        doc = json.loads(raw)
        self.assertEqual([c["name"] for c in doc["checks"]], [i.key for i in RED])
        self.assertEqual([c["state"] for c in doc["checks"]], ["green", "green", "yellow", "red"])
        flat = " ".join(shown.split())
        for c in doc["checks"]:
            self.assertIn(c["text"], flat)
            if c["what_to_do"]:
                self.assertIn(c["what_to_do"].replace("`", ""), flat.replace("`", ""))
        self.assertTrue(doc["next"].startswith("stuntkey "))
        self.assertIn("Next: " + doc["next"], flat)

    def test_test_json_has_the_rows_the_screen_shows(self):
        _c, shown, _ = run(["test"])
        _c, raw, _ = run(["test", "--json"])
        doc = json.loads(raw)
        flat = " ".join(shown.split())
        self.assertGreaterEqual(len(doc["checks"]), 2)
        for c in doc["checks"]:
            self.assertIn(" ".join(c["text"].replace("`", "").split()), flat.replace("`", ""))
        self.assertIn("pretend-call", [c["name"] for c in doc["checks"]])
        self.assertIsInstance(doc["notes"], list)

    def test_doctor_keeps_its_older_keys(self):
        _code, doc, _raw = self.docs()["doctor"]
        for key in ("checks", "rows", "coverage", "canary"):
            self.assertIn(key, doc)
        self.assertIn("check", doc["checks"][0])              # the older detail list
        names = [r["name"] for r in doc["rows"]]
        self.assertIn("self-attack test", names)
        self.assertIn("agent hook claude", names)

    def test_json_is_one_document_on_stdout(self):
        for cmd, (_code, _doc, raw) in self.docs().items():
            self.assertEqual(raw.strip()[0] + raw.strip()[-1], "{}", cmd)

    def test_no_secret_in_any_of_them(self):
        from stuntkey import keychain
        d = _isolation.mktemp()
        with open(os.path.join(d, ".env"), "w") as f:
            f.write(f"OPENAI_API_KEY={FAKE}\n")
        with mock.patch.dict(os.environ, {"STUNTKEY_KEYCHAIN": "memory", "OPENAI_API_KEY": FAKE}):
            keychain._memory.clear()
            try:
                keychain.store("openai", "OPENAI_API_KEY", FAKE, keychain.detect_backend())
                for cmd in ("status", "test", "doctor"):
                    _code, out, err = run([cmd, "--json"], cwd=d)
                    self.assertNotIn(FAKE, out + err, cmd)
                    self.assertNotIn(FAKE[:12], out + err, cmd)
                    json.loads(out)
            finally:
                keychain._memory.clear()

    def test_the_guide_documents_the_shape(self):
        with open(os.path.join(REPO, "docs", "guide.md"), encoding="utf-8") as f:
            guide = f.read()
        self.assertIn("One JSON shape for `status`, `test` and `doctor`", guide)
        for key in SHARED + PER_CHECK:
            self.assertIn(f'"{key}"', guide, key)


# ------------------------------------------------------------------ 6. typos

class TypoSuggestions(unittest.TestCase):
    def test_a_far_off_word_gets_the_short_help_not_a_guess(self):
        code, out, err = run(["frobnicate"])
        text = out + err
        self.assertEqual(code, 2)
        self.assertIn("I don't know 'frobnicate'.", text)
        self.assertNotIn("Did you mean", text)
        self.assertNotIn("rotate", text)
        self.assertIn("The five commands: stuntkey setup, get, status, run, undo.", text)
        self.assertIn("stuntkey help", text)

    def test_a_near_miss_is_suggested(self):
        for typed, meant in (("statsu", "status"), ("docter", "doctor"), ("instal", "install"),
                             ("selftset", "selftest")):
            code, out, err = run([typed])
            self.assertEqual(code, 2)
            self.assertIn(f"Did you mean: stuntkey {meant}?", out + err, typed)
            self.assertNotIn("The five commands", out + err)

    def test_the_rule_is_a_ratio_of_three_quarters(self):
        import difflib
        self.assertEqual(cli.TYPO_CUTOFF, 0.75)
        names = ["rotate", "status", "setup", "about"]
        self.assertEqual(cli.close_command("frobnicate", names), [])
        self.assertLess(difflib.SequenceMatcher(None, "frobnicate", "rotate").ratio(), 0.75)
        self.assertEqual(cli.close_command("STATSU", names), ["status"])
        self.assertEqual(cli.close_command("xyz", names), [])

    def test_a_hidden_name_is_never_suggested(self):
        self.assertEqual(cli.close_command("_secre", ["_secret", "list"]), [])

    def test_odd_text_is_shown_safely(self):
        code, out, err = run(["frob\x1b[31mnicate"])
        self.assertEqual(code, 2)
        self.assertNotIn("\x1b", out + err)


# ------------------------------------------------------------------ 7. one list of AI apps

def _choices(command, dest):
    parser = cli._build_parser()
    for a in parser._actions:
        if isinstance(a, argparse._SubParsersAction):
            sub = a.choices[command]
            for act in sub._actions:
                if act.dest == dest:
                    return act
    raise AssertionError(command)


class OneListOfAiApps(unittest.TestCase):
    def test_the_list(self):
        self.assertEqual(set(aiapps.APPS),
                         {"claude-code", "claude-desktop", "cursor", "vscode", "codex", "gemini"})
        self.assertEqual(set(aiapps.BY_INSTALL) | set(aiapps.BY_SETUP_AGENT), set(aiapps.APPS))
        self.assertFalse(set(aiapps.BY_INSTALL) & set(aiapps.BY_SETUP_AGENT))

    def test_both_commands_read_it(self):
        self.assertEqual(tuple(_choices("setup-agent", "client").choices), aiapps.APPS)
        self.assertIs(agentsetup.CLIENTS, aiapps.APPS)
        self.assertEqual(clients.LABELS, aiapps.LABELS)
        self.assertEqual(set(clients.targets()), set(aiapps.BY_INSTALL))
        for name in aiapps.APPS:
            self.assertIn(name, _choices("install", "targets").help)

    def test_both_helps_say_the_other_command_stays(self):
        _c, ins, _ = run(["install", "--help"])
        _c, sa, _ = run(["setup-agent", "--help"])
        self.assertIn("stuntkey setup-agent", " ".join(ins.split()))
        self.assertIn("stuntkey install", " ".join(sa.split()))
        for text in (ins, sa):
            self.assertIn("same app names", " ".join(text.split()))
            self.assertIn("Both commands stay", " ".join(text.split()))

    def test_install_takes_codex_and_gemini(self):
        home, cwd = _isolation.mktemp(), _isolation.mktemp()
        said = []
        code = clients.run(["codex", "gemini"], True, out=said.append, home=home, cwd=cwd)
        self.assertEqual(code, 0, said)
        with open(os.path.join(home, ".codex", "config.toml"), encoding="utf-8") as f:
            self.assertIn("[mcp_servers.stuntkey]", f.read())
        with open(os.path.join(home, ".gemini", "settings.json"), encoding="utf-8") as f:
            self.assertIn("stuntkey", json.load(f)["mcpServers"])
        text = "\n".join(said)
        self.assertNotIn("not connected", text)
        self.assertNotIn("unknown", text)

    def test_install_asks_first_and_dry_run_writes_nothing(self):
        home, cwd = _isolation.mktemp(), _isolation.mktemp()
        said = []
        self.assertEqual(clients.run(["codex"], False, ask=lambda _t: "n", out=said.append,
                                     home=home, cwd=cwd), 0)
        self.assertIn("    skipped.", said)
        self.assertEqual(clients.run(["gemini"], True, out=said.append, dry_run=True,
                                     home=home, cwd=cwd), 0)
        self.assertFalse(os.path.exists(os.path.join(home, ".codex")))
        self.assertFalse(os.path.exists(os.path.join(home, ".gemini")))
        self.assertTrue(any(os.path.join(home, ".gemini", "settings.json") in s for s in said))

    def test_setup_agent_takes_vscode(self):
        home, cwd = _isolation.mktemp(), _isolation.mktemp()
        out = io.StringIO()
        ns = argparse.Namespace(client="vscode", write=False)
        self.assertEqual(agentsetup.cmd_setup_agent(ns, out=out, home=home, cwd=cwd, keychain_ok=True), 0)
        self.assertIn('"servers"', out.getvalue())
        self.assertFalse(os.path.exists(os.path.join(cwd, ".vscode")))      # shown, not written
        ns.write = True
        self.assertEqual(agentsetup.cmd_setup_agent(ns, out=io.StringIO(), home=home, cwd=cwd,
                                                    keychain_ok=True), 0)
        with open(os.path.join(cwd, ".vscode", "mcp.json"), encoding="utf-8") as f:
            self.assertIn("stuntkey", json.load(f)["servers"])

    def test_an_unknown_app_names_the_whole_list(self):
        said = []
        self.assertEqual(clients.run(["nope"], True, out=said.append, home=_isolation.mktemp(),
                                     cwd=_isolation.mktemp()), 2)
        self.assertIn(aiapps.names(), said[0])
        code, _out, err = run(["setup-agent", "nope"])
        self.assertEqual(code, 2)

    def test_uninstall_is_honest_about_codex_and_gemini(self):
        said = []
        clients.remove(["codex"], True, out=said.append, home=_isolation.mktemp(), cwd=_isolation.mktemp())
        self.assertIn("does not edit this app's file", said[0])


# ------------------------------------------------------------------ 9. no terminal

class OneMessageWhenTypingIsImpossible(unittest.TestCase):
    def _get(self):
        out = io.StringIO()

        def eof(_t):
            raise EOFError
        code = connect.connect(recipes.load_recipes(recipes.RECIPES_DIR)["github"],
                               env_file=os.devnull, prompt=eof, out=out,
                               browser_open=lambda u: None, store_fn=lambda v, k: "s")
        return code, out.getvalue()

    def test_one_message_and_no_second_cancelled(self):
        code, text = self._get()
        self.assertEqual(code, 1)
        self.assertEqual(text.count("I cannot take typing in this window."), 1)
        self.assertEqual(text.count("Nothing was saved."), 1)
        self.assertNotIn("cancelled", text)
        self.assertTrue(text.rstrip().endswith("Nothing was saved."))

    def test_ctrl_c_still_says_cancelled(self):
        out = io.StringIO()

        def stop(_t):
            raise KeyboardInterrupt
        code = connect.connect(recipes.load_recipes(recipes.RECIPES_DIR)["github"],
                               env_file=os.devnull, prompt=stop, out=out,
                               browser_open=lambda u: None, store_fn=lambda v, k: "s")
        self.assertEqual(code, 1)
        self.assertIn("cancelled.", out.getvalue())
        self.assertNotIn("cannot take typing", out.getvalue())

    def test_the_terminal_names_fit_the_computer(self):
        win, mac, lin = (ostext.no_typing(p) for p in (ostext.WINDOWS, ostext.MACOS, ostext.LINUX))
        self.assertIn("Command Prompt or PowerShell", win)
        self.assertIn("the Terminal app", mac)
        for text in (mac, lin):
            self.assertEqual(ostext.mentions_windows(text), [], text)
        self.assertNotIn("Terminal app", lin)
        self.assertNotIn("(your terminal)", lin)
        for text in (win, mac, lin):
            self.assertIn("a normal terminal window", text)
            self.assertTrue(text.endswith("Nothing was saved."))

    def test_the_message_on_this_computer(self):
        for plat in (ostext.WINDOWS, ostext.MACOS, ostext.LINUX):
            with mock.patch.object(ostext, "current", lambda p=plat: p):
                _code, text = self._get()
            self.assertIn(ostext.no_typing(plat), text)

    def test_install_without_a_terminal_names_the_right_program_too(self):
        self.assertIn("--yes", clients.NO_TERMINAL)
        self.assertIn(ostext.terminal_place(), clients.NO_TERMINAL)
        if ostext.current() != ostext.WINDOWS:
            self.assertEqual(ostext.mentions_windows(clients.NO_TERMINAL), [])


if __name__ == "__main__":
    unittest.main()
