"""Round 15 onboarding: the newcomer-journey findings, each with a golden or
regression test. Fake keys only, no network, a temporary home, no real window."""
import contextlib
import io
import json
import os
import re
import stat
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from test_r14_ux import FAKE_GITHUB, Home  # noqa: E402

from stuntkey import (anysite, cli, connect, doctor, filestore, fixcmd, keychain,  # noqa: E402
                      ostext, recipes, recipetrust, remote, scan, selftest, setupcmd)

README = os.path.join(ROOT, "README.md")
WIN = ostext.WINDOWS_WORDS


def readme():
    with open(README, encoding="utf-8") as f:
        return f.read().replace("\r\n", "\n")


class NoKeychain(Home):
    """A computer with no OS keychain, on a chosen platform."""
    PLATFORM = ostext.LINUX

    def setUp(self):
        super().setUp()
        os.environ.pop("STUNTKEY_KEYCHAIN", None)
        for p in (mock.patch.object(keychain, "detect_backend", lambda *a, **k: None),
                  mock.patch.object(ostext, "current", lambda: self.PLATFORM)):
            p.start()
            self.addCleanup(p.stop)


# ------------------------------------------------------------- 1. OS wording

class OsWording(unittest.TestCase):
    def test_each_platform_gets_its_own_words(self):
        for plat in (ostext.LINUX, ostext.MACOS):
            for fn in (ostext.no_keychain_text, ostext.install_keyring_step, ostext.unlock_step,
                       ostext.sign_in_again, ostext.text_editor, ostext.terminal_list,
                       ostext.keychain_name, ostext.vault_did_not_answer):
                self.assertEqual(ostext.mentions_windows(fn(plat)), [], (plat, fn.__name__))
        self.assertIn("libsecret-tools", ostext.install_keyring_step(ostext.LINUX))
        self.assertIn("Notepad", ostext.text_editor(ostext.WINDOWS))
        self.assertIn("Credential Manager", ostext.keychain_name(ostext.WINDOWS))

    def test_the_no_keychain_item_is_os_correct(self):
        for plat in (ostext.LINUX, ostext.MACOS):
            with mock.patch.object(ostext, "current", lambda p=plat: p), \
                    mock.patch.object(keychain, "detect_backend", lambda *a, **k: None):
                item = fixcmd._keychain_item()
            text = item.text + " " + item.step
            self.assertEqual(ostext.mentions_windows(text), [], text)
        with mock.patch.object(ostext, "current", lambda: ostext.LINUX), \
                mock.patch.object(keychain, "detect_backend", lambda *a, **k: None):
            self.assertIn("libsecret-tools", fixcmd._keychain_item().step)

    def test_no_windows_words_in_setup_status_test_on_linux(self):
        class T(NoKeychain):
            def runTest(self):
                self.use_claude_code()
                for argv in (("setup", "--yes"), ("status",), ("test",), ("fix", "--yes")):
                    code, out, err = self.run_cli(*argv)
                    self.assertEqual(ostext.mentions_windows(out + err), [], (argv, out))
        r = unittest.TextTestRunner(stream=io.StringIO()).run(T())
        self.assertTrue(r.wasSuccessful(), r.failures + r.errors)

    def test_get_eof_message_names_this_computers_terminal(self):
        for plat, expect in ((ostext.LINUX, "a normal terminal window and"), (ostext.MACOS, "the Terminal app")):
            out = io.StringIO()
            recipe = recipes.load_recipes()["github"]

            def eof(_t):
                raise EOFError
            with mock.patch.object(ostext, "current", lambda p=plat: p):
                code = connect.connect(recipe, env_file=os.devnull, prompt=eof, out=out,
                                       browser_open=lambda u: None,
                                       store_fn=lambda v, k: "stored")
            self.assertEqual(code, 1)
            text = out.getvalue()
            self.assertIn(expect, text)
            self.assertNotIn("cancelled", text)       # one message, not two
            self.assertEqual(ostext.mentions_windows(text), [], text)

    def test_keychain_did_not_answer_wording_in_mcp_and_web_door(self):
        for src in ("mcp.py", "httpd.py"):
            with open(os.path.join(ROOT, "stuntkey", src), encoding="utf-8") as f:
                text = f.read()
            self.assertNotIn("password vault did not answer", " ".join(text.split()), src)
            self.assertNotIn("sign in to Windows", " ".join(text.split()), src)

    def test_proxy_and_session_say_nothing_windows_in_their_messages(self):
        # proxy.py and session.py name the keychain through ostext (round 19: they
        # still said "Windows password vault" on every operating system)
        for src in ("proxy.py", "session.py"):
            with open(os.path.join(ROOT, "stuntkey", src), encoding="utf-8") as f:
                text = f.read()
            self.assertNotIn("Windows password vault", text.replace("\n", " "), src)
            self.assertNotIn("sign in to Windows", text, src)


# --------------------------------------------- 2. no keychain: file storage

class FileStorage(NoKeychain):
    def test_setup_yes_chooses_file_storage_and_says_it_is_weaker(self):
        self.use_claude_code()
        self.write_env(f"GITHUB_TOKEN={FAKE_GITHUB}\n")
        os.chmod(os.path.join(self.cwd, ".env"), 0o644)
        code, out, _ = self.run_cli("setup", "--yes")
        self.assertEqual(code, 0, out)
        self.assertIn("File storage is on", out)
        self.assertIn("weaker than a keychain", out)
        self.assertNotIn(FAKE_GITHUB, out)
        self.assertTrue(filestore.chosen())
        with open(os.path.join(self.cwd, ".gitignore"), encoding="utf-8") as f:
            self.assertIn(".env", f.read().split())
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(os.stat(os.path.join(self.cwd, ".env")).st_mode), 0o600)
        self.assertNotIn("run `stuntkey fix`", out.split("Almost done")[-1] if "Almost done" in out else "")

    def test_setup_without_yes_shows_the_offer_and_mentions_yes_first(self):
        self.use_claude_code()
        code, out, _ = self.run_cli("setup")
        self.assertEqual(code, 2)
        self.assertIn("--yes", out.split("What I found")[0])       # up front, before the plan
        self.assertIn("file storage", out)
        self.assertFalse(filestore.chosen())                       # nothing changed

    def test_status_shows_explicit_yellow_file_storage_then_test_passes(self):
        self.use_claude_code()
        self.run_cli("setup", "--yes")
        code, out, _ = self.run_cli("status")
        self.assertIn("File storage", out)
        self.assertIn("NEEDS A LOOK", out)
        self.assertNotIn("NOT PROTECTED", out)
        self.assertNotIn("run `stuntkey status` again", out)
        code, out, _ = self.run_cli("test")
        self.assertEqual(code, 0, out)
        self.assertNotIn("NOT PROTECTED", out)
        self.assertNotIn("[xx]", out)

    def test_status_before_the_choice_points_at_the_one_command_not_at_fix(self):
        self.use_claude_code()
        code, out, _ = self.run_cli("status")
        self.assertIn("NOT PROTECTED", out)
        self.assertIn("stuntkey setup --file-store", out)
        keychain_block = out.split("There is no OS keychain")[1].split("\n  ")[0]
        self.assertNotIn("stuntkey fix", keychain_block)

    def test_get_goes_straight_to_the_env_file_in_file_mode(self):
        self.use_claude_code()
        self.run_cli("setup", "--yes")
        seen = {}
        with mock.patch.object(cli, "connect_service",
                               lambda recipe, **kw: seen.update(kw) or 0):
            self.run_cli("get", "github")
        self.assertEqual(seen["store"], "env")

    def test_keys_in_env_count_as_saved_in_file_mode(self):
        self.use_claude_code()
        self.run_cli("setup", "--yes")
        self.write_env(f"GITHUB_TOKEN={FAKE_GITHUB}\n")
        item = fixcmd._keys_item(None)
        self.assertEqual(item.level, fixcmd.GREEN)
        self.assertIn("file storage", item.text)
        self.assertNotIn("No key is saved yet", item.text)

    def test_undo_takes_file_storage_back(self):
        self.use_claude_code()
        self.run_cli("setup", "--yes")
        self.assertTrue(filestore.chosen())
        code, out, _ = self.run_cli("undo", "--yes")
        self.assertFalse(filestore.chosen(), out)

    def test_doctor_calls_it_file_storage_not_a_failure(self):
        from stuntkey import gitscan
        self.run_cli("setup", "--yes")
        d = gitscan.doctor()
        kc = [c for c in d["checks"] if c["check"] == "keychain"][0]
        self.assertTrue(kc["ok"])
        self.assertIn("file storage", kc["detail"])


class FixDoesNotLoop(Home):
    def test_a_repair_that_did_not_stick_is_said_once_with_the_manual_step(self):
        ran = []
        bad = lambda: ran.append(1)         # noqa: E731  "works" but changes nothing
        make = lambda: [fixcmd.Item("hook:user", fixcmd.RED, "The safety check is off.",  # noqa: E731
                                    "Run `stuntkey fix`.", fixer=bad, fix_text="switch it on",
                                    manual="Run `stuntkey doctor` and read the first red line.")]
        out = io.StringIO()
        code = fixcmd.cmd_fix(mock.Mock(json=False, yes=True), None, out=out,
                              collector=lambda catalog=None: make())
        text = out.getvalue()
        self.assertEqual(ran, [1])
        self.assertEqual(code, 1)
        after = text.split("Now I will check again.")[1]
        self.assertIn("Needs you: Run `stuntkey doctor` and read the first red line.", after)
        self.assertEqual(after.count("stuntkey fix"), 0, after)    # never "run fix" again

    def test_a_fixer_that_raises_names_the_reason_once(self):
        def boom():
            raise OSError(13, "Permission denied")
        items = [fixcmd.Item("hook:user", fixcmd.RED, "off", "Run `stuntkey fix`.", fixer=boom,
                             fix_text="switch it on")]
        errors, out = {}, io.StringIO()
        failed = fixcmd.apply_fixes(items, out, errors=errors)
        self.assertEqual(failed, 1)
        self.assertEqual(errors["hook:user"], "Permission denied")


# ------------------------------------------------ 5. setup state tracking

class SetupState(Home):
    def test_done_is_never_printed_for_a_step_that_still_fails(self):
        self.use_claude_code()
        red = lambda: [fixcmd.Item("hook:user", fixcmd.RED, "The Claude Code safety check is not "  # noqa: E731
                                   "switched on.", "Run `stuntkey fix`.", fixer=lambda: None,
                                   fix_text="switch on the Claude Code safety check")]
        with mock.patch.object(fixcmd, "collect", lambda *a, **k: red()), \
                mock.patch.object(setupcmd, "run_check",
                                  lambda c=None: setupcmd.Result(True, "PASS: ok")):
            code, out, _ = self.run_cli("setup", "--yes")
        self.assertNotIn("Done: switch on the Claude Code safety check", out)
        self.assertIn("I ran this (switch on the Claude Code safety check)", out)
        self.assertEqual(out.count("switch on the Claude Code safety check"), 3, out)  # plan, ran, step
        self.assertIn("Almost done: 1 step left", out)
        self.assertEqual(out.count("stuntkey fix"), 0, out)

    def test_a_step_that_worked_is_done_and_not_left(self):
        item = lambda lvl: [fixcmd.Item("hook:user", lvl, "safety check", "Run `stuntkey fix`.",  # noqa: E731
                                        fixer=lambda: None, fix_text="switch on the safety check")]
        calls = []

        def collect(*a, **k):
            calls.append(1)
            return item(fixcmd.RED if len(calls) == 1 else fixcmd.GREEN)
        self.use_claude_code()
        with mock.patch.object(fixcmd, "collect", collect), \
                mock.patch.object(setupcmd, "run_check",
                                  lambda c=None: setupcmd.Result(True, "PASS: ok")):
            code, out, _ = self.run_cli("setup", "--yes")
        self.assertEqual(code, 0, out)
        self.assertIn("Done: switch on the safety check", out)
        self.assertNotIn("Almost done", out)

    def test_two_problems_with_one_step_print_the_step_once(self):
        out = io.StringIO()
        setupcmd._final(out, ["x"], [("first problem", "do the thing"),
                                     ("second problem", "do the thing")], False)
        text = out.getvalue()
        self.assertEqual(text.count("Do this: do the thing"), 1)
        self.assertIn("Almost done: 1 step left", text)
        self.assertIn("Already done:", text)


# --------------------------------------------- 3. get <site> and approval

class GetSiteApproval(Home):
    def _get(self, **kw):
        out = io.StringIO()
        recipe_seen = []

        def connect_one(recipe, url):
            recipe_seen.append(recipe)
            return 0
        code = anysite.cmd_get("approvalsite.com", recipes.load_recipes(), connect_one,
                               out=out, **kw)
        return code, out.getvalue(), recipe_seen

    def test_without_a_person_it_prints_the_one_exact_command(self):
        code, text, seen = self._get()                     # a test run is not a terminal
        self.assertEqual(code, 0)
        slug = seen[0]["service"]
        self.assertIn(f"stuntkey recipe approve {slug}", text)
        self.assertEqual(text.count("stuntkey recipe approve"), 1)
        self.assertIn("NOT approved", text)
        recipe, _ = recipes.load_user_recipe(slug)
        self.assertIsNotNone(remote.recipe_use_problem(recipe))   # approval was NOT made

    def test_a_person_gets_one_yes_no_and_yes_approves(self):
        # launch review: the yes is given in a permission window now, not typed (a
        # program can type); this test plays the person answering that window
        asked = []
        with mock.patch("stuntkey.recipetrust._refusal", return_value=None), \
                mock.patch("stuntkey.approve.ask_person", lambda q: asked.append(q) or True):
            code, text, seen = self._get(ask=lambda q: "n")       # what is typed no longer counts
        slug = seen[0]["service"]
        self.assertEqual(len(asked), 1)
        self.assertIn("One yes/no", text)
        self.assertIn("Approved.", text)
        recipe, _ = recipes.load_user_recipe(slug)
        self.assertIsNone(remote.recipe_use_problem(recipe))

    def test_a_person_saying_no_leaves_it_unapproved_with_the_command(self):
        with mock.patch("stuntkey.recipetrust._refusal", return_value=None), \
                mock.patch("stuntkey.approve.ask_person", lambda q: False):   # No in the window
            code, text, seen = self._get(ask=lambda q: "y")       # typing y does not approve
        slug = seen[0]["service"]
        self.assertIn("Not approved", text)
        self.assertIn(f"stuntkey recipe approve {slug}", text)
        recipe, _ = recipes.load_user_recipe(slug)
        self.assertIsNotNone(remote.recipe_use_problem(recipe))

    def test_an_ai_tool_can_never_approve(self):
        with recipetrust.agent_context():
            code, text, seen = self._get(ask=lambda q: self.fail("must not ask an AI tool"))
        recipe, _ = recipes.load_user_recipe(seen[0]["service"])
        self.assertIsNotNone(remote.recipe_use_problem(recipe))
        self.assertIn("NOT approved", text)

    def test_status_does_not_say_no_key_when_the_key_waits_for_approval(self):
        self.use_claude_code()
        code, text, seen = self._get()
        slug = seen[0]["service"]
        var = recipes.env_vars(seen[0])[0]
        self.write_env(f"{var}=Zq8Lm2VtR7wKd4NfXb9HcY5pJe3Us6GaTv1W\n")
        item = fixcmd._keys_item(recipes.load_recipes(), os.path.join(self.cwd, ".env"))
        self.assertNotIn("No key is saved yet", item.text)
        self.assertIn("not approved yet", item.text)
        self.assertIn(f"stuntkey recipe approve {slug}", item.step)


# ----------------------------------------------------- 4. rejected key

class RejectedKey(unittest.TestCase):
    def _run(self, **kw):
        out = io.StringIO()
        lines = iter(["Zq8Lm2VtR7wKd4NfXb9HcY5pJe3Us6GaTv1W"])

        def prompt(_t):
            try:
                return next(lines)
            except StopIteration:
                raise EOFError from None
        recipe = dict(recipes.load_recipes()["github"], display="Acme")
        code = connect.connect(recipe, env_file=os.devnull, prompt=prompt, out=out,
                               browser_open=lambda u: None, store_fn=lambda v, k: "stored",
                               validate_fn=lambda v, key: False, **kw)
        return code, out.getvalue()

    def test_piped_key_that_is_rejected_says_so_and_never_mentions_typing(self):
        code, text = self._run(retries=False)
        self.assertEqual(code, 1)
        self.assertIn("That key was rejected by Acme. Nothing was saved.", text)
        self.assertNotIn("typing", text)
        self.assertNotIn("tries left", text)

    def test_eof_after_a_rejection_names_the_rejection(self):
        code, text = self._run()
        self.assertEqual(code, 1)
        self.assertIn("That key was rejected by Acme", text)
        self.assertNotIn("I cannot take typing", text)

    def test_eof_without_a_rejection_still_says_typing(self):
        out = io.StringIO()

        def eof(_t):
            raise EOFError
        code = connect.connect(recipes.load_recipes()["github"], env_file=os.devnull, prompt=eof,
                               out=out, browser_open=lambda u: None, store_fn=lambda v, k: "s")
        self.assertIn("I cannot take typing", out.getvalue())

    def test_the_cli_get_from_stdin_passes_retries_off(self):
        seen = {}
        with mock.patch.object(connect, "connect",
                               lambda recipe, **kw: seen.update(kw) or 1):
            cli.connect_service(recipes.load_recipes()["github"], env_file=os.devnull,
                                store="env", key_lines=["k"])
        self.assertIs(seen["retries"], False)


# ------------------------------------------------------- 6. one headline verb

class OneVerb(Home):
    def test_help_core_is_five_commands(self):
        code, out, _ = self.run_cli("help")
        rows = re.findall(r"^\s+stuntkey (\S+)\s", out, re.M)
        self.assertEqual(rows, ["setup", "get", "status", "run", "undo"])

    def test_help_all_is_at_most_25_and_hides_older_spellings(self):
        code, out, _ = self.run_cli("help", "--all")
        rows = re.findall(r"^\s+stuntkey (\S+)\s", out, re.M)
        self.assertLessEqual(len(rows), 27)       # round 16: + `log` and `config`
        self.assertGreaterEqual(len(rows), 15)
        for old in ("connect", "add", "import", "mint", "init", "install", "deploy",
                    "trust-server", "setup-agent", "completion"):
            self.assertNotIn(old, rows)
        self.assertIn("--everything", out)

    def test_help_everything_lists_every_command_and_they_all_still_parse(self):
        code, out, _ = self.run_cli("help", "--everything")
        parser = cli._build_parser()
        names = set(fixcmd._help_texts(parser))
        rows = set(re.findall(r"^\s+stuntkey (\S+)\s", out, re.M))
        self.assertEqual(rows, names)
        for old in ("connect", "add", "import", "mint", "init", "install", "rotate"):
            self.assertIn(old, names)
        self.assertIn("Older spelling of `get`", out)

    def test_the_short_dash_dash_help_lists_the_core(self):
        code, out, _ = self.run_cli("--help")
        for name in ("setup", "get", "status", "run", "undo"):
            self.assertRegex(out, rf"(?m)^\s+{name}\s")
        self.assertNotIn("connect", out.split("positional arguments")[-1] if "positional" in out else "")

    def test_scan_and_errors_say_get_not_connect(self):
        root = tempfile.mkdtemp(dir=self.home)
        with open(os.path.join(root, ".env"), "w", encoding="utf-8") as f:
            f.write("STRIPE_SECRET_KEY=sk_live_" + "Zq8Lm2VtR7wKd4NfXb9HcY5p\n")
        code, out, _ = self.run_cli("scan", root)
        self.assertEqual(code, 1, out)
        self.assertIn("stuntkey get stripe", out)
        self.assertNotIn("stuntkey connect", out)
        code, out, err = self.run_cli("export", "stripe", "--to", "github")
        self.assertNotIn("stuntkey connect", out + err)

    def test_readme_says_get_everywhere_and_the_example_dot_com_claim_is_kept(self):
        text = readme()
        self.assertNotIn("stuntkey connect", text)
        self.assertIn("stuntkey get example.com", text)


# ------------------------------------------------------------- 7. status

class StatusScreen(Home):
    def test_one_headline_one_legend_one_next_command_and_no_repeat(self):
        self.use_claude_code()
        code, out, _ = self.run_cli("status")
        # round 16: ONE title line carries the verdict word and a badge; one summary line
        self.assertRegex(out, r"stuntkey status +(\[..\]|\S) (NOT PROTECTED|NEEDS A LOOK|PROTECTED)")
        self.assertRegex(out, r"\d+ things? to fix|\d+ to look at|\d+ fine")
        self.assertEqual(out.count("Next:"), 1, out)
        for repeated in ("NOT PROTECTED YET", "needs attention:", "I can repair"):
            self.assertNotIn(repeated, out)

    def test_headline_levels(self):
        I = fixcmd.Item
        self.assertEqual(fixcmd.headline([I("a", fixcmd.GREEN, "x")])[0], fixcmd.GREEN)
        self.assertEqual(fixcmd.headline([I("a", fixcmd.YELLOW, "x")])[0], fixcmd.YELLOW)
        lvl, words = fixcmd.headline([I("a", fixcmd.RED, "x"), I("b", fixcmd.YELLOW, "y")])
        self.assertEqual(lvl, fixcmd.RED)
        self.assertIn("1 thing needs fixing and 1 to look at", words)

    def test_next_command_is_fix_only_when_fix_can_help(self):
        I = fixcmd.Item
        manual = [I("k", fixcmd.RED, "no keychain", "Run `stuntkey setup --file-store`.")]
        self.assertEqual(fixcmd.next_command(manual), "stuntkey setup --file-store")
        fixable = [I("h", fixcmd.RED, "hook off", "Run `stuntkey fix`.", fixer=lambda: None)]
        self.assertEqual(fixcmd.next_command(fixable), "stuntkey fix")
        self.assertEqual(fixcmd.next_command(fixable, tried={"h"}), "stuntkey doctor")
        optional = [I("k", fixcmd.YELLOW, "file storage", "later", optional=True)]
        self.assertEqual(fixcmd.next_command(optional), "")

    def test_a_green_screen_says_nothing_is_needed(self):
        text = fixcmd.render([fixcmd.Item("a", fixcmd.GREEN, "all good")])
        self.assertIn("PROTECTED", text)
        self.assertNotIn("NOT PROTECTED", text)
        self.assertIn("Next: nothing.", text)


# ------------------------------------------------------------- 8. scan

def _key(prefix, n=24):
    import random
    rnd = random.Random(prefix)
    alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ0123456789"
    return prefix + "".join(rnd.choice(alphabet) for _ in range(n))


class ScanDefaults(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, self.root, True)
        self.catalog = recipes.load_recipes(recipes.RECIPES_DIR)

    def write(self, rel, text):
        path = os.path.join(self.root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)

    def test_default_scan_reads_source_and_config_files(self):
        self.write("src/app.py", f'KEY = "{_key("sk_live_")}"\n')
        self.write("web/a.js", f'const k = "{_key("sk_live_")}";\n')
        self.write("ci/deploy.yml", f"token: {_key('ghp_', 36)}\n")
        result = scan.scan_path(self.root, self.catalog)
        self.assertEqual(sorted(f.file for f in result.findings),
                         ["ci/deploy.yml", "src/app.py", "web/a.js"])

    def test_big_files_and_lockfiles_are_not_read_by_default_but_are_counted(self):
        self.write("big.py", "x = 1\n" * 100000)                 # over 256 KB
        self.write("package-lock.json", "{}\n")
        self.write("notes.txt", "hello\n")
        result = scan.scan_path(self.root, self.catalog)
        self.assertEqual(result.files_scanned, 0)
        self.assertEqual(result.not_considered, 3)
        everything = scan.scan_path(self.root, self.catalog, everything=True)
        self.assertEqual(everything.not_considered, 0)

    def test_the_coverage_banner_is_on_the_result_line(self):
        self.write("src/app.py", "print('hi')\n")
        for i in range(4):
            self.write(f"notes{i}.txt", "hello\n")
        text = scan.render_text(scan.scan_path(self.root, self.catalog))
        line = [ln for ln in text.splitlines() if "No keys found" in ln][0]
        self.assertIn("PARTIAL: only 1 of 5 files", line)
        self.assertIn("the other 4 were NOT looked at", line)
        self.assertIn("stuntkey scan --all", line)

    def test_findings_are_grouped_by_service_with_one_next_block(self):
        for i in range(3):
            self.write(f"src/f{i}.py", f'KEY = "{_key("sk_live_")}"\n')
        text = scan.render_text(scan.scan_path(self.root, self.catalog))
        self.assertIn("Found 3 keys in 1 service", text)
        self.assertEqual(text.count("\n    next:"), 1, text)
        self.assertEqual(text.count("\n    then:"), 1, text)
        self.assertEqual(text.count("src/f"), 3)
        self.assertIn("stuntkey get stripe", text)
        self.assertNotIn("stuntkey connect", text)

    def test_a_source_file_past_the_time_bound_is_counted_not_hidden(self):
        self.write("src/app.py", f'KEY = "{_key("sk_live_")}"\n')
        with mock.patch.object(scan, "DEFAULT_SOURCE_SECONDS", -1.0):
            result = scan.scan_path(self.root, self.catalog)
        self.assertEqual(result.files_scanned, 0)
        self.assertEqual(result.not_considered, 1)
        self.assertEqual(result.findings, [])


# ----------------------------------------- 9. docs and timing, 10. doctor-recipes

class Docs(unittest.TestCase):
    def test_start_here_is_in_the_first_25_lines(self):
        lines = readme().splitlines()[:25]
        self.assertIn("## Start here", lines)
        self.assertTrue(any("pipx install stuntkey" in ln for ln in lines))
        self.assertTrue(any("stuntkey setup" in ln for ln in lines))
        self.assertTrue(any("stuntkey get github" in ln for ln in lines))

    def test_no_start_here_paragraph_is_longer_than_120_words(self):
        text = readme()
        section = text.split("## Start here")[1].split("\n## ")[0]
        for para in re.split(r"\n\s*\n", section):
            if para.lstrip().startswith("```"):
                continue
            for line in para.splitlines():           # a bullet is one paragraph
                if line.startswith("```"):
                    continue
                self.assertLessEqual(len(line.split()), 120, line[:80])

    def test_selftest_says_the_real_time_not_a_guess(self):
        said = []
        with mock.patch.object(selftest, "attacks", lambda: [0] * 3), \
                mock.patch.object(selftest, "run_all",
                                  lambda: [{"pass": True}] * 3):
            selftest.checked(say=said.append, use_cache=False)
        self.assertEqual(said[0], "Running 3 built-in attack tests...")
        self.assertRegex(said[1], r"^3 built-in attack tests took \d+\.\d s\.$")
        with open(os.path.join(ROOT, "stuntkey", "selftest.py"), encoding="utf-8") as f:
            self.assertNotIn("about 6 seconds", f.read())


class DoctorRecipesAsksFirst(unittest.TestCase):
    CAT = {"stripe": dict(recipes.load_recipes(recipes.RECIPES_DIR)["stripe"])}

    def _go(self, live, ask=None):
        calls = []

        def fetch(url, *a, **k):
            calls.append(url)
            return (200, None, None)
        out = io.StringIO()
        args = mock.Mock(service=["stripe"], json=False, timeout=1, live=live)
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            code = doctor.cmd_doctor(args, self.CAT, out, fetch, ask=ask)
        return code, calls, err.getvalue()

    def test_a_script_without_live_visits_nothing_and_says_how(self):
        with mock.patch("sys.stdin", io.StringIO("")):
            code, calls, err = self._go(False)
        self.assertEqual((code, calls), (2, []))
        self.assertIn("LIVE network calls", err)
        self.assertIn("--live", err)

    def test_live_agrees_in_advance(self):
        code, calls, err = self._go(True)
        self.assertEqual(code, 0)
        self.assertTrue(calls)
        self.assertEqual(err, "")

    def test_a_typed_no_visits_nothing_and_a_typed_yes_goes_ahead(self):
        code, calls, _ = self._go(False, ask=lambda q: "n")
        self.assertEqual((code, calls), (2, []))
        code, calls, err = self._go(False, ask=lambda q: "y")
        self.assertEqual(code, 0)
        self.assertTrue(calls)
        self.assertIn("LIVE network calls", err)

    def test_the_help_says_live_calls(self):
        subs = [a for a in cli._build_parser()._actions if hasattr(a, "choices") and a.choices]
        parser = [a for a in subs if "doctor-recipes" in a.choices][0].choices["doctor-recipes"]
        self.assertIn("LIVE NETWORK CALLS", parser.description)

    def test_the_weekly_workflow_agrees_to_live_calls(self):
        # Nobody can type "y" in CI: without --live the weekly check visits nothing and fails.
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(root, ".github", "workflows", "recipes.yml"), encoding="utf-8") as fh:
            runs = [line for line in fh if "stuntkey doctor-recipes" in line and "echo" not in line]
        self.assertTrue(runs)
        for line in runs:
            self.assertIn("--live", line)


if __name__ == "__main__":
    unittest.main()
