"""Launch UX: `stuntkey try` shows an AI agent being blocked, tests the practice key
against a pretend service on this computer, and no longer says things a newcomer
misreads ("not secure", "will NOT be tested", "`stuntkey add` teaches it").

Nothing real is touched: a throwaway home and folder, the in-memory test store, a
made-up key, and a server on 127.0.0.1 only.
"""
import contextlib
import io
import json
import os
import re
import subprocess
import sys
import time
import unittest
from unittest import mock

import _isolation
from stuntkey import cli, connect_try, hook, keychain, recipes

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MISREAD = ("not secure", "NOT be tested", "does not know this site",
           "doesn't know this site", "teaches it how to check", "Not tested",
           "test memory keychain", "stuntkey call practice")


def run_try():
    out, err = io.StringIO(), io.StringIO()
    here = os.getcwd()
    os.chdir(_isolation.mktemp())
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), \
                mock.patch.dict(os.environ, {"NO_COLOR": "1"}):
            code = cli.main(["try", "--auto"])
    finally:
        os.chdir(here)
    return code, out.getvalue(), err.getvalue()


class TheNewPracticeRun(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        started = time.monotonic()
        cls.code, cls.out, cls.err = run_try()
        cls.took = time.monotonic() - started

    def test_it_ends_well_and_fast(self):
        self.assertEqual(self.code, 0, self.out + self.err)
        # the aim is under two seconds (about 0.2 s when measured); the limit here
        # leaves room for a slow, busy test machine
        self.assertLess(self.took, 6.0)

    def test_four_steps_in_order(self):
        marks = ["Step 1 of 4: ADD a key", "Step 2 of 4: USE the key",
                 "Step 3 of 4: an AI agent is BLOCKED", "Step 4 of 4: FORGET the key", "Done."]
        at = [self.out.index(m) for m in marks]
        self.assertEqual(at, sorted(at))
        self.assertNotIn("of 3", self.out)

    def test_the_lines_a_newcomer_misreads_are_gone(self):
        for words in MISREAD:
            self.assertNotIn(words, self.out, words)
        self.assertIn("the practice store", self.out)

    def test_the_practice_key_is_tested(self):
        self.assertIn("validating", self.out)
        self.assertIn("so it was tested before it was saved", self.out)
        self.assertIn("pretend service on this computer", self.out)

    def test_the_agent_step_shows_both_refusals(self):
        step = self.out[self.out.index("Step 3 of 4"):self.out.index("Step 4 of 4")]
        self.assertIn("The agent tries:  cat .env", step)
        self.assertIn("The agent tries:  env", step)
        self.assertEqual(step.count("stuntkey blocked this because"), 2)
        self.assertIn(".env file", step)
        self.assertIn("every environment variable", step)
        self.assertIn("not every way", step)        # no promise: `stuntkey limits` is named
        self.assertIn("stuntkey limits", step)

    def test_no_key_is_shown_and_nothing_is_left(self):
        self.assertNotIn(connect_try.FAKE_KEY, self.out + self.err)
        self.assertEqual(keychain._memory, {})

    def test_no_promises(self):
        low = self.out.lower()
        for word in ("unhackable", "guarantee", "100%", "impossible", "bulletproof"):
            self.assertNotIn(word, low)


class TheAgentCheckIsTheRealOne(unittest.TestCase):
    def test_the_refusals_come_from_hook_check(self):
        root = _isolation.mktemp()
        with open(os.path.join(root, ".env"), "w") as f:
            f.write("PRACTICE_API_KEY=made-up\n")
        calls = []
        real = hook.check

        def spy(text):
            calls.append(json.loads(text))
            return real(text)
        with mock.patch.object(hook, "check", spy):
            found = connect_try.agent_refusals(root)
        self.assertEqual([c for c, _r in found], ["cat .env", "env"])
        self.assertTrue(all(r.startswith("stuntkey blocked this because") for _c, r in found), found)
        self.assertEqual([c["tool_name"] for c in calls], ["Bash", "Bash"])
        self.assertEqual([c["tool_input"]["command"] for c in calls], ["cat .env", "env"])
        self.assertTrue(all(c["hook_event_name"] == "PreToolUse" for c in calls))

    def test_a_check_that_lets_one_through_fails_the_practice(self):
        out = io.StringIO()
        here = os.getcwd()
        try:
            with mock.patch.object(connect_try, "agent_refusals",
                                   lambda root: [("cat .env", ""), ("env", "refused")]), \
                    contextlib.redirect_stdout(io.StringIO()):
                code = connect_try.cmd_try(auto=True, out=out)
        finally:
            os.chdir(here)
        self.assertEqual(code, 1)
        self.assertIn("did not block every try", out.getvalue())
        self.assertEqual(keychain._memory, {})


class ThePretendService(unittest.TestCase):
    def test_it_is_modelled_on_a_built_in_recipe(self):
        built_in = recipes.load_recipes(recipes.RECIPES_DIR)[connect_try.MODEL_SERVICE]["validate"]
        mine = connect_try._recipe()["validate"]
        for part in ("method", "auth", "expect"):
            self.assertEqual(mine[part], built_in[part], part)
        self.assertTrue(mine["url"].endswith(connect_try._path()))
        self.assertIn("example.com", mine["url"])           # a made-up name, never looked up

    def test_it_listens_on_this_computer_only_and_knows_the_key(self):
        with connect_try.pretend_server() as port:
            check = connect_try._checker(port)
            spec = connect_try._recipe()["validate"]
            self.assertTrue(check(spec, connect_try.FAKE_KEY))
            self.assertFalse(check(spec, "some-other-made-up-key"))

    def test_the_check_never_uses_a_proxy_or_the_made_up_name(self):
        opened = []
        import urllib.request
        real = urllib.request.OpenerDirector.open

        def spy(self, req, *a, **k):
            opened.append(req.full_url if hasattr(req, "full_url") else str(req))
            return real(self, req, *a, **k)
        with mock.patch.dict(os.environ, {"HTTP_PROXY": "http://192.0.2.1:9", "http_proxy": "http://192.0.2.1:9",
                                          "NO_PROXY": "", "no_proxy": ""}), \
                mock.patch.object(urllib.request.OpenerDirector, "open", spy), \
                connect_try.pretend_server() as port:
            self.assertTrue(connect_try._checker(port)(connect_try._recipe()["validate"],
                                                       connect_try.FAKE_KEY))
        self.assertEqual(len(opened), 1)
        self.assertTrue(opened[0].startswith(f"http://127.0.0.1:{port}/"), opened)


class TheReadmeExcerpt(unittest.TestCase):
    def test_the_readme_shows_the_real_output(self):
        with open(os.path.join(REPO, "README.md"), encoding="utf-8") as f:
            text = f.read()
        m = re.search(r"```text\n(\n  Practice run - nothing real is touched\..*?)```", text, re.S)
        self.assertIsNotNone(m, "the README has no excerpt of `stuntkey try --auto`")
        shown = m.group(1)
        proc = subprocess.run([sys.executable, "-m", "stuntkey", "try", "--auto"],
                              capture_output=True, text=True, encoding="utf-8",
                              stdin=subprocess.DEVNULL, cwd=_isolation.mktemp(),
                              env={**os.environ, "NO_COLOR": "1", "PYTHONPATH": REPO,
                                   "PYTHONIOENCODING": "utf-8"}, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(shown.strip("\n").splitlines(), proc.stdout.strip("\n").splitlines())
        for words in MISREAD:
            self.assertNotIn(words, shown, words)


if __name__ == "__main__":
    unittest.main()
