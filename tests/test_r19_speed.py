"""Round 19 speed and polish. Nothing here may change what a program decides:
each speed-up is tested for the SAME answer as the slow way, and for the speed-up
itself only where that can be shown without a clock (modules not loaded, a
smaller poll interval, fewer lines examined). Fake keys only, no network."""
import contextlib
import io
import json
import os
import random
import re
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import _isolation  # noqa: E402,F401
from stuntkey import _recache, cli, hook, recipes, scan  # noqa: E402

RUN = [sys.executable, "-I"]


def run_py(code, stdin="", env_extra=None):
    """`python -I -c code` with the repo importable and a throwaway HOME."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("STUNTKEY_")}
    env["HOME"] = tempfile.mkdtemp(prefix="se19")
    env.update(env_extra or {})
    full = "import sys; sys.path.insert(0, %r)\n%s" % (ROOT, code)
    done = subprocess.run(RUN + ["-c", full], input=stdin.encode(), capture_output=True,
                          env=env, cwd=tempfile.gettempdir(), timeout=120)
    return done.returncode, done.stdout.decode(), done.stderr.decode()


# ---------------------------------------------------------- the regex table

class RecacheTable(unittest.TestCase):
    def table(self):
        table = _recache.load_table()
        if table is None:
            self.skipTest("no precompiled table for this Python (run scripts/gen_recache.py "
                          "with it); the hook compiles normally here")
        return table

    def test_every_entry_equals_a_fresh_compile(self):
        table = self.table()
        comp = _recache._engine()[0]
        import _sre
        for (pattern, flags), entry in table.items():
            self.assertEqual(entry, _recache.entry_for(comp, pattern, flags), pattern[:60])
            built = _sre.compile(pattern, *entry)
            fresh = re.compile(pattern, flags)
            self.assertEqual((built.pattern, built.flags, built.groups, dict(built.groupindex)),
                             (fresh.pattern, fresh.flags, fresh.groups, dict(fresh.groupindex)),
                             pattern[:60])

    def test_a_table_made_by_another_python_is_ignored(self):
        self.table()
        import marshal
        with open(_recache.table_path(), "rb") as f:
            blob = marshal.loads(f.read())
        blob["fingerprint"] = ((2, 7),) + tuple(blob["fingerprint"][1:])
        path = os.path.join(tempfile.mkdtemp(prefix="se19"), "t.bin")
        with open(path, "wb") as f:
            f.write(marshal.dumps(blob))
        self.assertIsNone(_recache.load_table(path))
        self.assertIsNone(_recache.load_table(path + ".missing"))
        with open(path, "wb") as f:
            f.write(b"not marshal data")
        self.assertIsNone(_recache.load_table(path))

    def test_the_hook_start_up_hits_the_table(self):
        self.table()
        code, out, err = run_py(
            "from stuntkey import _recache as r\n"
            "assert r.install()\n"
            "import json\n"
            "from stuntkey import hook\n"
            "hook.check(json.dumps({'tool_name': 'Bash', 'tool_input': {'command': 'ls -la'}}))\n"
            "print(json.dumps([r._state['hits'], len(r._state['misses'])]))\n")
        self.assertEqual(code, 0, err)
        hits, misses = json.loads(out)
        self.assertGreater(hits, 150, "the table is stale: run `python scripts/gen_recache.py`")
        self.assertLess(misses, 12, "the table is stale: run `python scripts/gen_recache.py`")

    def test_off_switch_and_odd_patterns(self):
        code, out, err = run_py(
            "from stuntkey import _recache as r\n"
            "print(r.install())\n", env_extra={"STUNTKEY_NO_RECACHE": "1"})
        self.assertEqual((code, out.strip()), (0, "False"), err)
        code, out, err = run_py(
            "from stuntkey import _recache as r\n"
            "import re\n"
            "r.install()\n"
            "m = re.compile(r'zz(?P<n>abc)+\\d{2}').search('xx zzabcabc42')\n"
            "print(m.group('n'), re.compile(b'bytes').pattern, re.compile('a', re.I).flags)\n")
        self.assertEqual(code, 0, err)
        self.assertTrue(out.startswith("abc b'bytes'"), out)

    def test_start_up_through_the_real_entry_matches(self):
        for event in ({"tool_name": "Read", "tool_input": {"file_path": "/a/.env"}},
                      {"tool_name": "Bash", "tool_input": {"command": "echo hi"}}):
            outs = []
            for off in ({}, {"STUNTKEY_NO_RECACHE": "1"}):
                env = dict(os.environ, HOME=tempfile.mkdtemp(prefix="se19"), PYTHONPATH=ROOT, **off)
                done = subprocess.run([sys.executable, "-m", "stuntkey", "hook", "check"],
                                      input=json.dumps(event).encode(), capture_output=True,
                                      env=env, cwd=ROOT, timeout=120)
                outs.append((done.returncode, done.stdout, done.stderr))
            self.assertEqual(outs[0], outs[1])
            self.assertEqual("deny" in outs[0][1].decode(), event["tool_name"] == "Read")


# ------------------------------------------------- what each start-up loads

BANNED = ("urllib.request", "http.client", "http.server", "email.parser", "stuntkey.panic",
          "stuntkey.ledger", "stuntkey.store", "stuntkey.proxy", "stuntkey.broker",
          "stuntkey.validate", "stuntkey.consent", "stuntkey.mint")
# loaded for --help (the start-here text and the extra command names) but not by the others
LIGHT_ONLY = ("stuntkey.fixcmd", "stuntkey.extras")


class LoadedModules(unittest.TestCase):
    def loaded(self, argv, stdin="", banned=BANNED):
        code, out, err = run_py(
            "import json\n"
            "sys.argv = ['stuntkey'] + %r\n"
            "from stuntkey import cli\n"
            "try:\n"
            "    cli.main()\n"
            "except SystemExit:\n"
            "    pass\n"
            "sys.stderr.write('\\nLOADED=' + json.dumps(sorted(m for m in sys.modules "
            "if m in %r)))\n" % (argv, banned), stdin)
        found = re.search(r"LOADED=(\[.*\])", err)
        self.assertTrue(found, err)
        return code, out, json.loads(found.group(1))

    def test_hook_check_loads_none_of_the_heavy_modules(self):
        code, out, loaded = self.loaded(["hook", "check"], json.dumps(
            {"tool_name": "Bash", "tool_input": {"command": "ls"}}), BANNED + LIGHT_ONLY)
        self.assertEqual(loaded, [])

    def test_version_loads_none_of_the_heavy_modules(self):
        code, out, loaded = self.loaded(["--version"], banned=BANNED + LIGHT_ONLY)
        self.assertEqual(loaded, [])
        self.assertEqual(out.strip(), "stuntkey " + cli.__version__)

    def test_help_loads_none_of_the_heavy_modules(self):
        code, out, loaded = self.loaded(["--help"])
        self.assertEqual(loaded, [])
        self.assertIn("The five main commands are below", out)


class FastPathsKeepTheirBehaviour(unittest.TestCase):
    def run_main(self, argv, stdin=""):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(sys, "stdin", io.StringIO(stdin)), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = cli.main(argv)
            except SystemExit as e:
                code = e.code
        return code, out.getvalue(), err.getvalue()

    def test_hook_check_fast_path_equals_the_full_parser_path(self):
        events = [{"tool_name": "Read", "tool_input": {"file_path": "/a/.env"}},
                  {"tool_name": "Bash", "tool_input": {"command": "cat .env"}},
                  {"tool_name": "Bash", "tool_input": {"command": "git status"}}]
        for event in events:
            text = json.dumps(event)
            fast = self.run_main(["hook", "check"], text)
            full = self.run_main(["--project-dir", ".", "hook", "check"], text)
            self.assertEqual(fast, full, event)
        self.assertEqual(self.run_main(["hook", "check"], "not json")[0], 1)

    def test_version_fast_path_equals_argparse(self):
        fast = self.run_main(["--version"])
        with mock.patch.object(cli, "_main", wraps=cli._main):
            full = self.run_main(["--version", "--project-dir", "."])
        self.assertEqual(fast, (0, "stuntkey %s\n" % cli.__version__, ""))
        self.assertEqual(full[1:], fast[1:])
        self.assertEqual(full[0], 0)

    def test_next_steps_is_still_a_module_attribute(self):
        self.assertIn("let your AI use your API keys", cli.NEXT_STEPS)
        with self.assertRaises(AttributeError):
            cli.NO_SUCH_THING


class DeferredParsers(unittest.TestCase):
    """The command table is built lazily; every command must still show and
    behave exactly as if it had been built whole."""

    @staticmethod
    def helps(parser):
        out = {"": parser.format_help()}
        action = next(a for a in parser._actions if isinstance(a.choices, dict))
        for name, sub in action.choices.items():
            out[name] = sub.format_help()
            nested = [a for a in sub._actions if isinstance(getattr(a, "choices", None), dict)]
            for n in nested:
                for inner, p in n.choices.items():
                    out[name + " " + inner] = p.format_help()
        return out

    def test_lazy_parser_prints_the_same_help_as_a_whole_one(self):
        with mock.patch.dict(os.environ, {"COLUMNS": "100"}):
            lazy = self.helps(cli._build_parser())
            with mock.patch.object(cli, "_defer_subparsers", lambda sub: None):
                eager = self.helps(cli._build_parser())
        self.assertEqual(sorted(lazy), sorted(eager))
        self.assertGreater(len(lazy), 60)
        for name in eager:
            self.assertEqual(lazy[name], eager[name], name)

    def test_lazy_parser_parses_the_same_arguments(self):
        cases = [["scan", "--all", "--json", "x"], ["hook", "install", "--project"],
                 ["caps", "set", "github", "--calls-day", "5"], ["proxy", "--port", "7"],
                 ["recipe", "approve", "foo"], ["help", "--all"], ["status"]]
        for argv in cases:
            lazy = cli._build_parser().parse_args(argv)
            with mock.patch.object(cli, "_defer_subparsers", lambda sub: None):
                eager = cli._build_parser().parse_args(argv)
            self.assertEqual(vars(lazy), vars(eager), argv)

    def test_lazy_parser_reports_errors_in_the_same_words(self):
        for argv in (["nosuch"], ["scan", "--bogus"], ["caps"], ["caps", "set"]):
            msgs = []
            for patched in (False, True):
                err = io.StringIO()
                with contextlib.redirect_stderr(err):
                    ctx = (mock.patch.object(cli, "_defer_subparsers", lambda sub: None)
                           if patched else contextlib.nullcontext())
                    with ctx:
                        with self.assertRaises(SystemExit):
                            cli._build_parser().parse_args(argv)
                msgs.append(err.getvalue())
            self.assertEqual(msgs[0], msgs[1], argv)


# -------------------------------------------------------- the scanner's gate

def planted_tree(root, files=60, lines=40, seed=11):
    rnd = random.Random(seed)
    words = "alpha beta user order item cart price total count index value result error".split()
    expected = []
    kinds = (".py", ".js", ".yml")
    plant = set(rnd.sample(range(files), 6))
    for i in range(files):
        ext = kinds[i % 3]
        body = []
        for _ in range(lines):
            body.append(rnd.choice([
                "def {a}({b}):", "    {a} = {b}.get('{b}')", "const {a} = require('./{b}');",
                "  {a}: {b}", "# {a} {b} helper", "url = 'https://example.com/{a}/{b}'",
                "    key = lookup_{a}({b})", "    token_count = len({a})"]).format(
                    a=rnd.choice(words), b=rnd.choice(words)))
        if i in plant:
            key = "sk_test_CANARY_" + "".join(rnd.choice("abcdefghijklmnopqrstuvwxyz0123456789")
                                              for _ in range(24))
            at = rnd.randint(3, len(body) - 3)
            body.insert(at, {".py": 'STRIPE_SECRET_KEY = "%s"', ".js": "const apiKey = '%s';",
                             ".yml": "  stripe_api_key: %s"}[ext] % key)
            expected.append(("f%d%s" % (i, ext), at + 1))
        with open(os.path.join(root, "f%d%s" % (i, ext)), "w", newline="\n") as f:
            f.write("\n".join(body) + "\n")
    with open(os.path.join(root, ".env"), "w") as f:
        f.write("DEBUG=1\nSTRIPE_SECRET_KEY=sk_test_CANARY_envfile0123456789abcdef\n")
    expected.append((".env", 2))
    return sorted(expected)


class ScanGate(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.catalog = recipes.load_recipes(recipes.RECIPES_DIR)
        cls.rules = scan.build_rules(cls.catalog)

    def test_golden_tree_finds_every_planted_key_the_same_way_with_and_without_the_gate(self):
        root = tempfile.mkdtemp(prefix="se19")
        expected = planted_tree(root)
        gated = scan.scan_path(root, self.catalog, everything=True)
        with mock.patch.object(scan, "scan_text", lambda *a, **k: _ungated(*a, **k)):
            plain = scan.scan_path(root, self.catalog, everything=True)
        got = sorted((os.path.basename(f.file), f.line) for f in gated.findings)
        self.assertEqual(got, expected)
        self.assertEqual(len(gated.findings), 7)
        self.assertEqual([(f.file, f.line, f.column, f.rule, f.provider, f.redacted, f.confidence)
                          for f in gated.findings],
                         [(f.file, f.line, f.column, f.rule, f.provider, f.redacted, f.confidence)
                          for f in plain.findings])
        self.assertEqual(gated.files_scanned if hasattr(gated, "files_scanned") else None,
                         plain.files_scanned if hasattr(plain, "files_scanned") else None)

    def test_gate_and_plain_scan_agree_on_awkward_text(self):
        rnd = random.Random(5)

        def tok(n, alpha="abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"):
            return "".join(rnd.choice(alpha) for _ in range(n))
        frags = [
            lambda: "sk-ant-api03-" + tok(40), lambda: "sk-" + tok(48), lambda: "ghp_" + tok(36),
            lambda: "github_pat_" + tok(40), lambda: "AKIA" + tok(16, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"),
            lambda: "sk_live_" + tok(24), lambda: "xoxb-" + tok(12, "0123456789") + "-" + tok(24),
            lambda: "AIza" + tok(35), lambda: "SG." + tok(22) + "." + tok(43),
            lambda: "M" + tok(23) + "." + tok(6) + "." + tok(27), lambda: "Bearer " + tok(30),
            lambda: "bearer " + tok(30), lambda: "BEARER " + tok(30),
            lambda: "postgres://user:" + tok(12) + "@db.example.com/x",
            lambda: "-----BEGIN RSA PRIVATE KEY-----", lambda: "-----BEGIN CERTIFICATE-----",
            lambda: tok(rnd.randint(24, 60), "abcdefABCDEF0123456789+/"),
            lambda: "API_KEY=" + tok(32), lambda: "password = '" + tok(14) + "1!'",
            lambda: "secretToken: " + tok(30), lambda: "ſecret_key=" + tok(30),
            lambda: "KEY=" + tok(30), lambda: "my_Passphrase = " + tok(20),
            lambda: "DB_PWD: " + tok(18), lambda: "x = 1", lambda: "key", lambda: "# ünïcode",
            lambda: "\t" + tok(30), lambda: '"' + tok(30) + '",', lambda: "", lambda: "   ",
            lambda: "a" * rnd.choice([10, 100, 8200, 9000]), lambda: tok(8200) + "ghp_" + tok(36),
            lambda: "stripe_api_key: " + tok(40), lambda: "hf_" + tok(34),
            lambda: "sk_live_" + tok(30) + "\x0b" + tok(30),
            lambda: "AIza" + tok(35) + " " + "token=" + tok(30)]
        seps = ["\n", "\n", "\n", "\r\n", "\r", "\x0b", "\x0c", "\x1c", "\x85", " ", " "]
        total = 0
        for _ in range(120):
            text = "".join(
                " ".join(rnd.choice(frags)() for _ in range(rnd.randint(1, 3)))
                + (rnd.choice(seps) if rnd.random() < .2 else "\n")
                for _ in range(rnd.randint(1, 30)))
            fast = scan.scan_text(text, "f.txt", self.rules, self.catalog, budget=scan.Budget(60))
            slow = scan.scan_text(text, "f.txt", self.rules, self.catalog, budget=scan.Budget(60),
                                  _gate=False)
            self.assertEqual(fast, slow, text[:300])
            total += len(fast)
        self.assertGreater(total, 300, "the sample must hold keys or it proves nothing")

    def test_a_pattern_of_your_own_that_cannot_be_gated_still_scans_every_line(self):
        plain = scan.Rule(None, "odd", re.compile(r"(?<![A-Za-z0-9_])(?:[a-z]{3}\d{3})(?![A-Za-z0-9])"),
                          "recipe-pattern", "known", False, 0, False, None, True)
        self.assertIsNone(scan._rule_literals(plain))
        text = "nothing here\nqzx739 is a thing\nmore\n"
        fast = scan.scan_text(text, "f", [plain], self.catalog, budget=scan.Budget(60))
        slow = scan.scan_text(text, "f", [plain], self.catalog, budget=scan.Budget(60), _gate=False)
        self.assertEqual(fast, slow)
        self.assertEqual([f.line for f in fast], [2])

    def test_required_texts(self):
        rx = lambda p, f=0: re.compile(p, f)       # noqa: E731
        found = scan._required_any_of(rx(r"(?:ghp_|gho_)[A-Za-z0-9]{36}"))
        for sample in ("ghp_" + "a" * 36, "gho_" + "b" * 36):
            self.assertTrue(any(t in sample for t in found), (found, sample))
        self.assertEqual(scan._required_any_of(rx(r"sk-ant-[A-Za-z0-9_-]{20,}")), ("sk-ant-",))
        self.assertIsNone(scan._required_any_of(rx(r"[a-z]{3}\d{3}")))
        self.assertIsNone(scan._required_any_of(rx(r"sk-ant-[a-z]+", re.I)))
        self.assertIsNone(scan._required_any_of(rx(r"(?i:sk-ant-)[a-z]+")))
        self.assertEqual(scan._required_any_of(rx(r"(?:abc|[a-z]{4})xyz?")), ("xy",))

    def test_every_shipped_rule_has_a_text_to_look_for(self):
        missing = [r.name for r in self.rules if scan._rule_literals(r) is None]
        self.assertEqual(missing, [], "a rule without a required text turns the gate off")

    def test_an_expired_budget_is_still_reported(self):
        budget = scan.Budget(0)
        budget.deadline = 0
        scan.scan_text("API_KEY = abcdefgh12345678abcdefgh\n", "f", self.rules, self.catalog,
                       budget=budget)
        self.assertTrue(budget.hit)


def _ungated(text, rel, rules, catalog, words=None, budget=None):
    return _REAL_SCAN_TEXT(text, rel, rules, catalog, words, budget, _gate=False)


_REAL_SCAN_TEXT = scan.scan_text


# ----------------------------------------------------------- `stuntkey test`

class SelfCheckIsQuick(unittest.TestCase):
    def test_the_pretend_server_is_polled_often_so_it_stops_at_once(self):
        import http.server
        from stuntkey import setupcmd
        seen = []
        real = http.server.HTTPServer.serve_forever

        def spy(self, poll_interval=0.5):
            seen.append(poll_interval)
            return real(self, poll_interval)
        with mock.patch.object(http.server.HTTPServer, "serve_forever", spy):
            ok, words = setupcmd._fake_round_trip()
        self.assertTrue(ok, words)
        self.assertTrue(seen and max(seen) <= 0.05, seen)


class LazyStandardModules(unittest.TestCase):
    def test_patching_through_the_lazy_name_reaches_the_real_module(self):
        import subprocess as real
        calls = []

        def fake_run(argv, **kw):
            calls.append(argv)
            return mock.Mock(stdout=b'{"hookSpecificOutput": {"permissionDecision": "deny"}}')
        with mock.patch.object(hook.subprocess, "run", fake_run):
            self.assertIs(real.run, fake_run)
            self.assertTrue(hook.self_test({"command": "echo x"}))
        self.assertEqual(len(calls), 1)
        self.assertIsNot(real.run, fake_run)

    def test_hook_import_does_not_load_the_rare_path_modules(self):
        code, out, err = run_py(
            "import stuntkey.hook\n"
            "print(sorted(m for m in ('difflib', 'shutil', 'tempfile', 'hashlib', 'shlex', "
            "'sysconfig', 'datetime') if m in sys.modules and m not in ('shutil',)))\n")
        self.assertEqual(code, 0, err)
        # (some of these may come from the interpreter itself; hook.py must not be why)
        self.assertNotIn("difflib", out)
        self.assertNotIn("datetime", out)


if __name__ == "__main__":
    unittest.main()
