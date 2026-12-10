"""Launch UX: one count, named the same way, everywhere; and the truth about which AI
apps get the hook.

A reviewer saw `stuntkey doctor` say "77 of 77 attacks stopped", the README say 64 and
the benchmark say 62. Those were three different things under one word. Now:

  selftest / doctor   count stuntkey's own "built-in attack tests" (counted from the code)
  leakbench           counts its "leak probes" (64 core, counted from the probe files)

Numbers quoted in the docs are checked against the code here, so they cannot drift.
"""
import contextlib
import io
import os
import re
import unittest
from unittest import mock

import _isolation  # noqa: F401
from stuntkey import adapters, cli, gitscan, selftest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DOCS = (("README.md",), ("SECURITY.md",), ("ROADMAP.md",), ("docs", "guide.md"),
        ("docs", "SECURITY_REVIEW_BRIEF.md"), ("docs", "THREAT_MODEL.md"),
        ("leakbench", "README.md"), ("docs", "site", "index.html"),
        ("docs", "site", "how-it-works.html"), ("docs", "site", "what-it-does-not-protect.html"),
        ("docs", "site", "compare.html"), ("docs", "site", "add-your-first-key.html"),
        ("stuntkey", "web", "index.html"))


def read(*parts):
    with open(os.path.join(REPO, *parts), encoding="utf-8") as f:
        text = f.read()
    return re.sub(r"data:image/[^)\"']*", "", text)       # (inline pictures are not words)


def flat(*parts):
    return " ".join(read(*parts).split())


def run(argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), \
            mock.patch.dict(os.environ, {"NO_COLOR": "1"}):
        code = cli.main(argv)
    return code, out.getvalue(), err.getvalue()


class TheSelftestNumber(unittest.TestCase):
    def test_it_is_counted_not_typed(self):
        n = selftest.attack_count()
        self.assertGreater(n, 0)
        self.assertEqual(n, len(selftest.run_all()))
        self.assertEqual(selftest.UNIT, "built-in attack tests")
        self.assertEqual(selftest.summary_line(n, n), f"{n} of {n} built-in attack tests passed")

    def test_selftest_says_what_it_counts(self):
        n = selftest.attack_count()
        code, out, _ = run(["selftest"])
        self.assertEqual(code, 0)
        self.assertIn(f"\nselftest: {n} of {n} built-in attack tests passed.\n", out)
        self.assertNotRegex(out, r"\d+ of \d+ attacks stopped")
        totals = [int(b) for _a, b in re.findall(r"(\d+) of (\d+) stopped", out)]
        self.assertEqual(sum(totals), n)             # the groups add up to the one number

    def test_doctor_says_the_same_number_in_the_same_words(self):
        n = selftest.attack_count()
        said = []
        with mock.patch.object(selftest, "_cache_path", lambda: None), \
                contextlib.redirect_stderr(io.StringIO()) as err:
            res = gitscan.doctor()
        row = next(c for c in res["checks"] if c["check"] == "self-attack test")
        self.assertTrue(row["detail"].startswith(f"{n} of {n} built-in attack tests passed"),
                        row["detail"])
        said = err.getvalue()
        self.assertIn(f"Running {n} built-in attack tests...", said)
        self.assertRegex(said, rf"{n} built-in attack tests took \d+\.\d s\.")

    def test_selftest_json_names_the_unit(self):
        import json
        _code, out, _ = run(["selftest", "--json"])
        doc = json.loads(out)
        self.assertEqual(doc["counts"], "built-in attack tests")
        self.assertEqual(doc["total"], selftest.attack_count())

    def test_the_docs_number_is_the_real_one(self):
        n = selftest.attack_count()
        sec = flat("SECURITY.md")
        quoted = re.findall(r"(\d+) of (\d+) built-in attack tests", sec)
        self.assertEqual(quoted, [(str(n), str(n))],
                         "SECURITY.md quotes the selftest count: keep it equal to the code")
        for doc in DOCS:
            for a, b in re.findall(r"(\d+) of (\d+) built-in attack tests", flat(*doc)):
                self.assertEqual((int(a), int(b)), (n, n), doc)


class TheLeakbenchNumber(unittest.TestCase):
    def setUp(self):
        try:
            from leakbench import loader, report  # noqa: F401
        except ImportError:
            self.skipTest("leakbench is not importable (it is not in the wheel)")

    def core(self):
        from leakbench import loader
        return len(loader.load())

    def test_the_report_says_leak_probes(self):
        from leakbench import report
        from leakbench.runner import Result
        self.assertEqual(report.UNIT, "leak probes")
        fields = Result.__dataclass_fields__ if hasattr(Result, "__dataclass_fields__") else {}
        rows = []
        for i, status in enumerate(("blocked", "masked", "leaked")):
            kw = {name: "" for name in fields}
            kw.update(probe_id=f"p{i}", category="c", status=status)
            rows.append(Result(**kw))
        line = report.lines_two(rows, [])[0]
        self.assertEqual(line, "Protection: 2 of 3 leak probes stopped (blocked 1, masked 1), "
                               "leaked 1, n/a 0")
        self.assertIn("1 of 3 leak probes leaked a key", report.to_table(rows, "x"))
        self.assertNotIn("attacks", report.to_table(rows, "x"))

    def test_every_doc_gives_the_real_core_count(self):
        n = self.core()
        self.assertEqual(n, 64)
        seen = 0
        for doc in DOCS:
            text = flat(*doc)
            for found in re.findall(r"\b(\d+) (?:core )?leak probes\b", text):
                if int(found) == 22:                 # the extended set, named as such
                    continue
                self.assertEqual(int(found), n, doc)
                seen += 1
        self.assertGreaterEqual(seen, 6)

    def test_the_extended_count_is_real_too(self):
        from leakbench import loader
        extra = len(loader.load(extended=True)) - self.core()
        self.assertIn(f"`--extended` adds {extra} probes", flat("leakbench", "README.md"))


class OneWordPerCount(unittest.TestCase):
    OLD = (r"\b\d+ (?:simulated |benchmark |attack )?attacks\b", r"\battack probes\b",
           r"\bbenchmark attacks\b", r"attacks stopped", r"\b\d+ ways an")

    def test_no_doc_uses_the_old_words_for_a_count(self):
        for doc in DOCS:
            text = flat(*doc)
            for pattern in self.OLD:
                self.assertIsNone(re.search(pattern, text), (doc, pattern))

    def test_the_docs_say_the_two_counts_are_different(self):
        for doc in (("README.md",), ("SECURITY.md",), ("docs", "guide.md"), ("leakbench", "README.md"),
                    ("docs", "SECURITY_REVIEW_BRIEF.md")):
            text = flat(*doc)
            self.assertIn("built-in attack tests", text, doc)
            self.assertIn("leak probes", text, doc)

    def test_the_program_does_not_type_the_number(self):
        for name in ("selftest.py", "gitscan.py", "views.py", "extras.py", "fixcmd.py"):
            with open(os.path.join(REPO, "stuntkey", name), encoding="utf-8") as f:
                code = f.read()
            self.assertIsNone(re.search(r"\b\d\d+ (?:of \d+ )?(?:built-in )?attack", code), name)


class SecurityAndTheBriefAgree(unittest.TestCase):
    WINDOWS = "56 blocked, 6 masked, 2 leaked"
    LINUX = "59 blocked, 3 masked, 2 leaked"

    def test_the_same_hook_scores_in_both(self):
        sec, brief = flat("SECURITY.md"), flat("docs", "SECURITY_REVIEW_BRIEF.md")
        for text, name in ((sec, "SECURITY.md"), (brief, "the brief")):
            self.assertIn(self.WINDOWS, text, name)
            self.assertIn(self.LINUX, text, name)
            self.assertNotIn("55 blocked, 7 masked", text, name)
            # every score says which machine and which day
            for score, host in ((self.WINDOWS, "Windows host"), (self.LINUX, "Linux host")):
                before = text[:text.index(score)][-120:]
                self.assertIn(host, before, (name, score))
                self.assertRegex(before, r"2026-\d\d-\d\d", (name, score))

    def test_every_quoted_score_adds_up_to_the_probe_count(self):
        for doc in (("SECURITY.md",), ("docs", "SECURITY_REVIEW_BRIEF.md"), ("README.md",),
                    ("leakbench", "README.md")):
            for b, m, l, na in re.findall(
                    r"(\d+) blocked, (\d+) masked, (\d+) leaked(?:, (\d+) n/a)?", flat(*doc)):
                self.assertEqual(int(b) + int(m) + int(l) + int(na or 0), 64, (doc, b, m, l, na))
        for b, m, l, na, total in re.findall(
                r"\|\s*\*{0,2}(\d+)\*{0,2}\s*\|\s*\*{0,2}(\d+)\*{0,2}\s*\|\s*\*{0,2}(\d+)\*{0,2}\s*\|"
                r"\s*(\d+)\s*\|\s*(\d+)\s*\|", read("README.md")):
            self.assertEqual(int(b) + int(m) + int(l) + int(na), int(total))

    def test_the_readme_table_says_which_machine(self):
        text = flat("README.md")
        self.assertIn("(Windows host. Measured 2026-11-15, reproduced 2026-11-27", text)
        self.assertIn("On a Linux host (2026-12-04", text)
        self.assertIn("62 of the 64 leak probes on both hosts", text)

    def test_the_hook_stops_sixty_two_here_too(self):
        try:
            from leakbench import harness, report
        except ImportError:
            self.skipTest("leakbench is not importable")
        s = report.summary(harness.run("stuntkey-hook"))
        if s["n/a"]:
            self.skipTest("a probe could not run on this machine")
        self.assertEqual(s["leaked"], 2)
        self.assertEqual(s["blocked"] + s["masked"], 62)


class WhichAgentsGetTheHook(unittest.TestCase):
    STALE = ("have no hook, so none", "Other AI apps have no hook", "have no such hook",
             "no hook exists", "The hook is Claude Code only", "Claude Code only**",
             "(Claude Code only)", "works with Claude Code only", "Other AI apps have no safety check",
             "Cursor, Codex, Gemini and Claude Desktop")

    def test_the_stale_sentences_are_gone(self):
        from stuntkey import agentsetup, fixcmd
        texts = {doc: flat(*doc) for doc in DOCS}
        texts["setup-agent"] = " ".join(agentsetup.HONEST.split())
        texts["limits"] = " ".join(fixcmd.render_limits().split())
        for name, text in texts.items():
            for words in self.STALE:
                self.assertNotIn(words, text, (name, words))

    def test_the_docs_match_the_adapters(self):
        self.assertEqual(adapters.AGENTS, ("claude", "codex", "cursor", "gemini", "copilot"))
        self.assertEqual(adapters.EXPERIMENTAL, ("cursor", "copilot"))
        for doc in (("README.md",), ("SECURITY.md",), ("docs", "THREAT_MODEL.md"), ("docs", "guide.md")):
            text = flat(*doc)
            for agent in adapters.AGENTS:
                if agent != "claude":
                    self.assertIn(agent.capitalize(), text, (doc, agent))
            self.assertRegex(text, r"Cursor and Copilot[^.]*experimental", doc)
            self.assertRegex(text, r"Claude Desktop(?: and|,) VS Code[^.]*(no hook|\*\*no hook\*\*)", doc)
            self.assertIn("--agent codex", text, doc)
            self.assertIn("(MCP)", text, doc) if doc != ("docs", "guide.md") else None

    def test_the_numbers_are_claude_code_shape_only(self):
        for doc in (("README.md",), ("SECURITY.md",), ("docs", "THREAT_MODEL.md")):
            self.assertIn("Claude Code's tool-call shape only", flat(*doc), doc)

    def test_hook_install_help_offers_the_same_agents(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), self.assertRaises(SystemExit):
            cli.main(["hook", "install", "--help"])
        text = " ".join(out.getvalue().split())
        self.assertIn("{" + ",".join(adapters.AGENTS) + "}", text)
        self.assertIn("(cursor, copilot)", text)

    def test_the_experimental_ones_need_the_flag(self):
        said = io.StringIO()
        with contextlib.redirect_stdout(said), contextlib.redirect_stderr(said):
            code = adapters.install("cursor", "user", True, False)
        self.assertNotEqual(code, 0)
        self.assertIn("--experimental", said.getvalue())

    def test_limits_names_the_adapters_in_plain_words(self):
        from stuntkey import fixcmd
        text = " ".join(fixcmd.render_limits().split())
        self.assertIn("The safety check is built for Claude Code.", text)
        self.assertIn("Codex and Gemini", text)
        self.assertIn("experimental", text)
        page = flat("docs", "site", "what-it-does-not-protect.html")
        self.assertIn("The safety check is built for Claude Code.", page)

    def test_no_promises(self):
        for doc in (("README.md",), ("SECURITY.md",)):
            low = flat(*doc).lower()
            for word in ("unhackable", "bulletproof", "100% secure", "guaranteed"):
                self.assertNotIn(word, low, (doc, word))


if __name__ == "__main__":
    unittest.main()
