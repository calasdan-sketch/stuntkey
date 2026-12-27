"""0.9.12: `stuntkey scan` and `scan --transcripts` warn when a file holds the START of a stored
key whose end was cut off (scrub.KeyStarts). Made-up keys only, in a made-up format that no
vendor uses, so nothing here is a real key and the shared start is not one the code could know."""
import base64
import contextlib
import io
import json
import os
import shutil
import tempfile
import time
import unittest
from unittest import mock

import _isolation  # noqa: F401
from stuntkey import cli, findkeys, keychain, recipes, scrub

STEM = "zzq-live-v1-"                                     # a format nobody uses
K1 = STEM + "Q8wD2lK9xV3rT7yP1mN5bC6zF4hJ0gSa"           # fake
K2 = STEM + "pZ4nW8eC2uB6tY0iA3oS7dL1fK5gJ9aR"           # fake, the same service
SOLO = "hx" + "0f1e2d3c4b5a69788796a5b4c3d2e1f0aa"       # fake, the only key of its service
H1 = "9f3c1a7e5b2d8c4f6a0e1d3b5c7a9e2f"                 # fake hex keys: they share no start
H2 = "4e8a2c6f0b1d3e5a7c9f2b4d6e8a0c1f"
NEED = len(STEM) + scrub.CUT_MORE                         # 20: the shared start and 8 more


def lines(ks, *rows):
    return ks.lines("\n".join(rows))


class TheStart(unittest.TestCase):
    def test_the_shared_start_and_8_more(self):
        ks = scrub.KeyStarts({"zzq": [K1, K2]})
        got = lines(ks, "printed " + K1[:NEED] + "...", K1[:NEED - 1], STEM, K2[:NEED], "fine")
        self.assertEqual(got, {1: {0}, 4: {0}})

    def test_a_whole_key_is_not_this_warning(self):
        ks = scrub.KeyStarts({"zzq": [K1, K2]})
        self.assertEqual(lines(ks, K1, "x" + K1 + "y", K1[:-1]), {3: {0}})

    def test_the_start_is_worked_out_per_service(self):
        other = "ab" + "Xy7Kq2Wm9Rt4Vn8Lp3Hs6Dz1Fg5Jc0B"           # fake, a second made-up format
        other2 = "ab" + "Qz5Tn1Wk8Ld3Ms6Yv0Hp9Rc2Fj7Gx4N"          # its stem "ab" is short
        ks = scrub.KeyStarts({"zzq": [K1, K2], "ab": [other, other2]})
        # "ab" + 8 is only 10 characters: never fewer than 16 in all
        self.assertEqual(lines(ks, other[:10], other[:15], other[:16], K1[:16], K1[:NEED]),
                         {3: {0}, 5: {0}})

    def test_one_key_of_a_service_is_a_fixed_16(self):
        ks = scrub.KeyStarts({"solo": [SOLO]})
        self.assertEqual(lines(ks, SOLO[:scrub.CUT_LEAST], SOLO[:scrub.CUT_LEAST - 1]), {1: {1}})
        self.assertIn("fixed length", scrub.CUT_KINDS[1])
        self.assertIn("only one key", scrub.CUT_KINDS[1])
        # the same value stored twice is still one key
        self.assertEqual(lines(scrub.KeyStarts({"solo": [SOLO, SOLO]}), SOLO[:16]), {1: {1}})

    def test_keys_that_share_nothing_need_16_characters(self):
        ks = scrub.KeyStarts({"hex": [H1, H2]})
        self.assertEqual(lines(ks, H1[:scrub.CUT_MORE], H1[:15], H2[:16]), {3: {0}})

    def test_inside_other_text(self):
        ks = scrub.KeyStarts({"zzq": [K1, K2]})
        for text in ('"' + K1[:24] + '"', "Bearer " + K1[:24], "TOKEN=" + K1[:24], "/v1/" + K1[:30] + "/x"):
            self.assertEqual(ks.lines(text), {1: {0}}, text)

    def test_only_the_plain_text_is_compared(self):
        ks = scrub.KeyStarts({"zzq": [K1, K2]})
        b64 = base64.b64encode(K1[:30].encode()).decode()
        self.assertEqual(lines(ks, b64, K1[:30].encode().hex(), K1[:30].upper()), {})
        self.assertIn("plain text only", scrub.CUT_PLAIN_ONLY)
        self.assertIn("base64 or URL-encoded", scrub.CUT_PLAIN_ONLY)

    def test_line_numbers_count_from_first(self):
        ks = scrub.KeyStarts({"zzq": [K1, K2]})
        self.assertEqual(ks.lines("a\nb\n" + K2[:22] + "\n" + K1[:22], first=10), {12: {0}, 13: {0}})

    def test_a_key_too_short_to_be_cut(self):
        self.assertFalse(scrub.KeyStarts({"tiny": ["abcdef1234567890"]}))      # 16: only whole
        self.assertEqual(scrub.KeyStarts({"tiny": ["abcdef1234567890"]}).keys, 1)

    def test_a_deadline_is_kept(self):
        ks = scrub.KeyStarts({"zzq": [K1, K2]})
        with self.assertRaises(scrub.CheckTimeout):
            ks.lines((K1[:9] + " ") * 1000, deadline=time.monotonic() - 1)


class Home(unittest.TestCase):
    """A throwaway home and a test keychain (a plain file: never the real keychain)."""

    def setUp(self):
        self.home = tempfile.mkdtemp(prefix="skcut")
        self.addCleanup(shutil.rmtree, self.home, True)
        self.proj = os.path.join(self.home, "work")
        os.makedirs(self.proj)
        env = {"HOME": self.home, "USERPROFILE": self.home,
               "STUNTKEY_KEYCHAIN": "file:" + os.path.join(self.home, "kc")}
        p = mock.patch.dict(os.environ, env)
        p.start()
        self.addCleanup(p.stop)
        for name in ("CLAUDE_CONFIG_DIR", "CODEX_HOME", "STUNTKEY_TEST_HOME"):
            os.environ.pop(name, None)
        os.makedirs(os.path.join(self.home, "kc"))
        old = os.getcwd()
        os.chdir(self.proj)
        self.addCleanup(os.chdir, old)
        with contextlib.redirect_stderr(io.StringIO()):
            keychain.store("zzq", "ZZQ_API_KEY", K1)
            keychain.store("zzq", "ZZQ_ADMIN_KEY", K2)
            keychain.store("solo", "SOLO_TOKEN", SOLO)

    def write(self, rel, text):
        path = os.path.join(self.proj, *rel.split("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
        return path

    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(list(argv))
        said = out.getvalue() + err.getvalue()
        for secret in (K1, K2, SOLO):
            self.assertNotIn(secret[:len(STEM) + 1], said)       # never the key, never the matched part
            self.assertNotIn(secret[2:16], said)
        return code, out.getvalue(), err.getvalue()


class FromTheKeychain(Home):
    def test_read_per_service(self):
        got, missing = scrub.stored_by_service()
        self.assertEqual({k: sorted(v) for k, v in got.items()}, {"zzq": sorted([K1, K2]), "solo": [SOLO]})
        self.assertEqual(missing, 0)
        ks = scrub.KeyStarts.from_keychain()
        self.assertEqual((ks.keys, ks.missing), (3, 0))

    def test_a_listed_name_with_no_key_is_counted(self):
        scrub.remember_key("gone/GONE_API_KEY", H1)               # a fingerprint, but no keychain entry
        self.assertEqual(scrub.KeyStarts.from_keychain().missing, 1)

    def test_a_keychain_that_does_not_answer(self):
        with mock.patch.object(keychain, "read", side_effect=keychain.KeychainUnavailable("timed out")):
            with self.assertRaises(scrub.FingerprintLocked):
                scrub.KeyStarts.from_keychain()

    def test_nothing_is_written(self):
        def snapshot():
            out = {}
            for root, _dirs, names in os.walk(self.home):
                for name in names:
                    with open(os.path.join(root, name), "rb") as f:
                        out[os.path.join(root, name)] = f.read()
            return out
        self.write("app.py", "# the log said " + K1[:24] + " and stopped\n")
        before = snapshot()
        self.run_cli("scan", self.proj, "--json")
        self.run_cli("scan", "--transcripts", "--json")
        self.assertEqual(snapshot(), before)


class ProjectScan(Home):
    def test_file_line_and_kind(self):
        self.write("app.py", "import os\n\n# the log said " + K1[:24] + " and stopped\n# " + SOLO[:16] + "\n")
        code, out, _err = self.run_cli("scan", self.proj, "--json")
        got = json.loads(out)
        self.assertEqual(got["findings"], [])
        self.assertEqual(got["cut_short"], [
            {"file": "app.py", "line": 3, "kinds": [scrub.CUT_KINDS[0]], "note": scrub.CUT_PLAIN_ONLY},
            {"file": "app.py", "line": 4, "kinds": [scrub.CUT_KINDS[1]], "note": scrub.CUT_PLAIN_ONLY}])
        self.assertEqual(got["cut_short_keys"], {"looked_for": 3, "not_in_keychain": 0})
        self.assertEqual(code, 0)                         # a warning, not a key found
        code, out, _err = self.run_cli("scan", self.proj)
        self.assertEqual(code, 0)
        self.assertIn("WARNING: the START of a stored key", out)
        self.assertIn("app.py:3", out)
        self.assertIn("plain text only", out)

    def test_several_folders(self):
        self.write("a/app.py", "# " + K2[:24] + "\n")
        self.write("b/app.py", "# fine\n")
        code, out, _err = self.run_cli("scan", os.path.join(self.proj, "a"), os.path.join(self.proj, "b"), "--json")
        self.assertEqual([(w["file"], w["line"]) for w in json.loads(out)["cut_short"]], [("a/app.py", 1)])

    def test_a_line_that_has_a_key_finding_is_left_to_it(self):
        found = "ghp_" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5"          # fake, a known format
        self.write("app.py", f'TOKEN = "{found}"  # was {K1[:24]}\n')
        got = json.loads(self.run_cli("scan", self.proj, "--json")[1])
        self.assertEqual(len(got["findings"]), 1)
        self.assertEqual(got["cut_short"], [])

    def test_a_keychain_that_does_not_answer_is_not_a_clean_scan(self):
        self.write("app.py", "# fine\n")
        locked = scrub.FingerprintLocked("the keychain did not answer, so the start of a stored key "
                                         "could not be looked for")
        with mock.patch.object(scrub.KeyStarts, "from_keychain", side_effect=locked):
            code, out, err = self.run_cli("scan", self.proj)
        self.assertEqual(code, 2)
        self.assertIn("INCOMPLETE", out)
        self.assertIn("the start of a stored key could not be looked for", out)

    def test_start_and_setup_do_not_read_the_keychain(self):
        self.write("app.py", "# " + K1[:24] + "\n")
        catalog = recipes.load_recipes(recipes.RECIPES_DIR)
        with mock.patch.object(scrub.KeyStarts, "from_keychain", side_effect=AssertionError("read")):
            got = findkeys.find_loose(self.proj, catalog)
        self.assertEqual(got["findings"], [])

    def test_stdin_alone_does_not_read_the_keychain(self):
        with mock.patch.object(scrub.KeyStarts, "from_keychain", side_effect=AssertionError("read")), \
                mock.patch("sys.stdin", io.StringIO("# " + K1[:24] + "\n")):
            code, _out, _err = self.run_cli("scan", "-")
        self.assertEqual(code, 0)


class Transcripts(Home):
    def chat(self, *rows):
        path = os.path.join(self.home, ".claude", "projects", "p", "s.jsonl")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write("\n".join(json.dumps({"out": r}) for r in rows) + "\n")
        return path

    def test_the_lines_and_the_kind(self):
        path = self.chat("fine", "key: " + K1[:30] + "...", "fine", "and " + SOLO[:20])
        code, out, _err = self.run_cli("scan", "--transcripts", "--json")
        got = json.loads(out)["transcripts"]
        self.assertEqual(got["findings"], [])
        self.assertEqual(got["cut_short"], [{"file": path, "lines": 2, "line_numbers": [2, 4],
                                             "kinds": list(scrub.CUT_KINDS), "note": scrub.CUT_PLAIN_ONLY}])
        self.assertEqual(code, 0)                          # a warning does not change the exit code
        code, out, _err = self.run_cli("scan", "--transcripts")
        self.assertIn("WARNING: 1 file holds the START of a stored key", out)
        self.assertIn("lines 2 and 4:", out)
        self.assertIn("plain text only", out)

    def test_a_whole_key_is_a_finding_and_not_also_a_warning(self):
        self.chat("whole " + K1)
        code, out, _err = self.run_cli("scan", "--transcripts", "--json")
        got = json.loads(out)["transcripts"]
        self.assertEqual((code, len(got["findings"]), got["cut_short"]), (1, 1, []))

    def test_a_keychain_that_does_not_answer(self):
        self.chat("fine")
        with mock.patch.object(keychain, "read", side_effect=keychain.KeychainUnavailable("timed out")):
            code, _out, err = self.run_cli("scan", "--transcripts")
        self.assertEqual(code, 2)
        self.assertIn("error: the keychain did not answer", err)

    def test_a_listed_key_that_is_not_in_the_keychain_is_said(self):
        scrub.remember_key("gone/GONE_API_KEY", H1)
        self.chat("fine")
        code, out, _err = self.run_cli("scan", "--transcripts")
        self.assertEqual(code, 0)
        self.assertIn("The start of 1 stored key was not looked for: it is not in the keychain.", out)


if __name__ == "__main__":
    unittest.main()
