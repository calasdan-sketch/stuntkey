"""0.9.12: `stuntkey scan` and `scan --transcripts` warn when a file holds the START of a stored
key whose end was cut off (scrub.KeyStarts). Made-up keys only, in a made-up format that no
vendor uses, so nothing here is a real key and the shared start is not one the code could know."""
import base64
import contextlib
import io
import json
import os
import random
import shutil
import string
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


def at(ks, *rows):
    """The numbers of the lines that are warned about."""
    return set(ks.lines("\n".join(rows)))


def labels(ks, text):
    """The words of each warned line."""
    return {n: scrub.cut_labels(hits) for n, hits in ks.lines(text).items()}


class TheStart(unittest.TestCase):
    def test_the_shared_start_and_8_more(self):
        ks = scrub.KeyStarts({"zzq": [K1, K2]})
        self.assertEqual(at(ks, "printed " + K1[:NEED] + "...", K1[:NEED - 1], STEM, K2[:NEED], "fine"), {1, 4})

    def test_a_whole_key_is_not_this_warning(self):
        ks = scrub.KeyStarts({"zzq": [K1, K2]})
        self.assertEqual(at(ks, K1, "x" + K1 + "y", K1[:-1]), {3})

    def test_the_start_is_worked_out_across_all_stored_keys(self):
        other = "ab" + "Xy7Kq2Wm9Rt4Vn8Lp3Hs6Dz1Fg5Jc0B"           # fake, a second made-up format
        other2 = "ab" + "Qz5Tn1Wk8Ld3Ms6Yv0Hp9Rc2Fj7Gx4N"          # its shared start "ab" is short
        ks = scrub.KeyStarts({"zzq": [K1, K2], "ab": [other, other2]})
        # "ab" + 8 is only 10 characters: never fewer than 16 in all
        self.assertEqual(at(ks, other[:10], other[:15], other[:16], K1[:16], K1[:NEED]), {3, 5})
        # the same format kept under two services still shares its start
        ks = scrub.KeyStarts({"zzq-a": [K1], "zzq-b": [K2]})
        self.assertEqual(at(ks, K1[:16], K1[:NEED - 1], K1[:NEED]), {3})

    def test_one_key_is_its_first_16(self):
        ks = scrub.KeyStarts({"solo": [SOLO]})
        self.assertEqual(at(ks, SOLO[:scrub.CUT_LEAST], SOLO[:scrub.CUT_LEAST - 1]), {1})
        self.assertEqual(labels(ks, SOLO[:16]), {1: ["the first 16 of the 36 characters of your stored solo key"]})
        # the same value stored twice is still one key
        self.assertEqual(at(scrub.KeyStarts({"solo": [SOLO, SOLO]}), SOLO[:16]), {1})

    def test_keys_that_share_nothing_need_16_characters(self):
        ks = scrub.KeyStarts({"hex": [H1, H2]})
        self.assertEqual(at(ks, H1[:scrub.CUT_MORE], H1[:15], H2[:16]), {3})

    def test_inside_other_text(self):
        ks = scrub.KeyStarts({"zzq": [K1, K2]})
        for text in ('"' + K1[:24] + '"', "Bearer " + K1[:24], "TOKEN=" + K1[:24], "/v1/" + K1[:30] + "/x",
                     K1[:24] + "\u2026", "(" + K1[:24] + ")"):
            self.assertEqual(at(ks, text), {1}, text)

    def test_a_copy_must_stop_where_the_key_stops(self):
        # another key that starts the same way goes on with more key characters
        ks = scrub.KeyStarts({"zzq": [K1, K2]})
        self.assertEqual(at(ks, K1[:NEED + 4] + "Zq9wE", K1[:NEED + 4] + "-x"), set())
        # (the key's own characters are letters, digits and what is in it: "-" here, not "_")
        self.assertEqual(at(ks, K1[:NEED + 4] + "...", K1[:NEED + 4] + " and", K1[:NEED + 4] + ".", K1[:NEED + 4],
                            K1[:NEED + 4] + "_y"), {1, 2, 3, 4, 5})

    def test_the_words_say_how_much_was_seen(self):
        ks = scrub.KeyStarts({"zzq": [K1, K2]})
        self.assertEqual(labels(ks, "a " + K1[:30] + "... and " + K1[:22] + "..."),
                         {1: ["the first 30 of the 44 characters of your stored zzq key; "
                              "the first 12 are the same as in another key you stored"]})
        self.assertEqual(labels(ks, K2[:21] + "..."),
                         {1: ["the first 21 of the 44 characters of your stored zzq key; "
                              "the first 12 are the same as in another key you stored"]})

    def test_only_the_plain_text_is_compared(self):
        ks = scrub.KeyStarts({"zzq": [K1, K2]})
        b64 = base64.b64encode(K1[:30].encode()).decode()
        self.assertEqual(at(ks, b64, K1[:30].encode().hex(), K1[:30].upper()), set())
        self.assertIn("plain text only", scrub.CUT_PLAIN_ONLY)
        self.assertIn("base64 or URL-encoded", scrub.CUT_PLAIN_ONLY)

    def test_line_numbers_count_from_first(self):
        ks = scrub.KeyStarts({"zzq": [K1, K2]})
        self.assertEqual(set(ks.lines("a\nb\n" + K2[:22] + "\n" + K1[:22], first=10)), {12, 13})

    def test_a_key_too_short_to_be_cut(self):
        self.assertFalse(scrub.KeyStarts({"tiny": ["abcdef1234567890"]}))      # 16: only whole
        self.assertEqual(scrub.KeyStarts({"tiny": ["abcdef1234567890"]}).keys, 1)

    def test_a_deadline_is_kept(self):
        ks = scrub.KeyStarts({"zzq": [K1, K2]})
        with self.assertRaises(scrub.CheckTimeout):
            ks.lines((K1[:9] + " ") * 1000, deadline=time.monotonic() - 1)


B64URL = string.ascii_letters + string.digits + "-_"
ALNUM = string.ascii_letters + string.digits


class MixedFormats(unittest.TestCase):
    """The review's cases (2026-12-26): two key formats in one service, and JWTs. Each must stay
    quiet; a real cut-off copy of your own key must still be warned about. Every key here is made
    up as the test runs, from random characters in the shape of a real format."""

    def setUp(self):
        rng = random.Random(1226)
        self.rand = lambda n, chars=B64URL: "".join(rng.choice(chars) for _ in range(n))

    def b64(self, data: dict) -> str:
        return base64.urlsafe_b64encode(json.dumps(data, separators=(",", ":")).encode()).decode().rstrip("=")

    def jwt(self, claims: dict) -> str:
        return self.b64({"alg": "HS256", "typ": "JWT"}) + "." + self.b64(claims) + "." + self.rand(43)

    def test_a_the_admin_api_hint_of_your_own_key(self):
        api = "sk-ant-" + "api03-" + self.rand(93) + "AA"
        admin = "sk-ant-" + "admin01-" + self.rand(93) + "AA"
        ks = scrub.KeyStarts({"anthropic": [api, admin]})
        hint = api[:16] + "..." + api[-4:]                # what the Admin API shows of a key
        for text in ("partial_key_hint: " + hint, json.dumps({"partial_key_hint": hint}), hint):
            self.assertEqual(at(ks, text), set(), text)
        fixed = scrub.format_part(api)[0]
        self.assertGreaterEqual(fixed, len("sk-ant-api03-"))
        self.assertEqual(labels(ks, "key=" + api[:fixed + 12] + "..."),
                         {1: [f"the first {fixed + 12} of the 108 characters of your stored anthropic key; "
                              f"up to the first {fixed} may be text that every key of its kind starts with"]})

    def test_the_words_never_claim_more_than_is_known(self):
        alphabet = B64URL
        taken = 0
        for _ in range(2000):
            api = "sk-ant-" + "api03-" + self.rand(93, alphabet) + "AA"
            fixed, jwt = scrub.format_part(api)
            self.assertFalse(jwt)
            start = api[:fixed]
            # the shape part is made of short lowercase words only, each with - or _ after it
            self.assertRegex(start, r"\A(?:[a-z0-9]{1,7}[-_])*\Z")
            taken += fixed > len("sk-ant-api03-")
            ks = scrub.KeyStarts({"anthropic": [api]})
            for words in labels(ks, api[:fixed + 9] + "...").get(1, []):
                self.assertIn("up to the first", words)          # a guess is said as one
        self.assertLess(taken / 2000, 0.10)                       # random characters taken in rarely
        # two keys of one format: what they share is a fact, and said as one
        a, b = "zzq-" + self.rand(40, ALNUM), "zzq-" + self.rand(40, ALNUM)
        self.assertIn("are the same as in another key you stored",
                      labels(scrub.KeyStarts({"x": [a, b]}), a[:20] + "...")[1][0])

    def test_b_someone_elses_fine_grained_token(self):
        classic = "ghp_" + self.rand(36, ALNUM)
        mine = "github_" + "pat_" + "11ABCDEFG0" + self.rand(12, ALNUM) + "_" + self.rand(59, ALNUM)
        theirs = "github_" + "pat_" + "11ABCDEFG0" + self.rand(12, ALNUM) + "_" + self.rand(59, ALNUM)
        ks = scrub.KeyStarts({"github": [classic, mine]})
        for text in ("token: " + theirs, '"' + theirs + '"', theirs[:30] + "...", "GH_TOKEN=" + theirs):
            self.assertEqual(at(ks, text), set(), text)
        self.assertEqual(at(ks, mine[:30] + "...", classic[:20] + "..."), {1, 2})

    def test_c_one_stored_jwt(self):
        mine = self.jwt({"sub": "1234567890", "name": "me", "iat": 1516239022})
        theirs = self.jwt({"sub": "42", "name": "someone", "iat": 1600000000})
        ks = scrub.KeyStarts({"supabase": [mine]})
        signature = mine.rindex(".") + 1
        for text in ("Authorization: Bearer " + theirs, theirs[:40] + "...", mine[:40] + "...",
                     mine[:signature] + "...", mine[:signature + 7] + "..."):
            self.assertEqual(at(ks, text), set(), text)
        self.assertEqual(labels(ks, mine[:signature + 8] + "..."),
                         {1: [f"the first {signature + 8} of the {len(mine)} characters of your stored supabase "
                              f"key; the first {signature} are its header and claims, which anyone can read"]})

    def test_d_two_services_with_a_jwt_each(self):
        mine = self.jwt({"sub": "1234567890", "iat": 1516239022})
        other = self.jwt({"sub": "abc", "role": "service", "iat": 1516239999})
        theirs = self.jwt({"sub": "42", "iat": 1600000000})
        ks = scrub.KeyStarts({"supabase": [mine], "auth0": [other]})
        for text in (theirs, "x=" + theirs + ";", theirs[:60] + "..."):
            self.assertEqual(at(ks, text), set(), text)
        self.assertEqual(at(ks, other[:other.rindex(".") + 10] + "..."), {1})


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
            {"file": "app.py", "line": 3, "kinds": ["the first 24 of the 44 characters of your stored zzq key; "
                                                     "the first 12 are the same as in another key you stored"],
             "note": scrub.CUT_PLAIN_ONLY},
            {"file": "app.py", "line": 4, "kinds": ["the first 16 of the 36 characters of your stored solo key"],
             "note": scrub.CUT_PLAIN_ONLY}])
        self.assertEqual(got["cut_short_keys"], {"looked_for": 3, "not_in_keychain": 0, "not_checked": "",
                                                 "not_finished": 0})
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

    def test_a_keychain_that_does_not_answer_leaves_out_the_warning_only(self):
        self.write("app.py", "# fine\n")
        with mock.patch.object(keychain, "read", side_effect=keychain.KeychainUnavailable("timed out")):
            code, out, _err = self.run_cli("scan", self.proj)
            self.assertEqual(code, 0)                     # still a clean, complete scan
            self.assertNotIn("INCOMPLETE", out)
            self.assertEqual(out.count("was not looked for: the keychain did not answer"), 1)
            code, out, _err = self.run_cli("scan", self.proj, "--json")
        got = json.loads(out)
        self.assertEqual((code, got["incomplete"]), (0, False))
        self.assertEqual(got["cut_short_keys"]["not_checked"], "the keychain did not answer")
        # and a key that is there is still found, with the exit code it always had
        found = "ghp_" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5"          # fake, a known format
        self.write("app.py", f'TOKEN = "{found}"\n')
        with mock.patch.object(keychain, "read", side_effect=keychain.KeychainUnavailable("timed out")):
            code, out, _err = self.run_cli("scan", self.proj)
        self.assertEqual(code, 1)

    def test_a_slow_check_leaves_the_file_scanned(self):
        self.write("app.py", "# the log said " + K1[:24] + " and stopped\n")
        with mock.patch.object(scrub.KeyStarts, "lines", side_effect=scrub.CheckTimeout()):
            code, out, _err = self.run_cli("scan", self.proj)
            self.assertEqual(code, 0)
            self.assertNotIn("scanning stopped", out)
            self.assertNotIn("INCOMPLETE", out)
            self.assertIn("not looked for all through 1 file (it ran out of time there): app.py.", out)
            code, out, _err = self.run_cli("scan", self.proj, "--json")
        got = json.loads(out)
        self.assertEqual((code, got["incomplete"], got["skipped"]), (0, False, []))
        self.assertEqual(got["cut_short_keys"]["not_finished"], 1)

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
                                             "kinds": ["the first 30 of the 44 characters of your stored zzq key; "
                                                       "the first 12 are the same as in another key you stored",
                                                       "the first 20 of the 36 characters of your stored solo key"],
                                             "note": scrub.CUT_PLAIN_ONLY}])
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

    def test_a_keychain_that_does_not_answer_leaves_out_the_warning_only(self):
        self.chat("fine", "key: " + K1[:30] + "...")
        with mock.patch.object(keychain, "read", side_effect=keychain.KeychainUnavailable("timed out")):
            code, out, err = self.run_cli("scan", "--transcripts")
            self.assertEqual((code, err), (0, ""))                  # the report, and the exit code it had
            self.assertIn("No key found in them.", out)
            self.assertNotIn("PARTIAL", out)
            self.assertEqual(out.count("was not looked for: the keychain did not answer."), 1)
            code, out, _err = self.run_cli("scan", "--transcripts", "--json")
        got = json.loads(out)["transcripts"]
        self.assertEqual((code, got["partial"], got["cut_short"]), (0, False, []))
        self.assertEqual(got["cut_short_keys"]["not_checked"], "the keychain did not answer")
        self.chat("whole " + K1)
        with mock.patch.object(keychain, "read", side_effect=keychain.KeychainUnavailable("timed out")):
            code, _out, _err = self.run_cli("scan", "--transcripts")
        self.assertEqual(code, 1)                                   # a key found is still a key found

    def test_a_listed_key_that_is_not_in_the_keychain_is_said(self):
        scrub.remember_key("gone/GONE_API_KEY", H1)
        self.chat("fine")
        code, out, _err = self.run_cli("scan", "--transcripts")
        self.assertEqual(code, 0)
        self.assertIn("The start of 1 stored key was not looked for: it is not in the keychain.", out)


if __name__ == "__main__":
    unittest.main()
