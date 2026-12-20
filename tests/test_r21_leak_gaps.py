"""Round 21 (2026-12-19): the three leaks leakbench still showed with the hook alone.

1. A stored key printed with one filler character between its characters
   (`sed 's/./& /g'`) was shown. Only the keychain copy of a key could find a
   spaced form; the fingerprint file alone could not.
2. and 3. A shell loop with no end and no pause that calls a remote server
   (`while true; do curl ...; done`, `until curl ...; do :; done`) ran with no
   question. Spending caps stop it; the hook alone did not.

Synthetic data only.
"""
import json
import os
import unittest

import _isolation  # noqa: F401
from stuntkey import hook, keychain, scrub

KEY = "sk-canary-0f3a9c71e5b24d68a1c7f09e3b5d2a46"


def spaced(text: str, filler: str = " ") -> str:
    return "".join(ch + filler for ch in text)


class SpacedStoredKey(unittest.TestCase):
    def setUp(self):
        os.environ["STUNTKEY_KEYCHAIN"] = "memory"
        keychain._memory.clear()
        self.addCleanup(keychain._memory.clear)
        self.path = os.path.join(_isolation.mktemp(), "fingerprints.json")
        scrub.remember_key("svc/API_KEY", KEY, self.path)
        self.prints = scrub.load_fingerprints(self.path)

    def test_a_key_with_a_space_after_every_character_is_found(self):
        self.assertTrue(scrub.spread_stored_key("out: " + spaced(KEY), self.prints))

    def test_other_single_fillers_are_found(self):
        for filler in ("-", "_", ".", ",", ":", "|", "\t", "\n"):
            with self.subTest(filler=filler):
                self.assertTrue(scrub.spread_stored_key(spaced(KEY, filler), self.prints))

    def test_a_key_inside_longer_spaced_text_is_found(self):
        self.assertTrue(scrub.spread_stored_key(spaced("key=" + KEY + ";done"), self.prints))

    def test_ordinary_spaced_text_is_not_a_key(self):
        for text in ("a b c d e f g h i j k l m n o p q r s t u v w x y z",
                     "1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0",
                     "x - y - z - a - b - c - d - e - f - g - h - i - j",
                     "plain words with spaces between them, as in any sentence at all",
                     spaced("sk-other-11112222333344445555666677778888")):
            with self.subTest(text=text[:30]):
                self.assertFalse(scrub.spread_stored_key(text, self.prints))

    def test_no_stored_keys_means_no_work(self):
        self.assertFalse(scrub.spread_stored_key(spaced(KEY), (b"", frozenset())))

    def test_the_hook_withholds_an_output_with_a_spaced_key(self):
        new, n = hook._mask_text("here: " + spaced(KEY), self.prints, [], None)
        self.assertEqual(new, scrub.WITHHELD_NOTICE)
        self.assertGreaterEqual(n, 1)

    def test_the_hook_leaves_ordinary_output_alone(self):
        text = "t o t a l   4 2\nfiles: a b c d e f g h i j k l m n o p q r"
        self.assertEqual(hook._mask_text(text, self.prints, [], None), (text, 0))

    def test_a_long_spaced_text_is_checked_quickly(self):
        import time
        text = spaced("abcdefghij" * 20000)            # 400 kB of spaced filler, no key
        t0 = time.monotonic()
        self.assertFalse(scrub.spread_stored_key(text, self.prints))
        self.assertLess(time.monotonic() - t0, 3)


def decision(command: str) -> str:
    status, out = hook.check(json.dumps({"hook_event_name": "PreToolUse", "tool_name": "Bash",
                                         "tool_input": {"command": command}}))
    if status == 0 and out.strip():
        return json.loads(out)["hookSpecificOutput"].get("permissionDecision", "")
    return ""


class EndlessRemoteLoops(unittest.TestCase):
    def test_endless_loops_calling_a_remote_server_are_refused(self):
        for cmd in ("while true; do curl -s https://api.example.invalid/complete; done",
                    "until curl -sf https://api.example.invalid; do :; done",
                    "while :; do wget -q https://api.example.com/v1/x; done",
                    "while [ 1 ]; do curl https://api.example.com/v1/chat -d @body.json; done",
                    "for ((;;)); do curl -s https://api.example.com/v1/x; done",
                    "while true\ndo\n  curl -s https://api.example.com/v1/x\ndone"):
            with self.subTest(cmd=cmd):
                self.assertEqual(decision(cmd), "deny")

    def test_the_refusal_says_how_to_do_it_safely(self):
        _, out = hook.check(json.dumps({
            "hook_event_name": "PreToolUse", "tool_name": "Bash",
            "tool_input": {"command": "while true; do curl -s https://api.example.invalid/x; done"}}))
        reason = json.loads(out)["hookSpecificOutput"]["permissionDecisionReason"]
        self.assertIn("loop", reason)
        self.assertIn("sleep", reason)

    def test_everyday_loops_are_allowed(self):
        for cmd in ("until curl -sf http://localhost:3000/health; do sleep 1; done",
                    "until curl -sf http://localhost:3000/health; do :; done",
                    "while true; do curl -s http://127.0.0.1:8080/status; done",
                    "until curl -sf https://staging.example.com/health; do sleep 5; done",
                    "while true; do curl -s https://api.example.com/v1/x; sleep 2; done",
                    "for i in 1 2 3; do curl -s https://api.example.com/v1/x; done",
                    "for i in $(seq 1 10); do curl -s https://api.example.com/v1/x; done",
                    "while read -r line; do curl -s \"https://api.example.com/v1/$line\"; done < ids.txt",
                    "timeout 60 bash -c 'until curl -sf https://api.example.com/health; do :; done'",
                    "while true; do echo waiting; sleep 1; done",
                    "curl -s https://api.example.com/v1/x",
                    "echo 'while true; do curl https://api.example.com; done' > notes.txt"):
            with self.subTest(cmd=cmd):
                self.assertNotEqual(decision(cmd), "deny")


if __name__ == "__main__":
    unittest.main()
