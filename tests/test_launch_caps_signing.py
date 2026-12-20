"""Launch round: the spending records (caps.json, usage, hourly, stop) are signed.

What is checked: an edit or a deletion made without the signing secret does not reset a
count, raise a cap or lift the stop; files written by 0.9.7 are adopted once, by a command
a person runs, never by the path an AI tool's call takes; two processes still count right.
Temp folders only; the secret lives in a key file beside the records (never the real
keychain)."""
import argparse
import contextlib
import io
import json
import os
import subprocess
import sys
import time
import unittest
from unittest import mock

import _isolation
from stuntkey import caps, recipetrust
from stuntkey.broker import BrokerError


def quiet(fn, *a, **k):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = fn(*a, **k)
    return code, out.getvalue()


def log_call(home, service, when=None):
    """One answered call in the activity log (the shape broker._log writes)."""
    with open(os.path.join(home, "audit.log"), "a", encoding="utf-8") as f:
        f.write(json.dumps({"service": service, "method": "POST", "host": "api.example.com",
                            "path": "/v1/x", "status": 200, "bytes": 2, "result": "ok",
                            "ms": 1, "ts": int(time.time() if when is None else when)}) + "\n")


def read(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def write(path, doc):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(doc, f)


def set_args(service, **limits):
    base = dict(caps_cmd="set", service=service, clear=False, calls_session=None,
                calls_hour=None, calls_day=None, tokens_day=None)
    base.update(limits)
    return argparse.Namespace(**base)


class _Home(unittest.TestCase):
    def setUp(self):
        self.home = _isolation.mktemp()

    def refused(self, service="openai"):
        with self.assertRaises(BrokerError) as cm:
            caps.begin(self.home, service, 0)
        self.assertEqual(cm.exception.code, 5)
        return str(cm.exception)


class NewInstallIsSigned(_Home):
    def test_the_first_call_on_an_empty_folder_writes_signed_records(self):
        caps.begin(self.home, "openai", 0)
        key = caps._key_info(self.home)[0]
        self.assertIsNotNone(key)
        path = caps.usage_path(self.home, "openai")
        self.assertTrue(caps._signed_ok(key, "usage", "openai", read(path)))
        self.assertTrue(caps._signed_ok(key, "hour", "openai", read(caps._hour_path(path))))
        self.assertEqual(caps._read_state(self.home, key)["stopped"], False)

    def test_a_record_cannot_be_moved_to_another_service(self):
        caps.begin(self.home, "openai", 0)
        for i in range(3):
            caps.begin(self.home, "groq", i)
        os.replace(caps.usage_path(self.home, "openai"), caps.usage_path(self.home, "groq"))
        self.assertIn("caps repair", self.refused("groq"))

    def test_the_signature_is_not_the_secret_and_is_not_printed(self):
        caps.begin(self.home, "openai", 0)
        key = caps._key_info(self.home)[0].hex()
        for root, _, files in os.walk(self.home):
            for name in files:
                if name.startswith("integrity-"):
                    continue
                with open(os.path.join(root, name), encoding="utf-8", errors="replace") as f:
                    self.assertNotIn(key, f.read(), name)


class AHiccupWhileTheSecretIsMadeDoesNotStopStuntkey(_Home):
    """The secret is saved first and the signed state second. If saving the secret
    "failed" after the secret was in fact kept (Windows: a scanner holds the new file
    for a moment), the next call found a secret with no signed state beside it, which
    reads as tampering: no calls until a person allows them again. Seen as 29 failed
    tests on a GitHub Windows runner, 2026-12-10."""

    def test_the_folder_still_works_on_the_next_call(self):
        real = caps._key_info
        hiccups = []

        def flaky(home, create=False):
            got = real(home, create=create)
            if create and not hiccups:
                hiccups.append(1)
                return None, "unavailable"      # kept, but reported as not saved
            return got
        with mock.patch.object(caps, "_key_info", flaky):
            caps.begin(self.home, "openai", 0)
        self.assertEqual(hiccups, [1])
        caps.begin(self.home, "openai", 1)       # used to raise: "treating itself as stopped"
        key = caps._key_info(self.home)[0]
        self.assertEqual(caps._read_state(self.home, key)["stopped"], False)

    def test_a_missing_state_beside_an_old_secret_is_still_refused(self):
        caps.begin(self.home, "openai", 0)
        os.remove(caps.state_path(self.home))    # what tampering looks like: not forgiven
        self.assertIn("signed note", self.refused())


class UsageTamper(_Home):
    def setUp(self):
        super().setUp()
        for i in range(3):
            caps.begin(self.home, "openai", i)
            log_call(self.home, "openai")
        self.path = caps.usage_path(self.home, "openai")

    def test_deleting_the_record_does_not_reset_the_count(self):
        os.remove(self.path)
        text = self.refused()
        self.assertIn("caps repair", text)
        self.assertIn("openai", text)
        self.refused()                                      # and it stays refused
        caps.begin(self.home, "groq", 0)                    # other keys are not touched

    def test_editing_the_count_is_refused(self):
        doc = read(self.path)
        doc["calls"] = 0
        write(self.path, doc)
        self.assertIn("caps repair", self.refused())

    def test_editing_the_day_does_not_start_a_new_day(self):
        doc = read(self.path)
        doc["day"] = "2001-01-01"
        write(self.path, doc)
        self.assertIn("caps repair", self.refused())

    def test_an_older_signed_record_put_back_is_refused(self):
        key = caps._key_info(self.home)[0]
        caps._put(self.path, {"day": "2001-01-01", "calls": 9, "tokens": 0}, key, "usage")
        self.assertIn("caps repair", self.refused())

    def test_stripping_the_signature_is_refused(self):
        doc = read(self.path)
        doc.pop(caps.MAC)
        write(self.path, doc)
        self.assertIn("caps repair", self.refused())

    def test_a_new_day_with_no_calls_in_the_log_starts_at_zero(self):
        key = caps._key_info(self.home)[0]
        os.remove(os.path.join(self.home, "audit.log"))
        caps._put(self.path, {"day": "2001-01-01", "calls": 9, "tokens": 5}, key, "usage")
        caps.begin(self.home, "openai", 0)
        self.assertEqual(caps.usage(self.home, "openai"), {"day": caps._today(), "calls": 1,
                                                           "tokens": 0})

    def test_yesterdays_log_lines_do_not_count_as_today(self):
        os.remove(os.path.join(self.home, "audit.log"))
        log_call(self.home, "openai", when=time.time() - 3 * 86400)
        os.remove(self.path)
        caps.begin(self.home, "openai", 0)

    def test_a_refused_call_in_the_log_is_not_a_call(self):
        os.remove(os.path.join(self.home, "audit.log"))
        with open(os.path.join(self.home, "audit.log"), "w", encoding="utf-8") as f:
            f.write(json.dumps({"service": "openai", "status": 0, "result": "refused",
                                "ts": int(time.time())}) + "\nnot json\n")
        os.remove(self.path)
        caps.begin(self.home, "openai", 0)

    def test_tokens_are_not_added_to_a_tampered_record(self):
        doc = read(self.path)
        doc["tokens"] = 0
        doc["calls"] = 1
        write(self.path, doc)
        caps.add_tokens(self.home, "openai", 50)
        self.assertEqual(read(self.path)["tokens"], 0)      # left as found, not re-signed
        self.assertIn("caps repair", self.refused())

    def test_a_deleted_hourly_record_does_not_clear_the_hourly_cap(self):
        quiet(caps.cmd_caps, set_args("openai", calls_hour=3), self.home, lambda q: True)
        os.remove(caps._hour_path(self.path))
        self.assertIn("3 calls this hour", self.refused())

    def test_an_edited_hourly_record_does_not_clear_the_hourly_cap(self):
        quiet(caps.cmd_caps, set_args("openai", calls_hour=3), self.home, lambda q: True)
        write(caps._hour_path(self.path), {"hour": caps._hour_now(), "calls": 0})
        self.assertIn("3 calls this hour", self.refused())

    def test_repair_asks_rebuilds_the_count_from_the_log_and_allows_calls(self):
        os.remove(self.path)
        log_call(self.home, "openai")                       # the log knows of 4
        asked = []
        code, out = quiet(caps.cmd_repair, self.home, lambda q: asked.append(q) or False)
        self.assertEqual(code, 5)
        self.assertIn("openai: 4 calls", asked[0])
        self.refused()                                      # "no" repairs nothing
        code, out = quiet(caps.cmd_repair, self.home, lambda q: True)
        self.assertEqual(code, 0, out)
        self.assertEqual(caps.usage(self.home, "openai")["calls"], 4)
        caps.begin(self.home, "openai", 0)
        self.assertEqual(caps.usage(self.home, "openai")["calls"], 5)

    def test_repair_never_lowers_a_count_the_record_still_holds(self):
        doc = read(self.path)
        doc["calls"] = 40
        write(self.path, doc)                               # higher than the log's 3
        quiet(caps.cmd_repair, self.home, lambda q: True)
        self.assertEqual(caps.usage(self.home, "openai")["calls"], 40)

    def test_repair_with_nothing_wrong_changes_nothing_and_does_not_ask(self):
        code, out = quiet(caps.cmd_repair, self.home,
                          lambda q: self.fail("asked with nothing to repair"))
        self.assertEqual(code, 0)
        self.assertIn("nothing to repair", out)

    def test_caps_show_says_what_needs_a_person(self):
        os.remove(self.path)
        code, out = quiet(caps.cmd_caps, argparse.Namespace(caps_cmd="show"), self.home, None)
        self.assertEqual(code, 0)
        self.assertIn("Needs a person", out)
        self.assertIn("caps repair", out)


class CapsFile(_Home):
    def test_caps_set_signs_the_file_and_the_cap_holds(self):
        code, _ = quiet(caps.cmd_caps, set_args("openai", calls_day=2), self.home, lambda q: True)
        self.assertEqual(code, 0)
        key = caps._key_info(self.home)[0]
        self.assertTrue(caps._signed_ok(key, "caps", "", read(caps.caps_path(self.home))))
        self.assertEqual(caps.load_caps(self.home), {"openai": {"calls_day": 2}})
        self.assertEqual(caps.effective_caps(self.home, "openai")["calls_day"], 2)

    def test_a_signed_cap_may_be_looser_than_the_standard_one(self):
        quiet(caps.cmd_caps, set_args("openai", calls_hour=9000), self.home, lambda q: True)
        self.assertEqual(caps.effective_caps(self.home, "openai")["calls_hour"], 9000)

    def test_an_edit_without_the_secret_cannot_raise_a_cap(self):
        quiet(caps.cmd_caps, set_args("openai", calls_day=2, tokens_day=10), self.home,
              lambda q: True)
        doc = read(caps.caps_path(self.home))
        doc["openai"] = {"calls_day": 10 ** 9, "calls_hour": 10 ** 9, "tokens_day": 10 ** 9}
        write(caps.caps_path(self.home), doc)
        eff = caps.effective_caps(self.home, "openai")
        self.assertEqual(eff["calls_day"], caps.DEFAULTS["calls_day"])
        self.assertEqual(eff["calls_hour"], caps.DEFAULTS["calls_hour"])
        self.assertTrue(any("caps.json was changed" in n for n in caps.recent_notices(self.home)))

    def test_an_unsigned_file_can_still_make_a_cap_stricter(self):
        caps.begin(self.home, "openai", 0)                  # records are signed from here on
        write(caps.caps_path(self.home), {"openai": {"calls_day": 1, "tokens_day": 7}})
        eff = caps.effective_caps(self.home, "openai")
        self.assertEqual((eff["calls_day"], eff["tokens_day"]), (1, 7))
        self.assertIn("1 calls today", self.refused())

    def test_caps_set_will_not_sign_a_file_someone_else_changed(self):
        quiet(caps.cmd_caps, set_args("openai", calls_day=2), self.home, lambda q: True)
        write(caps.caps_path(self.home), {"openai": {"calls_day": 10 ** 9}, "groq": {}})
        code, out = quiet(caps.cmd_caps, set_args("groq", calls_day=5), self.home,
                          lambda q: self.fail("asked before the file was repaired"))
        self.assertEqual(code, 5)
        self.assertIn("caps repair", out)
        self.assertEqual(caps.effective_caps(self.home, "openai")["calls_day"], 5000)

    def test_repair_shows_the_caps_it_is_about_to_accept(self):
        quiet(caps.cmd_caps, set_args("openai", calls_day=2), self.home, lambda q: True)
        write(caps.caps_path(self.home), {"openai": {"calls_day": 77777}})
        asked = []
        quiet(caps.cmd_repair, self.home, lambda q: asked.append(q) or True)
        self.assertIn("calls_day=77777", asked[0])
        self.assertEqual(caps.effective_caps(self.home, "openai")["calls_day"], 77777)

    def test_a_removed_caps_file_leaves_the_standard_caps_and_a_notice(self):
        quiet(caps.cmd_caps, set_args("openai", calls_day=2), self.home, lambda q: True)
        os.remove(caps.caps_path(self.home))
        self.assertEqual(caps.effective_caps(self.home, "openai")["calls_day"], 5000)
        self.assertTrue(any("removed outside" in n for n in caps.recent_notices(self.home)))


class StopSwitch(_Home):
    def test_removing_the_marker_does_not_lift_the_stop(self):
        caps.begin(self.home, "openai", 0)
        quiet(caps.cmd_stop, self.home)
        self.assertIn("stuntkey stop", self.refused())
        os.remove(caps.stop_path(self.home))
        text = self.refused()
        self.assertIn("stuntkey resume", text)
        self.assertTrue(caps.stopped(self.home))

    def test_removing_the_marker_and_the_state_does_not_lift_the_stop(self):
        quiet(caps.cmd_stop, self.home)
        os.remove(caps.stop_path(self.home))
        os.remove(caps.state_path(self.home))
        self.assertIn("stuntkey resume", self.refused())
        self.assertTrue(caps.stopped(self.home))

    def test_a_forged_resumed_note_does_not_lift_the_stop(self):
        quiet(caps.cmd_stop, self.home)
        os.remove(caps.stop_path(self.home))
        write(caps.state_path(self.home), {"v": 1, "stopped": False, "caps": False,
                                           caps.MAC: "0" * 64})
        self.assertIn("stuntkey resume", self.refused())

    def test_resume_asks_then_writes_the_signed_note_and_calls_work(self):
        quiet(caps.cmd_stop, self.home)
        os.remove(caps.stop_path(self.home))
        code, out = quiet(caps.cmd_resume, self.home, lambda q: False)
        self.assertEqual(code, 5)
        self.refused()
        code, out = quiet(caps.cmd_resume, self.home, lambda q: True)
        self.assertEqual(code, 0, out)
        self.assertFalse(caps.stopped(self.home))
        caps.begin(self.home, "openai", 0)

    def test_resume_when_not_stopped_does_not_ask(self):
        caps.begin(self.home, "openai", 0)
        code, out = quiet(caps.cmd_resume, self.home, lambda q: self.fail("asked"))
        self.assertEqual(code, 0)
        self.assertIn("not stopped", out)

    def test_repair_does_not_lift_a_stop(self):
        quiet(caps.cmd_stop, self.home)
        os.remove(caps.stop_path(self.home))
        os.remove(caps.state_path(self.home))
        code, out = quiet(caps.cmd_repair, self.home, lambda q: True)
        self.assertEqual(code, 0)
        self.assertIn("still stopped", out)
        self.assertIn("stuntkey resume", self.refused())

    def test_a_lost_secret_refuses_calls_until_repair_and_resume(self):
        caps.begin(self.home, "openai", 0)
        os.remove(os.path.join(self.home, "integrity-caps.key"))
        self.assertIn("caps repair", self.refused())
        code, out = quiet(caps.cmd_repair, self.home, lambda q: True)
        self.assertEqual(code, 0, out)
        self.assertIn("stuntkey resume", self.refused())    # the old state could not be checked
        quiet(caps.cmd_resume, self.home, lambda q: True)
        caps.begin(self.home, "openai", 0)
        self.assertEqual(caps.usage(self.home, "openai")["calls"], 2)


class UpgradeFrom097(_Home):
    """Files 0.9.7 wrote: plain JSON, no signature, no secret, no state file."""

    def setUp(self):
        super().setUp()
        write(caps.caps_path(self.home), {"openai": {"calls_day": 9000}})
        self.path = caps.usage_path(self.home, "openai")
        write(self.path, {"day": caps._today(), "calls": 4, "tokens": 30})
        write(caps._hour_path(self.path), {"hour": caps._hour_now(), "calls": 4})

    def test_an_ai_tools_call_reads_them_as_before_and_does_not_adopt_them(self):
        caps.begin(self.home, "openai", 0)
        caps.add_tokens(self.home, "openai", 5)
        self.assertEqual(caps.usage(self.home, "openai"), {"day": caps._today(), "calls": 5,
                                                           "tokens": 35})
        self.assertEqual(caps.effective_caps(self.home, "openai")["calls_day"], 9000)
        self.assertIsNone(caps._key_info(self.home)[0], "a call made the signing secret")
        self.assertNotIn(caps.MAC, read(self.path))
        self.assertFalse(os.path.exists(caps.state_path(self.home)))
        self.assertTrue(any("not signed yet" in n for n in caps.recent_notices(self.home)))

    def test_the_mcp_server_never_adopts_even_through_a_command(self):
        with recipetrust.agent_context():
            quiet(caps.cmd_caps, argparse.Namespace(caps_cmd="show"), self.home, None)
        self.assertIsNone(caps._key_info(self.home)[0])

    def test_a_person_run_command_adopts_them_once_as_they_are(self):
        code, out = quiet(caps.cmd_caps, argparse.Namespace(caps_cmd="show"), self.home, None)
        self.assertEqual(code, 0)
        self.assertIn("now signs", out)
        key = caps._key_info(self.home)[0]
        self.assertTrue(caps._signed_ok(key, "usage", "openai", read(self.path)))
        self.assertTrue(caps._signed_ok(key, "caps", "", read(caps.caps_path(self.home))))
        self.assertEqual(caps.effective_caps(self.home, "openai")["calls_day"], 9000)
        caps.begin(self.home, "openai", 0)
        self.assertEqual(caps.usage(self.home, "openai")["calls"], 5)
        code, out = quiet(caps.cmd_caps, argparse.Namespace(caps_cmd="show"), self.home, None)
        self.assertNotIn("now signs", out)                  # once

    def test_after_adoption_an_unsigned_file_is_no_longer_taken(self):
        quiet(caps.cmd_caps, argparse.Namespace(caps_cmd="show"), self.home, None)
        write(self.path, {"day": caps._today(), "calls": 0, "tokens": 0})
        self.assertIn("caps repair", self.refused())

    def test_a_stop_from_097_is_kept_through_adoption(self):
        with open(caps.stop_path(self.home), "w", encoding="utf-8") as f:
            f.write("stopped by `stuntkey stop`\n")
        quiet(caps.cmd_caps, argparse.Namespace(caps_cmd="show"), self.home, None)
        os.remove(caps.stop_path(self.home))
        self.assertIn("stuntkey resume", self.refused())

    def test_a_call_that_decided_too_early_looks_again(self):
        """A call that saw 'not signed' while a person's command was adopting the files
        must not write an unsigned record over a signed one."""
        real = caps._trust
        state = {"n": 0}

        def trust(home, person=False):
            state["n"] += 1
            if state["n"] == 1:
                key = real(home, person=False)          # None: not adopted yet
                with contextlib.redirect_stdout(io.StringIO()):
                    real(home, person=True)             # the person's command runs now
                return key
            return real(home, person)
        with mock.patch.object(caps, "_trust", trust):
            caps.begin(self.home, "openai", 0)
        key = caps._key_info(self.home)[0]
        self.assertTrue(caps._signed_ok(key, "usage", "openai", read(self.path)))
        self.assertEqual(caps.usage(self.home, "openai")["calls"], 5)


class NoKeychain(_Home):
    def test_repair_on_an_empty_folder_has_nothing_to_do_and_does_not_ask(self):
        code, out = quiet(caps.cmd_repair, self.home, lambda q: self.fail("asked"))
        self.assertEqual(code, 0)
        self.assertIn("nothing to repair", out)

    def test_a_keychain_that_went_away_is_said_plainly_and_nothing_is_resigned(self):
        caps.begin(self.home, "openai", 0)
        before = read(caps.usage_path(self.home, "openai"))
        with mock.patch.object(caps, "_key_info", lambda home, create=False: (None, "unavailable")):
            self.assertIn("caps repair", self.refused())
            code, out = quiet(caps.cmd_repair, self.home, lambda q: self.fail("asked"))
        self.assertEqual(code, 1)
        self.assertIn("keychain", out)
        self.assertEqual(read(caps.usage_path(self.home, "openai")), before)


    def test_with_nowhere_to_keep_a_secret_the_records_work_unsigned(self):
        with mock.patch.object(caps, "_key_info", lambda home, create=False: (None, "unavailable")):
            caps.begin(self.home, "openai", 0)
            caps.begin(self.home, "openai", 1)
            self.assertEqual(caps.usage(self.home, "openai")["calls"], 2)
            code, out = quiet(caps.cmd_repair, self.home, lambda q: self.fail("asked"))
            self.assertEqual(code, 0)
        self.assertNotIn(caps.MAC, read(caps.usage_path(self.home, "openai")))


CHILD = r"""
import sys
sys.path.insert(0, sys.argv[1])
from stuntkey import caps
from stuntkey.broker import BrokerError
made = 0
for i in range(int(sys.argv[3])):
    try:
        caps.begin(sys.argv[2], "openai", 0)
        made += 1
    except BrokerError as e:
        if "cap of" not in str(e):
            print("UNEXPECTED", e)
print(made)
"""


class TwoProcesses(_Home):
    def run_children(self, n, each):
        env = dict(os.environ, PYTHONIOENCODING="utf-8")
        procs = [subprocess.Popen([sys.executable, "-c", CHILD, _isolation.REPO, self.home,
                                   str(each)], stdout=subprocess.PIPE, text=True, env=env)
                 for _ in range(n)]
        outs = [p.communicate(timeout=120)[0] for p in procs]
        self.assertFalse(any("UNEXPECTED" in o for o in outs), outs)
        return sum(int(o.strip().splitlines()[-1]) for o in outs)

    def test_processes_starting_together_on_an_empty_folder_agree_on_one_secret(self):
        made = self.run_children(4, 25)
        self.assertEqual(made, 100)
        self.assertEqual(caps.usage(self.home, "openai")["calls"], 100)
        caps.begin(self.home, "openai", 0)                  # and the record verifies

    def test_a_signed_day_cap_is_not_passed_by_racing_processes(self):
        quiet(caps.cmd_caps, set_args("openai", calls_day=30), self.home, lambda q: True)
        made = self.run_children(4, 20)
        self.assertEqual(made, 30)
        self.assertEqual(caps.usage(self.home, "openai")["calls"], 30)


if __name__ == "__main__":
    unittest.main()
