import os
import tempfile
import unittest

from stuntkey import behaviour


class Behaviour(unittest.TestCase):
    def setUp(self):
        self.home = tempfile.mkdtemp(prefix="beh")
        self.t = 1_800_000_000          # a fixed time: hour is the same for every call
        self.t0 = self.t - self.t % 86400 + 10 * 3600

    def learn(self, n=behaviour.MIN_CALLS):
        for i in range(n):
            self.assertEqual(behaviour.observe(self.home, "github", "GET", f"/repos/{i}/issues", self.t0), [])

    def test_shape_takes_ids_out(self):
        self.assertEqual(behaviour.shape("get", "/v1/users/8841/repos?x=1"), "GET /v1/users/{id}/repos")
        self.assertEqual(behaviour.shape("GET", "/a/0f8fad5b-d9cb-469f-a165-70867728950e"), "GET /a/{id}")

    def test_quiet_while_learning_and_for_normal_calls(self):
        self.learn()
        self.assertEqual(behaviour.observe(self.home, "github", "GET", "/repos/99999/issues", self.t0), [])

    def test_a_new_kind_of_call_is_reported_once(self):
        self.learn()
        first = behaviour.observe(self.home, "github", "DELETE", "/repos/1", self.t0)
        self.assertTrue(first and "not seen before" in first[0])
        self.assertEqual(behaviour.observe(self.home, "github", "DELETE", "/repos/2", self.t0), [])

    def test_a_new_hour_is_reported(self):
        self.learn()
        out = behaviour.observe(self.home, "github", "GET", "/repos/5/issues", self.t0 + 8 * 3600)
        self.assertTrue(any("never been used at" in r for r in out), out)

    def test_services_are_judged_separately(self):
        self.learn()
        self.assertEqual(behaviour.observe(self.home, "stripe", "POST", "/v1/charges", self.t0), [])

    def test_never_raises_on_a_broken_file_or_home(self):
        with open(os.path.join(self.home, behaviour.FILE), "w") as f:
            f.write("{not json")
        self.assertEqual(behaviour.observe(self.home, "x", "GET", "/", self.t0), [behaviour.TAMPERED])
        self.assertEqual(behaviour.observe(self.home, "x", "GET", "/", self.t0), [])   # rewritten clean
        self.assertEqual(behaviour.observe("/nonexistent/\0bad", "x", "GET", "/", self.t0), [])

    def test_report_writes_a_notice(self):
        self.learn()
        from stuntkey import caps
        behaviour.report(self.home, "github", "PUT", "/orgs/x", notify=caps.notice)
        with open(os.path.join(self.home, caps.NOTICES_FILE)) as f:
            self.assertIn("unusual use", f.read())


class Signed(unittest.TestCase):
    KEY = b"k" * 32

    def setUp(self):
        self.home = tempfile.mkdtemp(prefix="behs")
        self.t0 = 1_800_000_000

    def learn(self):
        for i in range(behaviour.MIN_CALLS):
            self.assertEqual(behaviour.observe(self.home, "github", "GET", f"/r/{i}", self.t0, key=self.KEY), [])

    def test_signed_file_round_trips(self):
        self.learn()
        self.assertEqual(behaviour.observe(self.home, "github", "GET", "/r/1", self.t0, key=self.KEY), [])

    def test_an_edited_file_is_thrown_away_and_said(self):
        self.learn()
        import json
        p = os.path.join(self.home, behaviour.FILE)
        doc = json.load(open(p))
        doc["services"]["github"]["shapes"]["DELETE /r/{id}"] = 5      # teach it that deleting is normal
        json.dump(doc, open(p, "w"))
        out = behaviour.observe(self.home, "github", "DELETE", "/r/1", self.t0, key=self.KEY)
        self.assertEqual(out, [behaviour.TAMPERED])
        self.assertEqual(json.load(open(p))["services"]["github"]["calls"], 1)   # learning again

    def test_signature_taken_off_counts_as_tampered(self):
        self.learn()
        import json
        p = os.path.join(self.home, behaviour.FILE)
        doc = json.load(open(p)); doc.pop("sig")
        json.dump(doc, open(p, "w"))
        self.assertIn(behaviour.TAMPERED, behaviour.observe(self.home, "github", "GET", "/r/1", self.t0, key=self.KEY))

    def test_without_a_key_it_still_works_unsigned(self):
        for i in range(behaviour.MIN_CALLS):
            behaviour.observe(self.home, "x", "GET", f"/r/{i}", self.t0)
        self.assertTrue(behaviour.observe(self.home, "x", "POST", "/new", self.t0))


if __name__ == "__main__":
    unittest.main()
