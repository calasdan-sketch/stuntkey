"""Round 16 (builder C): .stuntkey/policy.json - validate, enforce, tighten/loosen, dry-run.
Synthetic data only; HOME and the keychain are isolated by `import _isolation`."""
import io
import json
import os
import unittest

import _isolation  # noqa: F401
from stuntkey import broker, policy as route, policydry, policyfile as pf

GOOD = {"version": 1, "egress": {"deny_unmatched": True, "allow_hosts": ["api.example.com"]},
        "services": {"github": {"hosts": ["api.github.com"], "read_only": True,
                                "paths": ["/repos", "/user"], "approval": "session",
                                "caps": {"max_calls": 3}}}}


class _Base(unittest.TestCase):
    def setUp(self):
        os.environ["STUNTKEY_KEYCHAIN"] = "memory"
        self.home = _isolation.mktemp()
        self.proj = _isolation.mktemp()
        os.makedirs(os.path.join(self.proj, ".stuntkey"))
        self.path = pf.policy_path(self.proj)

    def write(self, doc):
        with open(self.path, "w", encoding="utf-8") as f:
            f.write(doc if isinstance(doc, str) else json.dumps(doc, indent=2))

    def approve(self):
        self.assertEqual(pf.approve(self.home, self.proj, lambda t: True), 1)


class Validate(_Base):
    def test_good_file_parses(self):
        rules, errs = pf.validate(json.dumps(GOOD))
        self.assertEqual(errs, [])
        self.assertEqual(rules["services"]["github"]["methods"], pf.READ_ONLY)

    def test_errors_carry_line_numbers_and_hints(self):
        text = '{\n  "services": {\n    "github": {\n      "method": ["GET"],\n      "approval": "sometimes"\n    }\n  }\n}\n'
        rules, errs = pf.validate(text)
        self.assertIsNone(rules)
        lines = {ln for ln, _ in errs}
        self.assertIn(4, lines)
        self.assertIn(5, lines)
        self.assertTrue(any('did you mean "methods"' in m for _, m in errs))

    def test_syntax_error_has_line(self):
        _, errs = pf.validate('{\n "services": {\n  "a": }\n}')
        self.assertEqual(errs[0][0], 3)

    def test_secret_in_file_refused(self):
        text = '{\n "services": {"x": {"paths": ["/sk-' + "A" * 30 + '"]}}\n}'
        _, errs = pf.validate(text)
        self.assertTrue(any("no secrets" in m for _, m in errs))

    def test_duplicate_names_and_bad_paths(self):
        _, errs = pf.validate('{"services": {"a": {}, "a": {}}}')
        self.assertTrue(any("twice" in m for _, m in errs))
        _, errs = pf.validate('{"services": {"a": {"paths": ["/v1/../x", "v1"]}}}')
        self.assertEqual(len(errs), 2)      # both paths are named

    def test_validate_command_output(self):
        self.write('{"services": {"a": {"hosts": ["https://x.com"]}}}')
        out = io.StringIO()
        self.assertEqual(pf.cmd_validate(project_dir=self.proj, out=out), 1)
        self.assertIn(":1:", out.getvalue())
        self.write(GOOD)
        out = io.StringIO()
        self.assertEqual(pf.cmd_validate(project_dir=self.proj, out=out), 0)
        self.assertIn("is valid", out.getvalue())


class Enforce(_Base):
    def rules(self):
        return pf.validate(json.dumps(GOOD))[0]

    def test_host_egress_and_cap(self):
        r = self.rules()
        pf.enforce(r, "github", "api.github.com")
        with self.assertRaises(broker.BrokerError):
            pf.enforce(r, "github", "evil.example.net")
        with self.assertRaises(broker.BrokerError):
            pf.enforce(r, "unlisted", "api.example.com")        # deny_unmatched
        with self.assertRaises(broker.BrokerError):
            pf.enforce(r, "github", "api.github.com", calls_so_far=3)

    def test_wildcard_host(self):
        self.assertTrue(pf.host_ok("a.b.example.com", ["*.example.com"]))
        self.assertFalse(pf.host_ok("example.com", ["*.example.com"]))
        self.assertFalse(pf.host_ok("evilexample.com", ["*.example.com"]))

    def test_read_only_and_path_through_route_check(self):
        self.write(GOOD)
        self.approve()
        rules = route.load(self.home, self.proj)
        route.check(rules, "github", "GET", "/repos/a/b")
        with self.assertRaises(broker.BrokerError):
            route.check(rules, "github", "POST", "/repos/a/b")
        with self.assertRaises(broker.BrokerError):
            route.check(rules, "github", "GET", "/admin")

    def test_gate_enforces_host_and_cap(self):
        self.write(GOOD)
        self.approve()
        pol = broker.Policy(home=self.home, project_dir=self.proj)
        for _ in range(3):
            pol.gate("github", "GET", "/user", host="api.github.com")
        with self.assertRaises(broker.BrokerError):
            pol.gate("github", "GET", "/user", host="api.github.com")
        with self.assertRaises(broker.BrokerError):
            pol.gate("github", "GET", "/user", host="elsewhere.net")

    def test_approval_modes(self):
        doc = json.loads(json.dumps(GOOD))
        for mode, again in (("session", False), ("always", True), ("once", False)):
            doc["services"]["github"]["approval"] = mode
            doc["services"]["github"].pop("caps", None)
            self.write(doc)
            pf.forget(self.home, self.proj)
            self.approve()
            p1 = broker.Policy(home=self.home, project_dir=self.proj)
            self.assertTrue(p1.needs_host_approval("github", "api.github.com"))
            p1.note_host_approved("github", "api.github.com")
            self.assertEqual(p1.needs_host_approval("github", "api.github.com"), again, mode)
            p2 = broker.Policy(home=self.home, project_dir=self.proj)       # a new run
            self.assertEqual(p2.needs_host_approval("github", "api.github.com"), mode != "once", mode)


class TightenLoosen(_Base):
    def test_unapproved_new_file_that_only_restricts_is_taken(self):
        self.write(GOOD)
        self.assertIsNotNone(pf.load_checked(self.home, self.proj))

    def test_new_file_that_loosens_default_needs_a_person(self):
        doc = {"services": {"github": {"approval": "once"}}}
        self.write(doc)
        with self.assertRaises(broker.BrokerError):
            pf.load_checked(self.home, self.proj)

    def test_loosening_after_approval_fails_closed_and_tightening_is_automatic(self):
        self.write(GOOD)
        self.approve()
        loose = json.loads(json.dumps(GOOD))
        loose["services"]["github"]["read_only"] = False
        loose["services"]["github"]["methods"] = ["GET", "POST"]
        self.write(loose)
        with self.assertRaises(broker.BrokerError) as cm:
            pf.load_checked(self.home, self.proj)
        self.assertIn("approve", str(cm.exception))
        tight = json.loads(json.dumps(GOOD))
        tight["services"]["github"]["paths"] = ["/user"]
        tight["services"]["github"]["caps"]["max_calls"] = 1
        self.write(tight)
        self.assertEqual(pf.load_checked(self.home, self.proj)["services"]["github"]["max_calls"], 1)
        self.write(GOOD)                    # back to the first version: wider than the new record
        with self.assertRaises(broker.BrokerError):
            pf.load_checked(self.home, self.proj)
        self.approve()                      # a person says yes
        self.assertEqual(pf.load_checked(self.home, self.proj)["services"]["github"]["max_calls"], 3)

    def test_deleting_the_file_or_a_rule_is_loosening(self):
        self.write(GOOD)
        self.approve()
        os.unlink(self.path)
        with self.assertRaises(broker.BrokerError):
            pf.load_checked(self.home, self.proj)
        two = json.loads(json.dumps(GOOD))
        two["services"]["openai"] = {"read_only": True}
        self.write(two)
        self.approve()
        self.write(GOOD)                    # dropped the openai rule
        with self.assertRaises(broker.BrokerError):
            pf.load_checked(self.home, self.proj)

    def test_tampered_record_counts_as_empty(self):
        self.write(GOOD)
        self.approve()
        rec = os.path.join(self.home, pf.STORE)
        with open(rec, encoding="utf-8") as f:
            d = json.load(f)
        for e in d["entries"].values():
            e["sha256"] = "0" * 64
        with open(rec, "w", encoding="utf-8") as f:
            json.dump(d, f)
        loose = json.loads(json.dumps(GOOD))
        loose["services"]["github"]["paths"] = ["/user"]    # even a stricter file: the record is untrusted
        self.write(loose)
        with self.assertRaises(broker.BrokerError):
            pf.load_checked(self.home, self.proj)


class DryRun(_Base):
    def test_replay_shows_allow_and_deny_without_enforcing(self):
        self.write(GOOD)
        log = os.path.join(self.home, "audit.log")
        rows = [{"service": "github", "method": "GET", "host": "api.github.com", "path": "/user"},
                {"service": "github", "method": "DELETE", "host": "api.github.com", "path": "/repos/a"},
                {"service": "slack", "method": "GET", "host": "slack.com", "path": "/api"}]
        with open(log, "w", encoding="utf-8") as f:
            f.write("\n".join(json.dumps(r) for r in rows) + "\nnot json\n")
        out = io.StringIO()
        self.assertEqual(policydry.cmd_dry_run(10, self.proj, self.home, log, out), 0)
        text = out.getvalue()
        self.assertIn("ALLOW  github GET", text)
        self.assertIn("DENY   github DELETE", text)
        self.assertIn("DENY   slack GET", text)
        self.assertIn("1 would be allowed, 2 would be denied", text)


if __name__ == "__main__":
    unittest.main()
