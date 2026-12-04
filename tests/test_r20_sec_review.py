"""Adversarial review of the round 20 hook guard, adapters, canary, policy file, exec and
proxy placeholder code. Synthetic data only (fake keys); HOME is isolated."""
import base64
import io
import json
import os
import sys
import unittest

import _isolation  # noqa: F401
from stuntkey import adapters, canary, execref, hookcmd, hookguard
from stuntkey import policy as route  # noqa: F401  (sets policyfile.KEY_FN)
from stuntkey import policyfile as pf
from stuntkey import proxy


def _symlink(src, dst, **kw):
    """os.symlink, or a skip where Windows will not let this user make one
    (WinError 1314: needs Developer Mode or an administrator). The refusal itself
    is tested wherever a link can be made."""
    try:
        os.symlink(src, dst, **kw)
    except OSError as e:
        if os.name == "nt" and getattr(e, "winerror", None) == 1314:
            raise unittest.SkipTest("Windows: creating a symlink needs Developer Mode or an administrator")
        raise

NOREPO = "/nonexistent-repo-dir"


def blocked(cmd, lvl="git"):
    return hookguard.check(cmd, NOREPO, lvl) is not None


class GuardBypasses(unittest.TestCase):
    def test_must_block(self):
        for cmd in (
            "git -c alias.p=push p -f origin main",
            "git -c alias.p='push --force' p origin main",
            "git -c alias.p='!git push -f origin main' p",
            "{ git push -f origin main; }",
            "if true; then git push -f origin main; fi",
            "for i in 1; do git push -f origin main; done",
            "! git push -f origin main",
            "GIT push -f origin main",
            "GH pr merge 1",
            "env -u FOO git push -f origin main",
            "env -C . git push -f origin main",
            "sudo -u root git push -f origin main",
            "nice -n 5 git push -f origin main",
            "timeout 5 git push -f origin main",
            "xargs git push -f origin main",
            "setsid git push -f origin main",
            "git push -f origin $BR",
            "git push origin +$BR",
            "git push --force origin refs/heads/*:refs/heads/*",
            "git push -f origin heads/main",
            "g=git; $g push -f origin main",
            "$(echo git) push -f origin main",
            "gh alias set m 'pr merge'",
            "git config alias.p 'push -f origin main'",
            "git config --global alias.go '!git push -f'",
        ):
            self.assertTrue(blocked(cmd), cmd)

    def test_must_still_pass(self):
        for cmd in (
            "git push", "git push origin feature", "git push -u origin feature",
            "git push --force-with-lease origin my-feature", "git push -f origin my-feature",
            "git push origin HEAD:refs/heads/feature/x", "git status && git log --oneline | head",
            "git commit -m 'git push -f origin main'", "echo git push -f origin main",
            "git config user.name x", "git config alias.co checkout", "gh pr view 1", "gh pr list",
            "gh alias list", "env FOO=1 git status", "timeout 5 git fetch", "sudo -u x git pull",
            "git push origin v1.2.3", "{ git status; }", "GIT status",
            "git -c core.editor=vim commit", "if true; then git push origin feature; fi",
        ):
            self.assertFalse(blocked(cmd), cmd)

    def test_strict_alias_push(self):
        self.assertTrue(blocked("git -c alias.p=push p origin feature", "strict"))


class AdapterHardening(unittest.TestCase):
    def setUp(self):
        self.cwd = _isolation.mktemp()

    def _install(self, agent="codex"):
        out = io.StringIO()
        rc = adapters.install(agent, "project", cwd=self.cwd, home=self.cwd, out=out,
                              command="stuntkey agent-hook " + agent)
        return rc, out.getvalue()

    def test_broken_symlink_refused(self):
        os.makedirs(os.path.join(self.cwd, ".codex"))
        _symlink(os.path.join(self.cwd, "nowhere"), os.path.join(self.cwd, ".codex", "hooks.json"))
        rc, text = self._install()
        self.assertEqual(rc, 1, text)
        self.assertFalse(os.path.exists(os.path.join(self.cwd, "nowhere")))

    def test_symlinked_config_dir_refused(self):
        other = _isolation.mktemp()
        _symlink(other, os.path.join(self.cwd, ".codex"))
        rc, text = self._install()
        self.assertEqual(rc, 1, text)
        self.assertEqual(os.listdir(other), [])

    @unittest.skipUnless(hasattr(os, "mkfifo"), "needs mkfifo")
    def test_fifo_does_not_hang(self):
        os.makedirs(os.path.join(self.cwd, ".codex"))
        os.mkfifo(os.path.join(self.cwd, ".codex", "hooks.json"))
        rc, text = self._install()
        self.assertEqual(rc, 1, text)

    def test_odd_hooks_shapes_are_refused_not_crashed(self):
        for body in ('{"hooks": []}', '{"hooks": "x"}', '{"hooks": {"PreToolUse": "x"}}', '[]', '{"hooks": null}'):
            d = os.path.join(self.cwd, ".codex")
            os.makedirs(d, exist_ok=True)
            with open(os.path.join(d, "hooks.json"), "w") as f:
                f.write(body)
            try:
                rc, text = self._install()
            except Exception as e:                         # a traceback is the failure
                self.fail(f"{body}: {e!r}")
            self.assertEqual(rc, 1, (body, text))

    def test_foreign_agent_hook_text_is_kept(self):
        d = os.path.join(self.cwd, ".codex")
        os.makedirs(d)
        mine = {"hooks": {"PreToolUse": [{"matcher": "x", "hooks": [
            {"type": "command", "command": "othertool agent-hook run"}]}]}}
        with open(os.path.join(d, "hooks.json"), "w") as f:
            json.dump(mine, f)
        rc, _ = self._install()
        self.assertEqual(rc, 0)
        with open(os.path.join(d, "hooks.json")) as f:
            self.assertIn("othertool agent-hook run", f.read())

    @unittest.skipIf(os.name == "nt", "Windows has no 0644 style file modes")
    def test_mode_of_existing_file_kept(self):
        d = os.path.join(self.cwd, ".codex")
        os.makedirs(d)
        p = os.path.join(d, "hooks.json")
        with open(p, "w") as f:
            f.write("{}")
        os.chmod(p, 0o644)
        self.assertEqual(self._install()[0], 0)
        self.assertEqual(os.stat(p).st_mode & 0o777, 0o644)

    def test_codex_cmd_key_is_read(self):
        got = adapters.to_core("codex", {"tool_name": "exec_command", "tool_input": {"cmd": "cat .env"}, "cwd": "/x"})
        self.assertEqual(got[0]["tool_input"]["command"], "cat .env")

    def test_gemini_list_directory_dir_path(self):
        got = adapters.to_core("gemini", {"tool_name": "list_directory", "tool_input": {"dir_path": "/p"}})
        self.assertEqual(got[0]["tool_input"]["file_path"], "/p")

    def test_internal_error_is_refusal_in_each_format(self):
        def boom(_t):
            raise RuntimeError("x")
        for agent, fmt in (("codex", "deny"), ("claude", "deny"), ("gemini", 2), ("cursor", "deny"), ("copilot", "deny")):
            out, err, code = adapters.run(agent, '{"tool_name":"Bash","tool_input":{"command":"ls"}}', check=boom)
            if agent == "gemini":
                self.assertEqual(code, 2)
                self.assertTrue(err.strip())
            else:
                self.assertIn("deny", out, agent)
        for bad in ("", "{", "[]", "null", '"x"', "\xff", "{" * 100000):
            for agent in adapters.AGENTS:
                out, err, code = adapters.run(agent, bad)
                self.assertTrue("deny" in out or code == 2, (agent, bad[:10]))

    def test_canary_in_untranslated_field_is_refused(self):
        h = _isolation.mktemp()
        f = os.path.join(_isolation.mktemp(), "x.env")
        old = os.environ.get("HOME")
        os.environ["HOME"] = h
        try:
            canary._cache.clear()
            canary.plant(f, ["github"], out=io.StringIO())
            tok = open(f).read().split("GITHUB_TOKEN=")[1].split()[0]
            out, err, code = adapters.run("codex", json.dumps({"tool_name": "Bash", "tool_input": {"command": "ls"},
                                                              "extra": {"note": tok}}))
            self.assertIn("deny", out)
        finally:
            canary._cache.clear()
            if old is not None:
                os.environ["HOME"] = old


class CanaryEvasion(unittest.TestCase):
    def setUp(self):
        self.home = _isolation.mktemp()
        self.f = os.path.join(_isolation.mktemp(), ".env")
        canary.plant(self.f, ["openai"], home=self.home, out=io.StringIO())
        self.tok = open(self.f).read().split("OPENAI_API_KEY=")[1].split()[0]

    def hit(self, text):
        return canary.is_canary(text, self.home)

    def test_plain_and_embedded(self):
        self.assertTrue(self.hit(f"x {self.tok} y"))
        self.assertFalse(self.hit("nothing here sk-proj-" + "a" * 48))

    def test_encodings(self):
        raw = self.tok.encode()
        for name, text in (
            ("b64", base64.b64encode(raw).decode()),
            ("b64url", base64.urlsafe_b64encode(raw).decode()),
            ("b64 in header", "Authorization: Basic " + base64.b64encode(b"user:" + raw).decode()),
            ("b64 unpadded", base64.b64encode(raw).decode().rstrip("=")),
            ("hex", raw.hex()),
            ("HEX", raw.hex().upper()),
            ("lower", self.tok.lower()),
            ("upper", self.tok.upper()),
            ("double url", self.tok.replace("-", "%252d")),
            ("zero width", self.tok[:10] + "​" + self.tok[10:]),
            ("soft hyphen", self.tok[:10] + "­" + self.tok[10:]),
            ("fullwidth", "".join(chr(ord(c) + 0xFEE0) if c.isalnum() and ord(c) < 128 else c for c in self.tok)),
            ("quote split", self.tok[:12] + "'" + '"' + self.tok[12:]),
            ("plus split", '"' + self.tok[:12] + '"+"' + self.tok[12:] + '"'),
            ("backslash x", "".join("\\x%02x" % ord(c) for c in self.tok)),
            ("unicode escape", "".join("\\u%04x" % ord(c) for c in self.tok)),
        ):
            self.assertTrue(self.hit(f"prefix {text} suffix"), name)

    def test_after_two_megabytes_of_padding(self):
        self.assertTrue(self.hit(("a " * 1_100_000) + self.tok))

    def test_nothing_planted_is_false(self):
        self.assertFalse(canary.is_canary(self.tok, _isolation.mktemp()))

    def test_planted_symlink_refused_and_nothing_written_outside(self):
        d = _isolation.mktemp()
        target = os.path.join(d, "real")
        open(target, "w").write("A=1\n")
        link = os.path.join(d, "link")
        _symlink(target, link)
        out = io.StringIO()
        self.assertEqual(canary.plant(link, ["openai"], home=self.home, out=out), 1)
        self.assertEqual(open(target).read(), "A=1\n")

    def test_plant_through_symlinked_dir_into_home_refused(self):
        d = _isolation.mktemp()
        _symlink(self.home, os.path.join(d, "h"))
        out = io.StringIO()
        self.assertEqual(canary.plant(os.path.join(d, "h", "x.env"), ["openai"], home=self.home, out=out), 1)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "needs mkfifo")
    def test_plant_into_fifo_refused(self):
        d = _isolation.mktemp()
        p = os.path.join(d, "f")
        os.mkfifo(p)
        self.assertEqual(canary.plant(p, ["openai"], home=self.home, out=io.StringIO()), 1)

    def test_forget_restores_file_byte_for_byte(self):
        d = _isolation.mktemp()
        for old in (b"A=1\r\nB=2\r\n", b"A=1\nB=2", b"", b"A=1\n"):
            p = os.path.join(d, "e%d" % len(old))
            if old:
                open(p, "wb").write(old)
            home = _isolation.mktemp()
            canary.plant(p, ["openai"], home=home, out=io.StringIO())
            canary.forget(home, out=io.StringIO())
            got = open(p, "rb").read() if os.path.exists(p) else b""
            self.assertEqual(got, old, old)

    def test_forget_does_not_follow_a_swapped_symlink(self):
        d = _isolation.mktemp()
        p = os.path.join(d, "e")
        open(p, "w").write("A=1\n")
        home = _isolation.mktemp()
        canary.plant(p, ["openai"], home=home, out=io.StringIO())
        victim = os.path.join(d, "victim")
        open(victim, "w").write("KEEP\n")
        os.remove(p)
        _symlink(victim, p)
        canary.forget(home, out=io.StringIO())
        self.assertEqual(open(victim).read(), "KEEP\n")
        self.assertTrue(os.path.islink(p))

    def test_status_survives_bad_state(self):
        home = _isolation.mktemp()
        open(os.path.join(home, canary.STATE), "w").write('{"salt":"x","tokens":{"a":5}}')
        canary._cache.clear()
        self.assertEqual(canary.status(home)["planted"], [])

    def test_hit_log_is_capped(self):
        home = _isolation.mktemp()
        p = os.path.join(home, canary.HITS)
        open(p, "w").write("x" * (2 * 1024 * 1024))
        canary.plant(os.path.join(_isolation.mktemp(), "e"), ["openai"], home=home, out=io.StringIO())
        tok = None
        for v in canary._state(home)["tokens"]:
            tok = v
        canary.check_and_report("nothing", "t", home)
        before = os.path.getsize(p)
        # a planted token in the text: reuse the file just written
        e = [x["file"] for x in canary._state(home)["tokens"].values()][0]
        text = open(e).read()
        canary.check_and_report(text, "t", home)
        self.assertEqual(os.path.getsize(p), before)


class PolicyLoosening(unittest.TestCase):
    def setUp(self):
        os.environ["STUNTKEY_KEYCHAIN"] = "memory"
        self.home = _isolation.mktemp()
        self.proj = _isolation.mktemp()
        os.makedirs(os.path.join(self.proj, ".stuntkey"))
        self.path = pf.policy_path(self.proj)

    def write(self, doc):
        with open(self.path, "w", encoding="utf-8") as f:
            f.write(doc if isinstance(doc, str) else json.dumps(doc))

    def approve(self):
        self.assertEqual(pf.approve(self.home, self.proj, lambda t: True), 1)

    def load(self):
        return pf.load_checked(self.home, self.proj)

    def refused(self):
        with self.assertRaises(pf.BrokerError):
            self.load()

    def test_new_service_under_deny_unmatched_is_a_loosening(self):
        self.write({"egress": {"deny_unmatched": True, "allow_hosts": ["api.a.com"]}, "services": {}})
        self.approve()
        self.write({"egress": {"deny_unmatched": True, "allow_hosts": ["api.a.com"]},
                    "services": {"github": {}}})
        self.refused()

    def test_hosts_override_of_allow_hosts_is_a_loosening(self):
        self.write({"egress": {"deny_unmatched": True, "allow_hosts": ["api.a.com"]},
                    "services": {"x": {"paths": ["/"]}}})
        self.approve()
        self.write({"egress": {"deny_unmatched": True, "allow_hosts": ["api.a.com"]},
                    "services": {"x": {"hosts": ["evil.example.net"]}}})
        self.refused()

    def test_real_tightening_still_automatic(self):
        self.write({"services": {"x": {"hosts": ["a.com", "b.com"]}}})
        self.approve()
        self.write({"services": {"x": {"hosts": ["a.com"], "approval": "always"}}})
        self.assertEqual(self.load()["services"]["x"]["hosts"], ("a.com",))

    def test_case_twin_service_names_refused(self):
        _, errs = pf.validate('{"services": {"github": {"read_only": true}, "GitHub": {}}}')
        self.assertTrue(errs)

    def test_odd_service_names_refused(self):
        for name in ("github ", " github", "git\\u212aub", "gi\\u0442hub", "git\\u001b[2Khub", "a\\nb", ""):
            _, errs = pf.validate('{"services": {"%s": {"read_only": true}}}' % name)
            self.assertTrue(errs, name)

    def test_symlinked_stuntkey_dir_refused(self):
        self.write({"services": {"x": {"hosts": ["a.com"]}}})
        self.approve()
        other = _isolation.mktemp()
        os.makedirs(os.path.join(other, "d"))
        with open(os.path.join(other, "d", "policy.json"), "w") as f:
            f.write('{"services": {"x": {}}}')
        os.rename(os.path.join(self.proj, ".stuntkey"), os.path.join(self.proj, "old"))
        _symlink(os.path.join(other, "d"), os.path.join(self.proj, ".stuntkey"))
        self.refused()

    def test_symlinked_policy_file_refused(self):
        self.write({"services": {"x": {"hosts": ["a.com"]}}})
        self.approve()
        os.rename(self.path, self.path + ".real")
        _symlink(self.path + ".real", self.path)
        self.refused()

    def test_approval_record_deleted_is_not_a_clean_slate(self):
        self.write({"services": {"x": {"hosts": ["a.com"]}}})
        self.approve()
        self.assertIsNotNone(self.load())
        os.unlink(pf._store_path(self.home))
        pf._cache.clear()
        self.write({"services": {"x": {}}})
        self.refused()

    def test_signed_record_not_checked_when_key_is_gone_is_refused(self):
        self.write({"services": {"x": {"hosts": ["a.com"]}}})
        self.approve()
        old = pf.KEY_FN
        pf.KEY_FN = lambda *a, **k: (None, "unavailable")
        try:
            pf._cache.clear()
            self.write({"services": {"x": {}}})
            with self.assertRaises(pf.BrokerError):
                pf.load_checked(self.home, self.proj)
        finally:
            pf.KEY_FN = old

    def test_record_lookup_ignores_path_case(self):
        entries = {"/Tmp/Proj/.stuntkey/policy.json": {"sha256": "x"}}
        self.assertEqual(pf._find(entries, "/tmp/proj/.stuntkey/policy.json"), "/Tmp/Proj/.stuntkey/policy.json")

    def test_pathological_json(self):
        for text in ("[" * 60000, '{"a":' * 12000 + "1" + "}" * 12000, "9" * 5000, '{"version": NaN}',
                     '{"services": {"x": {"caps": {"max_calls": 1e999}}}}', "\x00", '{"services": {"x": {"hosts": ["' + "a" * 70000 + '"]}}}'):
            rules, errs = pf.validate(text)
            self.assertIsNone(rules, text[:20])
            self.assertTrue(errs)

    def test_host_spellings_never_match_a_stricter_list(self):
        rules, errs = pf.validate('{"services": {"x": {"hosts": ["api.github.com"]}}}')
        r = {"egress": {"deny_unmatched": False, "allow_hosts": ()}, "services": rules["services"]}
        for host in ("api.github.com.", "API.GITHUB.COM:443", "user@api.github.com", "api.github.com\x00.evil.com",
                     "xn--pi-github.com", "api.github.com%2eevil.com", "evil.com/api.github.com"):
            if host.lower() == "api.github.com":
                continue
            with self.assertRaises(pf.BrokerError, msg=host):
                pf.enforce(r, "x", host)
        for bad in ("api.github.com.", "api.github.com:443", "http://api.github.com", "ａpi.github.com", "api.github.com/"):
            _, errs = pf.validate(json.dumps({"services": {"x": {"hosts": [bad]}}}))
            self.assertTrue(errs, bad)


class ExecRefHardening(unittest.TestCase):
    def test_unrunnable_command_is_a_clean_failure(self):
        err = io.StringIO()
        catalog = {"svc": {"service": "svc", "fields": [{"env": "SVC_KEY"}], "validate": {}}}

        def collect(_r):
            return {"SVC_KEY": "fake-key-123456"}

        def runner(cmd, env, secrets):
            raise PermissionError("nope")
        from stuntkey import recipes
        orig = recipes.env_vars
        recipes.env_vars = lambda r: ["SVC_KEY"]
        try:
            rc = execref.cmd_exec(["K=ref://svc"], ["x"], catalog, collect=collect, runner=runner, environ={}, err=err)
        finally:
            recipes.env_vars = orig
        self.assertNotEqual(rc, 0)
        self.assertNotIn("fake-key-123456", err.getvalue())

    def test_bad_refs(self):
        good, bad = execref.parse_refs(["A=ref://x\n", "A=ref://x#V\n", "A B=ref://x", "=ref://x", "A=ref://X",
                                        "A=ref://x#1V", "A=ref://x/../y", "A=ref://x\x00"])
        self.assertEqual(good, [])
        self.assertEqual(len(bad), 8)


class ProxyInjection(unittest.TestCase):
    def test_other_services_placeholder_is_not_replaced(self):
        t, b, s = proxy.inject_placeholder("sk_ph_a_AAA", "REALKEY-AAAAAA", "/x?k=sk_ph_b_BBB", b"sk_ph_b_BBB",
                                           {"Content-Type": "application/json"})
        self.assertEqual((t, b), ("/x?k=sk_ph_b_BBB", b"sk_ph_b_BBB"))

    def test_crlf_and_quotes_in_secret_are_encoded(self):
        sec = 'abc\r\nX-Evil: 1"\\'
        t, b, _ = proxy.inject_placeholder("sk_ph_a_AAA", sec, "/x?k=sk_ph_a_AAA", b'{"k":"sk_ph_a_AAA"}',
                                           {"Content-Type": "application/json"})
        self.assertNotIn("\r", t)
        self.assertNotIn("\n", t)
        self.assertEqual(json.loads(b)["k"], sec)
        _, b, _ = proxy.inject_placeholder("sk_ph_a_AAA", sec, "/x", b"k=sk_ph_a_AAA&z=1",
                                           {"Content-Type": "application/x-www-form-urlencoded"})
        self.assertNotIn(b"\r", b)
        self.assertNotIn(b"\n", b)

    def test_no_double_substitution(self):
        t, b, _ = proxy.inject_placeholder("sk_ph_a_AAA", "pre-sk_ph_a_AAA-post", "/x?k=sk_ph_a_AAA",
                                           b'{"k":"sk_ph_a_AAA"}', {"Content-Type": "application/json"})
        self.assertEqual(t.count("sk_ph_a_AAA"), 1)
        self.assertEqual(b.count(b"sk_ph_a_AAA"), 1)

    def test_big_compressed_multipart_bodies_keep_the_placeholder(self):
        ph = "sk_ph_a_AAA"
        for hdr, body, want in (({"Content-Encoding": "gzip"}, ph.encode(), "inject-skipped-compressed"),
                                ({"Content-Type": "multipart/form-data; boundary=x"}, ph.encode(), "inject-skipped-multipart"),
                                ({"Content-Type": "application/json"}, ph.encode() + b" " * (proxy.INJECT_MAX_BODY + 1), "inject-skipped-too-big"),
                                ({"Content-Encoding": " GZIP "}, ph.encode(), "inject-skipped-compressed")):
            _, b, why = proxy.inject_placeholder(ph, "REALKEY-AAAAAA", "/x", body, hdr)
            self.assertEqual(why, want)
            self.assertIn(ph.encode(), b)
            self.assertNotIn(b"REALKEY", b)


if __name__ == "__main__":
    unittest.main()
