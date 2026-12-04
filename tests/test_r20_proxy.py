"""Round 16 (builder C): broker/proxy parity checks and the new pieces - SSRF and DNS pin,
no redirects, fail closed on the log, scrubbing forms, placeholder injection (path, query,
JSON and form fields), policy.json through the proxy, canary keys through the proxy.
Synthetic keys only; upstream is a local listener; no real network."""
import base64
import gzip
import http.client
import json
import os
import socket
import threading
import unittest
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

import _isolation  # noqa: F401
from stuntkey import approve, broker, canary, caps, proxy, recipes, scrub

CATALOG = recipes.load_recipes()
KEY = "sk-" + "FAKE0000TEST1111Qwerty2222a+b/c=3333"
PUBLIC = lambda host, port, **k: [(2, 1, 6, "", ("104.18.6.192", port))]


def _no_window(*a, **k):
    raise AssertionError("a REAL approval window was requested")


class Up(BaseHTTPRequestHandler):
    seen: list = []
    reply = (200, "application/json", None, b"{}")     # status, ctype, content-encoding, body
    reply_fn = None

    def log_message(self, *a):
        pass

    def _go(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n) if n else b""
        Up.seen.append({"path": self.path, "body": body, "auth": self.headers.get("Authorization")})
        status, ctype, enc, data = Up.reply_fn(body) if Up.reply_fn else Up.reply
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        if enc:
            self.send_header("Content-Encoding", enc)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_POST = _go


class Base(unittest.TestCase):
    def setUp(self):
        os.environ["STUNTKEY_KEYCHAIN"] = "memory"
        for name in ("console", "dialog"):
            p = mock.patch.object(approve, name, _no_window)
            p.start()
            self.addCleanup(p.stop)
        Up.seen, Up.reply, Up.reply_fn = [], (200, "application/json", None, b"{}"), None
        self.up = ThreadingHTTPServer(("127.0.0.1", 0), Up)
        threading.Thread(target=self.up.serve_forever, daemon=True).start()
        self.home = _isolation.mktemp()
        self.proj = _isolation.mktemp()
        self.tokens = proxy.mint_tokens(CATALOG)

    def start(self, audit=None):
        self.pol = proxy.RunPolicy(home=self.home, project_dir=self.proj, max_calls=100)
        self.audit = audit or broker.AuditLog(os.path.join(self.home, "audit.log"))
        connect = lambda host, timeout: http.client.HTTPConnection(
            "127.0.0.1", self.up.server_address[1], timeout=timeout)
        self.srv = proxy.make_proxy(
            CATALOG, lambda r: {recipes.env_vars(r)[0]: KEY}, self.tokens, self.pol,
            self.audit, resolver=PUBLIC, connect=connect)
        self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.addCleanup(lambda: (self.srv.shutdown(), self.srv.server_close(),
                                 self.up.shutdown(), self.up.server_close()))

    def req(self, method, path, body=None, headers=None, service="openai", token=None):
        h = {"Authorization": "Bearer " + (token or self.tokens[service])}
        h.update(headers or {})
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        c.request(method, path, body=body, headers=h)
        r = c.getresponse()
        return r.status, r.read()

    def audit_text(self):
        try:
            with open(self.audit.path, encoding="utf-8") as f:
                return f.read()
        except OSError:
            return ""


class AddressSafety(unittest.TestCase):
    """Verifies what the broker already does."""

    def test_private_forms_are_not_public(self):
        for ip in ("127.0.0.1", "10.0.0.5", "169.254.169.254", "192.168.1.1", "::1", "fe80::1",
                   "fd00::1", "::ffff:127.0.0.1", "::ffff:169.254.169.254", "0.0.0.0",
                   "64:ff9b::7f00:1", "2002:7f00:1::1", "100.64.0.1"):
            self.assertFalse(broker.is_public_ip(ip), ip)
        self.assertTrue(broker.is_public_ip("104.18.6.192"))

    def test_odd_ip_spellings_resolve_to_private_and_are_refused(self):
        for host in ("2130706433", "0x7f000001", "0177.0.0.1", "127.1", "localhost"):
            try:
                infos = socket.getaddrinfo(host, 443)
            except OSError:
                continue            # this platform does not read that spelling: nothing to test
            # Platforms read these spellings differently (glibc reads 0177.0.0.1 as octal, 127.0.0.1;
            # macOS reads it as decimal, the public 177.0.0.1). The rule is the same on all of them:
            # whatever address the platform will connect to, a private one is refused and a public
            # one is let through.
            private = [i[4][0] for i in infos if not broker.is_public_ip(i[4][0].split("%")[0])]
            if private:
                with self.assertRaises(broker.BrokerError, msg=host):
                    broker.resolve_public(host, 443)
            else:
                self.assertEqual(broker.resolve_public(host, 443), infos[0][4][0].split("%")[0], host)

    def test_unresolvable_name_is_a_plain_refusal_not_a_crash(self):
        def boom(*a, **k):
            raise socket.gaierror(-2, "no such name")
        with self.assertRaises(broker.BrokerError) as cm:
            broker.resolve_public("nope.invalid", 443, boom)
        self.assertEqual(cm.exception.code, 7)

    def test_a_name_with_one_private_answer_is_refused(self):
        mixed = lambda h, p, **k: [(2, 1, 6, "", ("104.18.6.192", p)), (2, 1, 6, "", ("10.0.0.1", p))]
        with self.assertRaises(broker.BrokerError):
            broker.resolve_public("x.example.com", 443, mixed)

    def test_userinfo_trick_in_a_recipe_url_lands_on_the_private_host_and_is_refused(self):
        r = {"service": "x", "validate": {"url": "https://api.openai.com@127.0.0.1/v1"}}
        host = broker.allowed_host(r)
        self.assertEqual(host, "127.0.0.1")
        with self.assertRaises(broker.BrokerError):
            broker.resolve_public(host, 443)

    def test_the_ai_cannot_change_the_host_with_a_path(self):
        r = CATALOG["openai"]
        for path in ("/@evil.example.com/x", "//evil.example.com/x", "/..%2f..%2fx"):
            try:
                host, url = broker.build_url(r, path, None)
            except broker.BrokerError:
                continue
            self.assertEqual(host, broker.allowed_host(r))
            self.assertTrue(url.startswith("https://" + host + "/"))

    def test_the_name_is_looked_up_once_and_the_ip_is_pinned(self):
        calls, sent = [], []
        def resolver(h, p, **k):
            calls.append(h)
            return [(2, 1, 6, "", ("104.18.6.192" if len(calls) == 1 else "127.0.0.1", p))]
        def send(req, ip, timeout):
            sent.append(ip)
            return 200, {"content-type": "application/json"}, b"{}"
        broker.call(CATALOG["openai"], {"OPENAI_API_KEY": KEY}, "GET", "/v1/models",
                    policy=broker.Policy(home=_isolation.mktemp(), project_dir=_isolation.mktemp()),
                    send=send, resolver=resolver)
        self.assertEqual(len(calls), 1)
        self.assertEqual(sent, ["104.18.6.192"])

    def test_a_redirect_is_returned_not_followed(self):
        sent = []
        def send(req, ip, timeout):
            sent.append(req.full_url)
            return 302, {"location": "https://evil.example.com/x", "content-type": "text/html"}, b""
        out = broker.call(CATALOG["openai"], {"OPENAI_API_KEY": KEY}, "GET", "/v1/models",
                          policy=broker.Policy(home=_isolation.mktemp(), project_dir=_isolation.mktemp()),
                          send=send, resolver=PUBLIC)
        self.assertEqual(out["status"], 302)
        self.assertEqual(len(sent), 1)


class ScrubForms(unittest.TestCase):
    def forms(self, s):
        raw = s.encode()
        return {"plain": s, "reversed": s[::-1], "upper": s.upper(), "urlenc": urllib.parse.quote(s, safe=""),
                "plus": urllib.parse.quote_plus(s), "hex": raw.hex(), "jsonesc": json.dumps(s)[1:-1],
                "b64": base64.b64encode(raw).decode(), "b64url": base64.urlsafe_b64encode(raw).decode()}

    def test_every_form_is_removed_and_survives_any_chunk_split(self):
        secret = 'sk-FAKE0000"TEST\\1111Qwerty+2222a/b=3333'
        for name, form in self.forms(secret).items():
            data = f"before {form} after".encode()
            for cut in (1, len(data) // 2, len(data) - 3):
                sc = scrub.Scrubber([secret])
                out = sc.feed(data[:cut]) + sc.feed(data[cut:]) + sc.flush()
                self.assertNotIn(form.encode(), out, (name, cut))


class ProxyBehaviour(Base):
    def test_response_echoing_the_key_in_other_forms_is_scrubbed_through_the_proxy(self):
        echo = json.dumps({"a": urllib.parse.quote(KEY, safe=""), "b": KEY.encode().hex(),
                           "c": json.dumps(KEY)[1:-1], "d": KEY}).encode()
        Up.reply = (200, "application/json", None, echo)
        self.start()
        st, body = self.req("POST", "/openai/v1/chat/completions", b"{}")
        self.assertEqual(st, 200)
        for f in (KEY, urllib.parse.quote(KEY, safe=""), KEY.encode().hex()):
            self.assertNotIn(f.encode(), body)

    def test_compressed_answer_is_not_passed_on_and_the_reason_is_logged(self):
        Up.reply = (200, "application/json", "gzip", gzip.compress(b'{"k":"%s"}' % KEY.encode()))
        self.start()
        st, body = self.req("POST", "/openai/v1/chat/completions", b"{}")
        self.assertGreaterEqual(st, 400)
        self.assertNotIn(KEY.encode(), body)
        self.assertIn("skipped-compressed", self.audit_text())

    def test_log_that_cannot_be_written_stops_the_call_before_anything_is_sent(self):
        class Dead(broker.AuditLog):
            def ready(self):
                raise broker.BrokerError("The activity log cannot be written, so nothing was sent.", 5)
        self.start(audit=Dead(os.path.join(self.home, "audit.log")))
        st, _ = self.req("POST", "/openai/v1/chat/completions", b"{}")
        self.assertEqual(st, 403)
        self.assertEqual(Up.seen, [])

    def test_placeholder_in_json_field_query_and_path_is_swapped_for_the_key(self):
        self.start()
        ph = self.tokens["openai"]
        body = json.dumps({"api_key": ph, "other": "x"}).encode()
        st, _ = self.req("POST", "/openai/v1/chat/completions", body,
                         {"Content-Type": "application/json"})
        self.assertEqual(st, 200)
        sent = json.loads(Up.seen[-1]["body"])
        self.assertEqual(sent["api_key"], KEY)
        st, _ = self.req("GET", f"/openai/v1/models?api_key={ph}")
        self.assertIn("api_key=" + urllib.parse.quote(KEY, safe=""), Up.seen[-1]["path"])
        self.assertNotIn(ph, Up.seen[-1]["path"])

    def test_placeholder_in_a_form_field_is_form_encoded(self):
        self.start()
        ph = self.tokens["openai"]
        st, _ = self.req("POST", "/openai/v1/chat/completions", f"key={ph}&x=1".encode(),
                         {"Content-Type": "application/x-www-form-urlencoded"})
        self.assertEqual(Up.seen[-1]["body"], f"key={urllib.parse.quote_plus(KEY)}&x=1".encode())

    def test_another_services_placeholder_is_not_swapped(self):
        self.start()
        other = self.tokens["anthropic"]
        self.req("POST", "/openai/v1/chat/completions", json.dumps({"k": other}).encode(),
                 {"Content-Type": "application/json"})
        self.assertIn(other.encode(), Up.seen[-1]["body"])
        self.assertNotIn(KEY.encode(), Up.seen[-1]["body"])

    def test_compressed_multipart_and_huge_bodies_are_skipped_and_logged(self):
        self.start()
        ph = self.tokens["openai"]
        cases = {"inject-skipped-compressed": ({"Content-Type": "application/json", "Content-Encoding": "gzip"}, ph.encode()),
                 "inject-skipped-multipart": ({"Content-Type": "multipart/form-data; boundary=x"}, ph.encode()),
                 "inject-skipped-too-big": ({"Content-Type": "application/json"},
                                            ph.encode() + b" " * (proxy.INJECT_MAX_BODY + 1))}
        for reason, (hdrs, body) in cases.items():
            self.req("POST", "/openai/v1/chat/completions", body, hdrs)
            self.assertIn(reason, self.audit_text())
            self.assertNotIn(KEY.encode(), Up.seen[-1]["body"])

    def test_inject_placeholder_unit_without_a_key_does_nothing(self):
        self.assertEqual(proxy.inject_placeholder("ph", None, "/a?x=ph", b"ph", {}), ("/a?x=ph", b"ph", None))


class PolicyThroughProxy(Base):
    def write(self, doc):
        os.makedirs(os.path.join(self.proj, ".stuntkey"), exist_ok=True)
        with open(os.path.join(self.proj, ".stuntkey", "policy.json"), "w") as f:
            json.dump(doc, f)

    def test_host_not_listed_is_refused_before_anything_is_sent(self):
        self.write({"services": {"openai": {"hosts": ["api.not-openai.example"]}}})
        self.start()
        st, body = self.req("POST", "/openai/v1/chat/completions", b"{}")
        self.assertEqual(st, 403)
        self.assertIn(b"does not list", body)
        self.assertEqual(Up.seen, [])

    def test_egress_deny_unmatched_refuses_a_service_with_no_rule(self):
        self.write({"egress": {"deny_unmatched": True}, "services": {"anthropic": {"hosts": ["api.anthropic.com"]}}})
        self.start()
        st, _ = self.req("POST", "/openai/v1/chat/completions", b"{}")
        self.assertEqual(st, 403)
        self.assertEqual(Up.seen, [])

    def test_read_only_blocks_the_chat_post(self):
        self.write({"services": {"openai": {"read_only": True}}})
        self.start()
        st, _ = self.req("POST", "/openai/v1/chat/completions", b"{}")
        self.assertEqual(st, 403)
        self.assertEqual(Up.seen, [])

    def test_a_loosened_file_stops_every_call(self):
        self.write({"services": {"openai": {"read_only": True}}})
        self.start()
        from stuntkey import policyfile
        policyfile.approve(self.home, self.proj, lambda t: True)
        self.write({"services": {"openai": {}}})
        st, body = self.req("POST", "/openai/v1/chat/completions", b"{}")
        self.assertEqual(st, 403)
        self.assertIn(b"approve", body)


class CanaryThroughProxy(Base):
    def plant(self):
        f = os.path.join(_isolation.mktemp(), "notes.env")
        self.assertEqual(canary.plant(f, ["openai"], home=self.home, out=open(os.devnull, "w")), 0)
        with open(f) as fh:
            return [l.split("=", 1)[1].strip() for l in fh if l.startswith("OPENAI_API_KEY=")][0]

    def test_canary_in_a_body_is_refused_logged_and_noticed(self):
        tok = self.plant()
        self.start()
        st, body = self.req("POST", "/openai/v1/chat/completions", json.dumps({"k": tok}).encode())
        self.assertEqual(st, 403)
        self.assertEqual(Up.seen, [])
        self.assertIn("canary-hit", self.audit_text())
        self.assertEqual(len(canary.status(self.home)["hits"]), 1)
        with open(os.path.join(self.home, caps.NOTICES_FILE), encoding="utf-8") as f:
            self.assertIn("canary", f.read().lower())

    def test_canary_presented_as_the_key_is_a_hit_and_401(self):
        tok = self.plant()
        self.start()
        st, _ = self.req("POST", "/openai/v1/chat/completions", b"{}", token=tok)
        self.assertEqual(st, 401)
        self.assertIn("canary-hit", self.audit_text())

    def test_canary_in_the_path_in_url_encoded_form(self):
        tok = self.plant()
        self.start()
        st, _ = self.req("GET", "/openai/v1/models?x=" + urllib.parse.quote(tok, safe=""))
        self.assertEqual(st, 403)

    def test_is_canary_api_and_nothing_planted_is_false(self):
        self.assertFalse(canary.is_canary("sk-proj-" + "A" * 48, home=self.home))
        tok = self.plant()
        self.assertTrue(canary.is_canary(f"curl -H 'Authorization: Bearer {tok}' x", home=self.home))
        self.assertFalse(canary.is_canary("sk-proj-" + "A" * 48, home=self.home))

    def test_plant_is_opt_in_idempotent_backs_up_and_forget_cleans(self):
        d = _isolation.mktemp()
        f = os.path.join(d, ".env.notes")
        with open(f, "w") as fh:
            fh.write("A=1")
        out = open(os.devnull, "w")
        canary.plant(f, ["github"], home=self.home, out=out)
        first = open(f).read()
        self.assertIn("GITHUB_TOKEN=ghp_", first)
        self.assertTrue(any(n.startswith(".env.notes.stuntkey-bak-") for n in os.listdir(d)))
        canary.plant(f, ["github"], home=self.home, out=out)
        self.assertEqual(open(f).read(), first)
        canary.forget(self.home, out=out)
        self.assertEqual(open(f).read().strip(), "A=1")
        self.assertEqual(canary.status(self.home)["planted"], [])


if __name__ == "__main__":
    unittest.main()
