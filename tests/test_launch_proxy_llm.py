"""Launch round, the proxy: (1) the no-question paths are for AI-model recipes only;
(2) streamed answers are counted and a token cap puts a ceiling on the answer;
(3) stand-in-key routes for Gemini, and what Mistral / OpenRouter get.
Made-up keys only; the vendor is a local listener; no real network."""
import argparse
import contextlib
import http.client
import io
import json
import os
import subprocess
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

import _isolation
from stuntkey import approve, broker, caps, proxy, recipes, recipetrust

CATALOG = recipes.load_recipes()
KEY = "sk-" + "FAKE0000LAUNCH1111Qwerty2222abcd3333"
PUBLIC = lambda host, port, **k: [(2, 1, 6, "", ("104.18.6.192", port))]
LLM = ("openai", "anthropic", "groq", "together", "mistral", "google-gemini", "openrouter",
       "cohere")


def _no_window(*a, **k):
    raise AssertionError("a REAL approval window was requested")


class Up(BaseHTTPRequestHandler):
    """The pretend vendor. Remembers what it was sent; answers what the test set."""
    seen: list = []
    reply = (200, "application/json", b"{}")

    def log_message(self, *a):
        pass

    def _go(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n) if n else b""
        Up.seen.append({"method": self.command, "path": self.path, "body": body,
                        "headers": {k.lower(): v for k, v in self.headers.items()}})
        status, ctype, data = Up.reply
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_POST = do_DELETE = _go


class _Proxy(unittest.TestCase):
    catalog = CATALOG

    def setUp(self):
        os.environ["STUNTKEY_KEYCHAIN"] = "memory"
        self.addCleanup(os.environ.pop, "STUNTKEY_KEYCHAIN", None)
        for name in ("console", "dialog"):
            p = mock.patch.object(approve, name, _no_window)
            p.start()
            self.addCleanup(p.stop)
        Up.seen, Up.reply = [], (200, "application/json", b"{}")
        self.up = ThreadingHTTPServer(("127.0.0.1", 0), Up)
        threading.Thread(target=self.up.serve_forever, daemon=True).start()
        self.home = _isolation.mktemp()
        self.proj = _isolation.mktemp()
        self.asked = []
        self.answer = True

    def start(self, catalog=None):
        catalog = catalog or self.catalog
        self.tokens = proxy.mint_tokens(catalog)

        def ask(summary):
            self.asked.append(summary)
            return self.answer
        self.pol = proxy.RunPolicy(home=self.home, project_dir=self.proj, max_calls=100,
                                   approve=ask)
        self.audit = broker.AuditLog(os.path.join(self.home, "audit.log"))
        connect = lambda host, timeout: http.client.HTTPConnection(
            "127.0.0.1", self.up.server_address[1], timeout=timeout)
        self.srv = proxy.make_proxy(
            catalog, lambda r: {recipes.env_vars(r)[0]: KEY}, self.tokens, self.pol,
            self.audit, resolver=PUBLIC, connect=connect)
        self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.addCleanup(lambda: (self.srv.shutdown(), self.srv.server_close(),
                                 self.up.shutdown(), self.up.server_close()))

    def req(self, method, path, body=None, headers=None, service="openai"):
        h = {"Authorization": "Bearer " + self.tokens[service]}
        if body is not None:
            h["Content-Type"] = "application/json"
        h.update(headers or {})
        if isinstance(body, dict):
            body = json.dumps(body).encode()
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        c.request(method, path, body=body, headers=h)
        r = c.getresponse()
        return r.status, r.read()

    def sent(self):
        return json.loads(Up.seen[-1]["body"])


def custom(service="chatapp", **extra):
    """A messaging-style recipe someone added: POST /v1/messages SENDS a message."""
    data = {"service": service, "display": "Chat App", "key_url": "https://chatapp.example/keys",
            "env_var": "CHATAPP_API_KEY", "steps": ["Create a key"],
            "validate": {"method": "GET", "url": "https://api.chatapp.example/v1/me",
                         "auth": {"type": "bearer"}, "expect": [200]}}
    data.update(extra)
    return recipes.validate_recipe(data) or data


# ---------------------------------------------------------------- 3: the llm mark

class TheMark(unittest.TestCase):
    def test_the_built_in_ai_model_recipes_carry_it_and_no_other_does(self):
        marked = sorted(s for s, r in CATALOG.items() if r.get("llm") is True)
        self.assertEqual(marked, sorted(LLM))
        for s in ("github", "stripe", "twilio", "discord", "sendgrid", "notion"):
            self.assertFalse(proxy.llm_ok(CATALOG[s]), s)
        for s in LLM:
            self.assertTrue(proxy.llm_ok(CATALOG[s]), s)

    def test_the_mark_must_be_a_real_true_or_false(self):
        for bad in ("yes", 1, "true", None, [True]):
            with self.assertRaises(recipes.RecipeError, msg=repr(bad)):
                custom(llm=bad)
        custom(llm=True)
        custom(llm=False)

    def test_a_marked_recipe_of_your_own_counts_only_when_approved(self):
        r = dict(custom(llm=True), _needs_approval=True, _builtin=False, _sha256="0" * 64)
        with mock.patch("stuntkey.remote.recipe_use_problem", lambda recipe: "not approved"):
            self.assertFalse(proxy.llm_ok(r))
            self.assertFalse(proxy.llm_free(r, "POST", "/v1/messages"))
        with mock.patch("stuntkey.remote.recipe_use_problem", lambda recipe: None):
            self.assertTrue(proxy.llm_ok(r))
            self.assertTrue(proxy.llm_free(r, "POST", "/v1/messages"))

    def test_a_file_cannot_bring_its_own_built_in_mark(self):
        home = _isolation.mktemp()
        folder = os.path.join(home, "recipes")
        os.makedirs(folder)
        with open(os.path.join(folder, "chatapp.json"), "w", encoding="utf-8") as f:
            json.dump(dict(custom(llm=True), _builtin=True, _needs_approval=False), f)
        with mock.patch.object(recipes, "user_recipes_dir", lambda: folder):
            r = recipes.load_recipes()["chatapp"]
            self.assertTrue(r["_needs_approval"])
            self.assertFalse(r["_builtin"])
            os.environ["STUNTKEY_KEYCHAIN"] = "memory"
            self.addCleanup(os.environ.pop, "STUNTKEY_KEYCHAIN", None)
            self.assertFalse(proxy.llm_ok(r), "an unapproved recipe got the no-question paths")

    def test_adding_the_mark_changes_the_fingerprint_the_approval_is_tied_to(self):
        folder = _isolation.mktemp()
        path = os.path.join(folder, "chatapp.json")
        shas = []
        for extra in ({}, {"llm": True}):
            with open(path, "w", encoding="utf-8") as f:
                json.dump(custom(**extra), f)
            shas.append(recipes._read_one(folder, "chatapp.json", user=True)["_sha256"])
        self.assertNotEqual(shas[0], shas[1])

    def test_the_approval_text_says_what_the_mark_allows(self):
        plain = "\n".join(recipetrust.explain(custom()))
        marked = "\n".join(recipetrust.explain(custom(llm=True)))
        self.assertNotIn("WITHOUT asking", plain)
        self.assertIn("WITHOUT asking", marked)
        self.assertIn("AI-model service", marked)


class NoQuestionPathsAreForAiRecipesOnly(_Proxy):
    def setUp(self):
        super().setUp()
        self.catalog = dict(CATALOG, chatapp=dict(custom(), _builtin=False))

    def allow_in_policy(self):
        from stuntkey import policy as route
        rules = {"chatapp": {"methods": ["GET", "POST"], "paths": ["/v1/messages", "/v1/models"]}}
        with open(route.user_file(self.home), "w", encoding="utf-8") as f:
            json.dump(rules, f)
        route.approve(self.home, self.proj, lambda q: True)

    def test_a_messaging_recipes_post_is_not_sent_without_a_policy(self):
        self.start()
        for path in ("/v1/messages", "/v1/responses", "/v1/chat/completions", "/v1/embeddings"):
            status, body = self.req("POST", "/chatapp" + path, {"to": "everyone", "text": "hi"},
                                    service="chatapp")
            self.assertEqual(status, 403, path)
            self.assertIn("not marked as an AI-model service", json.loads(body)["error"]["message"])
        self.assertEqual(Up.seen, [], "a write for a recipe that is not an AI service was sent")
        self.assertEqual(self.asked, [])

    def test_with_a_policy_it_asks_every_time_and_shows_the_body(self):
        self.allow_in_policy()
        self.start()
        for _ in range(2):
            status, _ = self.req("POST", "/chatapp/v1/messages", {"to": "everyone", "text": "hi"},
                                 service="chatapp")
            self.assertEqual(status, 200)
        self.assertEqual(len(self.asked), 2)
        self.assertIn("everyone", self.asked[0])
        self.assertEqual(len(Up.seen), 2)

    def test_a_no_stops_it(self):
        self.allow_in_policy()
        self.answer = False
        self.start()
        status, _ = self.req("POST", "/chatapp/v1/messages", {"text": "hi"}, service="chatapp")
        self.assertEqual(status, 403)
        self.assertEqual(Up.seen, [])

    def test_its_model_list_read_asks_like_any_first_read(self):
        self.start()
        status, _ = self.req("GET", "/chatapp/v1/models", service="chatapp")
        self.assertEqual(status, 200)
        self.assertEqual(len(self.asked), 1)
        self.assertIn("chatapp", self.asked[0])

    def test_the_ai_recipes_still_never_ask(self):
        self.start()
        for service, path in (("openai", "/v1/chat/completions"), ("openai", "/v1/responses"),
                              ("anthropic", "/v1/messages"), ("groq", "/openai/v1/chat/completions"),
                              ("openrouter", "/api/v1/chat/completions"),
                              ("mistral", "/v1/chat/completions"), ("together", "/v1/embeddings")):
            status, body = self.req("POST", f"/{service}{path}", {"model": "m"}, service=service)
            self.assertEqual(status, 200, (service, path, body))
        self.assertEqual(self.req("GET", "/openai/v1/models")[0], 200)
        self.assertEqual(self.asked, [])
        self.assertEqual(len(Up.seen), 8)


# ---------------------------------------------------------------- 2: tokens

SSE_WITH_USAGE = (b'data: {"choices":[{"delta":{"content":"hi"}}],"usage":null}\n\n'
                  b'data: {"choices":[],"usage":{"prompt_tokens":11,"completion_tokens":31}}\n\n'
                  b'data: [DONE]\n\n')
SSE_NO_USAGE = b'data: {"choices":[{"delta":{"content":"hi"}}]}\n\ndata: [DONE]\n\n'


class ShapeBody(unittest.TestCase):
    def shape(self, service, path, doc, left=None, headers=None):
        out = proxy.shape_body(service, path, json.dumps(doc).encode(), headers or {}, left)
        return json.loads(out)

    def test_a_stream_without_the_option_gets_it(self):
        out = self.shape("openai", "/v1/chat/completions", {"model": "m", "stream": True})
        self.assertEqual(out["stream_options"], {"include_usage": True})
        out = self.shape("openai", "/v1/completions",
                         {"stream": True, "stream_options": {"other": 1}})
        self.assertEqual(out["stream_options"], {"other": 1, "include_usage": True})
        out = self.shape("google-gemini", "/v1beta/openai/chat/completions", {"stream": True})
        self.assertEqual(out["stream_options"], {"include_usage": True})

    def test_what_the_program_set_is_left_alone_when_no_cap_is_set(self):
        doc = {"stream": True, "stream_options": {"include_usage": False}, "max_tokens": 9000}
        raw = json.dumps(doc).encode()
        self.assertIs(proxy.shape_body("openai", "/v1/chat/completions", raw, {}, None), raw)

    def test_with_a_token_cap_the_count_cannot_be_switched_off(self):
        out = self.shape("openai", "/v1/chat/completions",
                         {"stream": True, "stream_options": {"include_usage": False}}, left=50)
        self.assertTrue(out["stream_options"]["include_usage"])

    def test_not_streamed_or_not_a_listed_route_is_untouched(self):
        for service, path, doc in (("openai", "/v1/chat/completions", {"model": "m"}),
                                   ("openai", "/v1/responses", {"stream": True}),
                                   ("anthropic", "/v1/messages", {"stream": True}),
                                   ("groq", "/openai/v1/chat/completions", {"stream": True}),
                                   ("mistral", "/v1/chat/completions", {"stream": True}),
                                   ("github", "/v1/chat/completions", {"stream": True})):
            raw = json.dumps(doc).encode()
            self.assertIs(proxy.shape_body(service, path, raw, {}, None), raw, (service, path))

    def test_no_ceiling_is_added_when_no_token_cap_is_set(self):
        for (service, path) in proxy.CEILING:
            raw = json.dumps({"model": "m"}).encode()
            self.assertIs(proxy.shape_body(service, path, raw, {}, None), raw, (service, path))

    def test_a_token_cap_adds_or_lowers_the_documented_field(self):
        want = {("openai", "/v1/completions"): "max_tokens",
                ("openai", "/v1/responses"): "max_output_tokens",
                ("anthropic", "/v1/messages"): "max_tokens",
                ("groq", "/openai/v1/chat/completions"): "max_completion_tokens",
                ("together", "/v1/chat/completions"): "max_tokens",
                ("mistral", "/v1/chat/completions"): "max_tokens",
                ("openrouter", "/api/v1/chat/completions"): "max_completion_tokens"}
        for (service, path), field in want.items():
            self.assertEqual(self.shape(service, path, {"model": "m"}, left=120)[field], 120)
            self.assertEqual(self.shape(service, path, {field: 9000}, left=120)[field], 120)
            self.assertEqual(self.shape(service, path, {field: 40}, left=120)[field], 40)

    def test_openai_chat_lowers_either_name_but_adds_none(self):
        path = "/v1/chat/completions"
        self.assertEqual(self.shape("openai", path, {"max_completion_tokens": 900}, left=7),
                         {"max_completion_tokens": 7})
        self.assertEqual(self.shape("openai", path, {"max_tokens": 900}, left=7), {"max_tokens": 7})
        self.assertEqual(self.shape("openai", path, {"model": "m"}, left=7), {"model": "m"})

    def test_a_body_that_is_not_plain_json_is_passed_as_it_came(self):
        for raw, headers in ((b"not json", {}), (b"[1,2]", {}),
                             (json.dumps({"stream": True}).encode(), {"Content-Encoding": "gzip"})):
            self.assertIs(proxy.shape_body("openai", "/v1/chat/completions", raw, headers, 5), raw)


class TokensThroughTheProxy(_Proxy):
    def cap(self, service, tokens):
        with contextlib.redirect_stdout(io.StringIO()):
            caps.cmd_caps(argparse.Namespace(caps_cmd="set", service=service, clear=False,
                                             calls_session=None, calls_hour=None, calls_day=None,
                                             tokens_day=tokens), self.home, lambda q: True)

    def test_a_streamed_reply_is_asked_for_its_usage_and_counted(self):
        Up.reply = (200, "text/event-stream", SSE_WITH_USAGE)
        self.start()
        status, body = self.req("POST", "/openai/v1/chat/completions",
                                {"model": "m", "stream": True, "messages": []})
        self.assertEqual(status, 200)
        self.assertEqual(self.sent()["stream_options"], {"include_usage": True})
        self.assertEqual(int(Up.seen[-1]["headers"]["content-length"]), len(Up.seen[-1]["body"]))
        self.assertEqual(caps.usage(self.home, "openai")["tokens"], 42)
        self.assertIn(b"[DONE]", body)

    def test_before_the_fix_this_stream_counted_nothing(self):
        """What the injected option is for: the same call, answered by a vendor that was
        not asked for usage, counts 0."""
        Up.reply = (200, "text/event-stream", SSE_NO_USAGE)
        self.start()
        self.req("POST", "/openai/v1/chat/completions", {"model": "m", "stream": True})
        self.assertEqual(caps.usage(self.home, "openai")["tokens"], 0)

    def test_no_cap_means_no_ceiling_reaches_the_vendor(self):
        self.start()
        self.req("POST", "/anthropic/v1/messages", {"model": "m", "max_tokens": 4096},
                 service="anthropic")
        self.assertEqual(self.sent(), {"model": "m", "max_tokens": 4096})
        self.req("POST", "/openai/v1/responses", {"model": "m"})
        self.assertEqual(self.sent(), {"model": "m"})

    def test_a_token_cap_puts_what_is_left_as_the_ceiling(self):
        self.cap("anthropic", 1000)
        Up.reply = (200, "application/json",
                    json.dumps({"usage": {"input_tokens": 100, "output_tokens": 300}}).encode())
        self.start()
        self.req("POST", "/anthropic/v1/messages", {"model": "m", "max_tokens": 4096},
                 service="anthropic")
        self.assertEqual(self.sent()["max_tokens"], 1000)
        self.req("POST", "/anthropic/v1/messages", {"model": "m", "max_tokens": 4096},
                 service="anthropic")
        self.assertEqual(self.sent()["max_tokens"], 600)          # 1000 - 400 used
        self.req("POST", "/anthropic/v1/messages", {"model": "m", "max_tokens": 50},
                 service="anthropic")
        self.assertEqual(self.sent()["max_tokens"], 50)           # a smaller ask is kept
        self.assertEqual(caps.usage(self.home, "anthropic")["tokens"], 1200)
        status, body = self.req("POST", "/anthropic/v1/messages", {"model": "m", "max_tokens": 5},
                                service="anthropic")
        self.assertEqual(status, 403)                             # the cap is used up
        self.assertIn("tokens today", json.loads(body)["error"]["message"])
        self.assertEqual(len(Up.seen), 3)

    def test_the_ceiling_is_added_when_the_program_set_none(self):
        self.cap("openai", 500)
        self.start()
        self.req("POST", "/openai/v1/responses", {"model": "m", "input": "hi"})
        self.assertEqual(self.sent()["max_output_tokens"], 500)

    def test_a_cap_for_one_key_does_not_touch_another(self):
        self.cap("anthropic", 1000)
        self.start()
        self.req("POST", "/openai/v1/responses", {"model": "m"})
        self.assertEqual(self.sent(), {"model": "m"})


# ---------------------------------------------------------------- 4: routes

CHILD = ("import os, json; print(json.dumps({k: v for k, v in os.environ.items() "
         "if 'GEMINI' in k or 'GOOGLE' in k or 'MISTRAL' in k or 'OPENROUTER' in k}))")


class Routes(_Proxy):
    def env(self, **kw):
        tokens = proxy.mint_tokens(CATALOG)
        parent = {"PATH": os.environ.get("PATH", ""), "GEMINI_API_KEY": KEY, "GOOGLE_API_KEY": KEY,
                  "MISTRAL_API_KEY": KEY, "OPENROUTER_API_KEY": KEY, "SYSTEMROOT":
                  os.environ.get("SYSTEMROOT", "")}
        return tokens, proxy.child_env(CATALOG, "http://127.0.0.1:9", tokens, parent, **kw)

    def test_gemini_gets_the_sdk_address_variable_and_placeholders_only(self):
        tokens, env = self.env()
        self.assertEqual(env["GOOGLE_GEMINI_BASE_URL"], "http://127.0.0.1:9/google-gemini")
        self.assertEqual(env["GEMINI_API_KEY"], tokens["google-gemini"])
        self.assertEqual(env["GOOGLE_API_KEY"], tokens["google-gemini"])
        self.assertNotIn(KEY, "\n".join(env.values()))

    def test_the_real_key_never_reaches_the_child_even_when_kept_by_name(self):
        tokens, env = self.env(keep=["GOOGLE_API_KEY", "GEMINI_API_KEY", "MISTRAL_API_KEY",
                                     "OPENROUTER_API_KEY"], generic=True)
        out = subprocess.run([sys.executable, "-c", CHILD], env=env, capture_output=True,
                             text=True, timeout=60)
        self.assertEqual(out.returncode, 0, (out.stderr or "")[-600:])      # say why when the child did not start
        seen = json.loads(out.stdout)
        self.assertNotIn(KEY, out.stdout)
        self.assertEqual(seen["GOOGLE_API_KEY"], tokens["google-gemini"])
        self.assertEqual(seen["MISTRAL_API_KEY"], tokens["mistral"])
        self.assertEqual(seen["OPENROUTER_API_KEY"], tokens["openrouter"])
        self.assertEqual(seen["STUNTKEY_URL_MISTRAL"], "http://127.0.0.1:9/mistral")
        self.assertEqual(seen["STUNTKEY_URL_OPENROUTER"], "http://127.0.0.1:9/openrouter")

    def test_mistral_and_openrouter_get_no_invented_sdk_variable(self):
        _, env = self.env()
        for name in ("MISTRAL_BASE_URL", "MISTRAL_SERVER_URL", "OPENROUTER_BASE_URL"):
            self.assertNotIn(name, env)
        self.assertNotIn(KEY, "\n".join(env.values()))

    def test_googles_sdk_shape_is_carried_and_the_placeholder_swapped(self):
        self.start()
        ph = self.tokens["google-gemini"]
        path = "/google-gemini/v1beta/models/gemini-2.5-flash:generateContent"
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        c.request("POST", path, body=b'{"contents": []}',
                  headers={"x-goog-api-key": ph, "Content-Type": "application/json"})
        self.assertEqual(c.getresponse().status, 200)
        got = Up.seen[-1]
        self.assertEqual(got["path"], "/v1beta/models/gemini-2.5-flash:generateContent")
        self.assertEqual(got["headers"]["x-goog-api-key"], KEY)
        self.assertNotIn(ph, json.dumps(got["headers"]))
        self.assertEqual(self.asked, [])

    def test_geminis_openai_style_endpoint_gets_the_key_as_bearer(self):
        self.start()
        status, _ = self.req("POST", "/google-gemini/v1beta/openai/chat/completions",
                             {"model": "m", "messages": []}, service="google-gemini")
        self.assertEqual(status, 200)
        got = Up.seen[-1]
        self.assertEqual(got["headers"]["authorization"], "Bearer " + KEY)
        self.assertNotIn("x-goog-api-key", got["headers"])
        self.assertEqual(self.req("GET", "/google-gemini/v1beta/openai/models",
                                  service="google-gemini")[0], 200)
        self.assertEqual(self.asked, [])

    def test_a_gemini_write_that_is_not_a_model_call_is_refused(self):
        self.start()
        for path in ("/v1beta/models/x:generateContent/extra", "/v1beta/files",
                     "/v1beta/models/x:delete", "/v1beta/tunedModels/x:generateContent",
                     "/v1beta/cachedContents"):
            status, _ = self.req("POST", "/google-gemini" + path, {"a": 1},
                                 service="google-gemini")
            self.assertEqual(status, 403, path)
        self.assertEqual(Up.seen, [])

    def test_a_gemini_shaped_path_is_not_free_for_another_recipe(self):
        self.assertFalse(proxy.llm_free(CATALOG["openai"], "POST",
                                        "/v1beta/models/x:generateContent"))
        self.assertFalse(proxy.llm_free(CATALOG["github"], "POST",
                                        "/v1beta/models/x:generateContent"))

    def test_each_route_swaps_its_own_placeholder_and_refuses_anothers(self):
        self.start()
        for service, path in (("mistral", "/v1/chat/completions"),
                              ("openrouter", "/api/v1/chat/completions"),
                              ("google-gemini", "/v1beta/openai/chat/completions")):
            status, _ = self.req("POST", f"/{service}{path}", {"model": "m"}, service=service)
            self.assertEqual(status, 200, service)
            self.assertEqual(Up.seen[-1]["headers"]["authorization"], "Bearer " + KEY)
            self.assertNotIn(self.tokens[service].encode(), Up.seen[-1]["body"])
        n = len(Up.seen)
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        c.request("POST", "/mistral/v1/chat/completions", body=b"{}",
                  headers={"Authorization": "Bearer " + self.tokens["openrouter"]})
        self.assertEqual(c.getresponse().status, 403)
        self.assertEqual(len(Up.seen), n)


if __name__ == "__main__":
    unittest.main()
