"""Launch UX: four more built-in recipes (xai, deepseek, gitlab, serpapi).

Every address, header and status code below was read on the vendor's own page on
2026-12-04 (the page is named beside each fact). Nothing here uses the network:
each recipe is checked against a local http.server that answers like the vendor,
with a made-up key.

  xai       https://docs.grok.com/developers/rest-api-reference/inference/models
            (docs.x.ai/docs/api-reference redirects there): `curl -s
            https://api.x.ai/v1/models -H "Authorization: Bearer $XAI_API_KEY"`;
            key page https://console.x.ai/team/default/api-keys.
            https://docs.grok.com/developers/debugging : 401 "No authorization header
            or an invalid authorization token", 400 can mean "the API key is
            incorrect", 403 "Your API key or team doesn't have permission".
  deepseek  https://api-docs.deepseek.com/ : base https://api.deepseek.com, key page
            https://platform.deepseek.com/api_keys, `Authorization: Bearer
            ${DEEPSEEK_API_KEY}`. https://api-docs.deepseek.com/api/list-models :
            GET /models, 200. https://api-docs.deepseek.com/quick_start/error_codes :
            401 "Authentication fails due to the wrong API key".
  gitlab    https://docs.gitlab.com/api/rest/authentication/ : PRIVATE-TOKEN header,
            401 for a token that is not valid. https://docs.gitlab.com/api/users/ :
            GET /user. https://docs.gitlab.com/api/rest/ : the root is the host name,
            the path starts with /api/v4.
            https://docs.gitlab.com/user/profile/personal_access_tokens/ : the page
            /-/user_settings/personal_access_tokens and the click path.
            https://docs.gitlab.com/security/tokens/access_token_scopes/ : read_user.
            https://docs.gitlab.com/cli/authentication/ : GITLAB_TOKEN.
  serpapi   https://serpapi.com/account-api : GET https://serpapi.com/account.json
            with api_key, "free of charge ... not be counted toward your monthly
            quota". https://serpapi.com/api-status-and-error-codes : 401 "No valid
            API key provided", key page https://serpapi.com/manage-api-key.
            https://github.com/serpapi/serpapi-python : os.getenv("SERPAPI_KEY").

Left out because the vendor pages did not confirm a fixed, free, read-only GET:
slack (auth.test is POST), hubspot, shopify (one address per shop), exa (search
only, costs credits), firebase, and the Supabase project secret key (one address
per project, which a recipe cannot hold).
"""
import copy
import http.server
import json
import os
import threading
import unittest
import urllib.parse

import _isolation  # noqa: F401
from stuntkey import recipes, validate

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FAKE = "fake-" + "launch-ux-" + "0123456789abcdef"          # made up
LIMITED = "fake-" + "limited-" + "0123456789abcdef"         # made up

# slug: (env var, key page, check address, where the key goes, wrong-key code)
FACTS = {
    "xai": ("XAI_API_KEY", "https://console.x.ai/team/default/api-keys",
            "https://api.x.ai/v1/models", ("header", "Authorization", "Bearer "), 401),
    "deepseek": ("DEEPSEEK_API_KEY", "https://platform.deepseek.com/api_keys",
                 "https://api.deepseek.com/models", ("header", "Authorization", "Bearer "), 401),
    "gitlab": ("GITLAB_TOKEN", "https://gitlab.com/-/user_settings/personal_access_tokens",
               "https://gitlab.com/api/v4/user", ("header", "PRIVATE-TOKEN", ""), 401),
    "serpapi": ("SERPAPI_KEY", "https://serpapi.com/manage-api-key",
                "https://serpapi.com/account.json", ("query", "api_key", ""), 401),
}


def catalog():
    return recipes.load_recipes(recipes.RECIPES_DIR)


class Vendor:
    """A stand-in for the vendor on 127.0.0.1: 200 for FAKE, 403 for LIMITED, else `wrong`."""

    def __init__(self, path, where, wrong):
        kind, name, prefix = where
        seen = self.seen = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                url = urllib.parse.urlsplit(self.path)
                if kind == "header":
                    got = self.headers.get(name) or ""
                    got = got[len(prefix):] if got.startswith(prefix) else None
                else:
                    got = (urllib.parse.parse_qs(url.query).get(name) or [None])[0]
                seen.append((self.command, url.path))
                code = 404 if url.path != path else 200 if got == FAKE else 403 if got == LIMITED else wrong
                self.send_response(code)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"{}")

            def log_message(self, *_a):
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.05},
                         daemon=True).start()
        self.port = self.server.server_address[1]

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def local_spec(recipe, port):
    """A copy of the recipe's check, pointed at the stand-in (same path and query)."""
    spec = copy.deepcopy(recipe["validate"])
    url = urllib.parse.urlsplit(spec["url"])
    spec["url"] = urllib.parse.urlunsplit(("http", f"127.0.0.1:{port}", url.path, url.query, ""))
    return spec


class TheFourRecipes(unittest.TestCase):
    def test_they_are_built_in_and_valid(self):
        cat = catalog()
        for slug, (var, key_url, check, _where, _wrong) in FACTS.items():
            r = cat[slug]
            self.assertEqual(r["env_var"], var, slug)
            self.assertEqual(r["key_url"], key_url, slug)
            self.assertEqual(r["validate"]["url"], check, slug)
            self.assertEqual(r["validate"]["method"], "GET", slug)      # read only
            self.assertEqual(r["validate"]["expect"], [200], slug)
            self.assertTrue(r["docs"].startswith("https://"), slug)
            self.assertTrue(r["least_privilege"]["summary"], slug)
            self.assertNotIn("local", r, slug)

    def test_each_file_is_formatted_like_the_others(self):
        for slug in FACTS:
            path = os.path.join(recipes.RECIPES_DIR, slug + ".json")
            with open(path, encoding="utf-8") as f:
                text = f.read()
            self.assertEqual(text, json.dumps(json.loads(text), indent=2) + "\n", slug)
            self.assertEqual(json.loads(text)["service"], slug)

    def test_the_auth_shape_is_the_documented_one(self):
        cat = catalog()
        self.assertEqual(cat["xai"]["validate"]["auth"], {"type": "bearer"})
        self.assertEqual(cat["deepseek"]["validate"]["auth"], {"type": "bearer"})
        self.assertEqual(cat["gitlab"]["validate"]["auth"], {"type": "header", "header": "PRIVATE-TOKEN"})
        self.assertEqual(cat["serpapi"]["validate"]["auth"], {"type": "query", "param": "api_key"})
        self.assertEqual(cat["gitlab"]["scopes"], ["read_user"])

    def test_a_good_key_passes_and_a_wrong_key_is_rejected(self):
        cat = catalog()
        for slug, (_var, _key_url, check, where, wrong) in FACTS.items():
            vendor = Vendor(urllib.parse.urlsplit(check).path, where, wrong)
            try:
                spec = local_spec(cat[slug], vendor.port)
                good = validate.validate_key(spec, FAKE, timeout=5)
                self.assertTrue(good, slug)
                self.assertEqual(good.status, "valid", slug)
                bad = validate.validate_key(spec, "fake-wrong-key-000000", timeout=5)
                self.assertFalse(bad, slug)
                self.assertEqual({m for m, _p in vendor.seen}, {"GET"}, slug)
            finally:
                vendor.close()

    def test_xai_also_takes_400_as_a_wrong_key_and_403_as_real_but_limited(self):
        r = catalog()["xai"]
        self.assertEqual(sorted(r["validate"]["reject"]), [400, 401])
        vendor = Vendor("/v1/models", FACTS["xai"][3], 400)
        try:
            spec = local_spec(r, vendor.port)
            self.assertFalse(validate.validate_key(spec, "fake-wrong-key-000000", timeout=5))
            limited = validate.validate_key(spec, LIMITED, timeout=5)
            self.assertTrue(limited)
            self.assertEqual(limited.status, "limited")
        finally:
            vendor.close()

    def test_what_the_docs_did_not_confirm_is_said(self):
        cat = catalog()
        for slug in ("xai", "deepseek"):        # the click path was not on the pages read
            self.assertTrue(any(u.startswith("steps") for u in cat[slug]["unverified"]), slug)

    def test_the_serpapi_check_is_the_free_account_call(self):
        r = catalog()["serpapi"]
        self.assertEqual(urllib.parse.urlsplit(r["validate"]["url"]).path, "/account.json")
        self.assertTrue(any("free" in s for s in r["steps"]))

    def test_gitlab_says_it_is_for_gitlab_dot_com(self):
        r = catalog()["gitlab"]
        self.assertEqual(r["display"], "GitLab.com")
        self.assertTrue(any("server of your own" in s for s in r["steps"]))


class TheCountsInTheDocs(unittest.TestCase):
    def test_readme_and_guide_give_the_real_number(self):
        n = len([f for f in os.listdir(recipes.RECIPES_DIR) if f.endswith(".json")])
        self.assertEqual(n, len(catalog()))
        with open(os.path.join(REPO, "README.md"), encoding="utf-8") as f:
            self.assertIn(f"{n} services are built in", f.read())
        with open(os.path.join(REPO, "docs", "guide.md"), encoding="utf-8") as f:
            guide = f.read()
        self.assertIn(f"({n} built in)", guide)
        self.assertIn(f"Ships with {n} recipes", guide)

    def test_list_shows_them(self):
        import contextlib
        import io
        from stuntkey import cli
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(cli.main(["list"]), 0)
        for slug in FACTS:
            self.assertIn(slug, out.getvalue())


if __name__ == "__main__":
    unittest.main()
