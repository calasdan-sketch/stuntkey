"""`stuntkey proxy -- <command>`: run a program that talks to AI APIs through
the broker, without ever giving it a key.

The program gets base-URL variables pointing at a loopback server
(OPENAI_BASE_URL=http://127.0.0.1:P/openai/v1, ...) and *_API_KEY set to a
random session token. That token is only the proxy's password; the real key
is added by the proxy and never enters the program's environment. There is
no TLS interception: the program speaks plain HTTP to 127.0.0.1, the proxy
speaks HTTPS to the recipe's own host.

Per request: /<service>/<path> picks the recipe (the host comes from the
recipe); the route policy, kill switch and caps are checked; POST and other
writes go only to the usual LLM endpoints unless stuntkey.policy allows more;
the client's
own credential headers are dropped and only a short list of headers passes
either way; the answer is streamed back through the Scrubber; one line goes
to the activity log. If the proxy dies, the program's calls fail (its base
URL points at a closed port): fail closed.

WHEN THE PERSON IS ASKED (round 12; this closes the hole where the proxy
returned `GET /github/user` with the real key and no question, bypassing the
MCP "first use" window and the "3 refusals" stop):
  * AI-model calls stay prompt-free, as documented: the usual POST endpoints
    (SAFE_WRITES: chat, responses, messages, embeddings) and reading the model
    list (MODEL_READS). A consent window cannot show a long prompt, and these
    are the whole point of the proxy. ONLY for a recipe marked `"llm": true`
    (llm_ok): the built-in AI-model recipes, or a recipe of your own that says
    so AND that you approved with `stuntkey recipe approve` (the approval is
    tied to the file's bytes, so adding the mark later needs a new approval,
    and the approval text names the mark). For any other recipe `POST
    /v1/messages` is just a write: refused unless stuntkey.policy allows it,
    and then asked every time.
  * Everything else is NOT prompt-free:
      - the first READ (GET/HEAD) to any other path of a service asks ONCE per
        service+host, like the MCP path ("First use of ..."). A yes is
        remembered for this proxy run only (Policy.approved_hosts, in memory,
        never written to disk), and covers reads only;
      - a WRITE to any other path (only possible when a policy file allows it)
        asks for EVERY request and shows the body, like the MCP path.
  * Asking goes through Policy.ask, so the same stop applies: after 3 refusals
    no more windows open and every such request is refused for the rest of
    the run. With no way to ask (no window, STUNTKEY_NO_WINDOW=1) the answer is
    NO. A refusal does not spend any cap.
  * The first-time host and every refusal leave a plain line in the notices
    file (caps.notice) that `stuntkey caps show` prints.

PLACEHOLDERS AND SESSIONS (round 14): each service gets its OWN placeholder per run,
sk_ph_<service>_<random> (mint_tokens). It is accepted only for that service; used for
another one it is refused and written to the activity log. Every run also has a signed
session file (stuntkey/session.py) with a time limit (`--ttl`, default 8 hours) that
`stuntkey revoke` and `stuntkey sessions` manage; `--max-calls N` caps a run. What a
placeholder does NOT prevent: a program running as you can still ask the computer's
keychain for a key itself, or delete the sessions folder. It stops a leaked
environment from working for other services, after the run, or once revoked.

What the program gets in its environment: an ALLOW-LIST (see ALLOW_ENV), not a
copy of yours. PATH, Windows system folders, home and temp folders, language
and terminal settings, Python/Node basics and certificate-file settings pass;
every other name stays behind, and a secret-looking name (*_TOKEN, *_KEY,
*_SECRET, *_PASSWORD, AWS_*, GITHUB_*, ...) passes only if a person names it
with `--keep-env NAME` (function: keep_names / child_env(keep=...)) or
STUNTKEY_KEEP_ENV. A key for a brokered service never passes, named or not.

What is and is not covered (honest list):
  * Covered, no key in the program: any program that can be pointed at a plain
    http://127.0.0.1 base URL. The four SDKs with known variables get them
    automatically; `--map NAME=service[/path]` does it for any other program
    that reads its address from a variable; `--generic` hands out a placeholder
    key plus STUNTKEY_URL_<SERVICE> for every carryable service. The proxy swaps
    the placeholder for the real key, only for that service's own host, and the
    route policy, kill switch and spending caps apply to every call.
  * Not covered: a program that talks HTTPS straight to a vendor with its own
    key. That needs a stuntkey-made certificate installed on your machine (a
    man-in-the-middle), which is a bigger risk than the problem; it is
    deliberately NOT built. `--tunnel` / `--allow-host` set HTTPS_PROXY to a
    tunnel that connects only to a fixed host list (the AI services plus hosts
    you add) and refuses everything else, which limits where a program that
    honours HTTPS_PROXY can send things; it cannot add a key, scrub, or count
    tokens inside the encrypted stream (each tunnel counts as one call against
    the call caps). A program that ignores HTTPS_PROXY is not stopped by it.
"""
from __future__ import annotations

import base64
import contextlib
import hmac
import http.client
import json
import os
import re
import secrets
import selectors
import socket
import subprocess
import sys
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler

from . import broker, caps, httpd, ostext
from . import session as session_mod
from . import policy as route
from . import recipes as recipes_mod
from . import validate as _v
from .scrub import Scrubber, loosely_contains

# SDK base-URL variables checked against each official SDK's _client.py
# (openai-python, anthropic-sdk-python, groq-python, together-py), with the
# suffix that makes the SDK's own paths land on the recipe host's paths.
ENV = {"openai": ("OPENAI_BASE_URL", "/openai/v1"),
       "anthropic": ("ANTHROPIC_BASE_URL", "/anthropic"),
       "groq": ("GROQ_BASE_URL", "/groq"),
       "together": ("TOGETHER_BASE_URL", "/together"),
       # Google's own SDK (google-genai) reads GOOGLE_GEMINI_BASE_URL when no base URL is
       # passed in code, and adds /v1beta/models/... itself. Read on 2026-12-04 in
       # https://raw.githubusercontent.com/googleapis/python-genai/v3.1.0/google/genai/_base_url.py
       "google-gemini": ("GOOGLE_GEMINI_BASE_URL", "/google-gemini")}
# More names an SDK reads its KEY from, beside the recipe's own variable: they get the
# placeholder too. google-genai: "Set the GEMINI_API_KEY or GOOGLE_API_KEY ... if both
# are set, GOOGLE_API_KEY takes precedence" (README of python-genai v3.1.0, same date).
EXTRA_KEY_VARS = {"google-gemini": ("GOOGLE_API_KEY",)}
# No variable is set for Mistral or OpenRouter, because their official SDKs read none for
# the address (checked 2026-12-04: Mistral's client-python README lists only the
# `server_url` argument, https://github.com/mistralai/client-python/blob/main/README.md ;
# OpenRouter's Python SDK page names only OPENROUTER_API_KEY,
# https://openrouter.ai/docs/sdks/python). They are carried at /mistral/... and
# /openrouter/...: `--generic` gives the placeholder key plus STUNTKEY_URL_MISTRAL /
# STUNTKEY_URL_OPENROUTER to pass in code, e.g.
#   Mistral(server_url=os.environ["STUNTKEY_URL_MISTRAL"])
#   OpenAI(base_url=os.environ["STUNTKEY_URL_OPENROUTER"] + "/api/v1")
# and `--map NAME=mistral` does it for a program that reads its address from NAME.
EXTRA_DROP = ("ANTHROPIC_AUTH_TOKEN",)     # makes the Anthropic SDK send its own Bearer

SAFE_WRITES = {"/v1/chat/completions", "/v1/completions", "/v1/responses",
               "/v1/messages", "/v1/messages/count_tokens", "/v1/embeddings",
               "/openai/v1/chat/completions", "/openai/v1/embeddings",
               "/api/v1/chat/completions",
               # Gemini's OpenAI-compatible endpoint (base .../v1beta/openai/):
               # https://ai.google.dev/gemini-api/docs/openai
               "/v1beta/openai/chat/completions", "/v1beta/openai/embeddings"}
# reading the list of AI models is also prompt-free (the SDKs do it on start)
MODEL_READS = ("/v1/models", "/openai/v1/models", "/api/v1/models",
               "/v1beta/openai/models", "/v1beta/models")
# Writes whose path holds the model's name, per service. Gemini's own API: "post
# https://generativelanguage.googleapis.com/v1beta/{model=models/*}:generateContent" and
# :streamGenerateContent (https://ai.google.dev/api/generate-content), :countTokens
# (https://ai.google.dev/api/tokens), :embedContent and :batchEmbedContents
# (https://ai.google.dev/api/embeddings).
SERVICE_WRITES = {"google-gemini": re.compile(
    r"/v1beta/models/[A-Za-z0-9][A-Za-z0-9._-]{0,99}:"
    r"(?:generateContent|streamGenerateContent|countTokens|embedContent|batchEmbedContents)\Z")}
# A route that wants the key in another place than the recipe's check call. Gemini's
# OpenAI-compatible endpoint is documented with `Authorization: Bearer $GEMINI_API_KEY`
# (https://ai.google.dev/gemini-api/docs/openai); the recipe's own call uses x-goog-api-key.
ROUTE_AUTH = {"google-gemini": ("/v1beta/openai/", {"type": "bearer"})}

# ---- token caps: what each vendor documents (checked 2026-12-04) -------------------
# A streamed OpenAI-style answer reports its token count only when asked to; the proxy
# asks when the program did not, for the routes whose vendor documents the field:
#   OpenAI chat: `stream_options` has `include_usage`; "an extra chunk will be streamed
#     as the final chunk" with the usage (https://developers.openai.com/api/reference/resources/chat/subresources/completions/streaming-events/
#     and https://developers.openai.com/cookbook/examples/how_to_stream_completions)
#   OpenAI completions: "stream_options ... an additional chunk will be streamed before
#     the data: [DONE] message" (https://developers.openai.com/api/reference/resources/completions/methods/create/)
#   Gemini OpenAI-compatible: the page's own example sets stream_options include_usage
#     (https://ai.google.dev/gemini-api/docs/openai)
# NOT injected: OpenAI /v1/responses (its stream ends with the usage anyway; no such
# field), Anthropic (always reports usage), OpenRouter ("Deprecated: This field has no
# effect. Full usage details are always included."), Groq, Together and Mistral (their
# reference pages do not list include_usage).
USAGE_STREAM = {("openai", "/v1/chat/completions"), ("openai", "/v1/completions"),
                ("google-gemini", "/v1beta/openai/chat/completions")}
# The output ceiling, used ONLY when a token cap is set for the key: (fields a program
# may have set: each is lowered to what is left of the cap; the field to add when it set
# none, or None when the vendor's page did not settle which one is safe to add).
#   OpenAI chat: both names appear on its pages; which to add for every model was not
#     confirmed, so a field is lowered but never added.
#   OpenAI completions: max_tokens (same page as above). OpenAI responses:
#     max_output_tokens (https://developers.openai.com/api/reference/resources/responses/methods/create/)
#   Anthropic: max_tokens, "The maximum number of tokens to generate before stopping."
#     (https://platform.claude.com/docs/en/api/messages/create.md)
#   Groq: max_completion_tokens; max_tokens is "Deprecated in favor of
#     max_completion_tokens" (https://console.groq.com/docs/api-reference.md)
#   Together: max_tokens (https://docs.together.ai/reference/chat-completions)
#   Mistral: max_tokens (https://docs.mistral.ai/api/endpoint/chat)
#   OpenRouter: max_completion_tokens; max_tokens "deprecated, use max_completion_tokens"
#     (https://openrouter.ai/docs/api/api-reference/chat/send-chat-completion-request)
#   Gemini (OpenAI-compatible): its page names neither field, so none is set.
CEILING = {
    ("openai", "/v1/chat/completions"): (("max_completion_tokens", "max_tokens"), None),
    ("openai", "/v1/completions"): (("max_tokens",), "max_tokens"),
    ("openai", "/v1/responses"): (("max_output_tokens",), "max_output_tokens"),
    ("anthropic", "/v1/messages"): (("max_tokens",), "max_tokens"),
    ("groq", "/openai/v1/chat/completions"): (("max_completion_tokens", "max_tokens"),
                                              "max_completion_tokens"),
    ("together", "/v1/chat/completions"): (("max_tokens",), "max_tokens"),
    ("together", "/v1/completions"): (("max_tokens",), "max_tokens"),
    ("mistral", "/v1/chat/completions"): (("max_tokens",), "max_tokens"),
    ("openrouter", "/api/v1/chat/completions"): (("max_completion_tokens", "max_tokens"),
                                                 "max_completion_tokens"),
}
REQ_HEADERS = {"content-type", "accept", "anthropic-version", "anthropic-beta",
               "openai-beta", "idempotency-key"}
RESP_HEADERS = {"content-type", "retry-after", "request-id", "x-request-id"}
RESP_PREFIXES = ("x-ratelimit-", "anthropic-ratelimit-")
NO_PROXY_AUTH = {"oauth2_client_credentials", "aws_sigv4"}
MAX_BODY = 16_000_000          # a long chat history; nobody reviews it
MAX_CALLS = 5_000              # per run; per-key caps (caps.py defaults) are tighter
PER_MINUTE = 300
TUNNEL_IDLE = 300.0            # a tunnel with no bytes either way this long is closed
TUNNEL_SEND_TIMEOUT = 30.0     # one stuck write (peer not reading) cannot hold a thread
TUNNEL_MAX_SECONDS = 3600.0    # no tunnel lives longer than an hour
UPSTREAM_TIMEOUT = 300.0       # long model answers


# ---- the environment an AI-run program gets ---------------------------------------
#
# ALLOW-LIST, not block-list. The program starts with ONLY the names below
# (plus the proxy settings stuntkey itself sets, plus anything the person adds
# with STUNTKEY_KEEP_ENV or `--keep-env NAME`). Everything else in the parent
# environment is left behind, so a token the parent happens to hold
# (GITHUB_TOKEN, AWS_SECRET_ACCESS_KEY, NPM_TOKEN, DATABASE_PASSWORD, ...) never
# reaches the program by accident. A name that looks secret (*_TOKEN, *_KEY,
# *_SECRET, *_PASSWORD, AWS_*, GITHUB_*, ...) passes only when the person names
# it exactly. A key for a service stuntkey brokers never passes at all (the
# program gets the proxy's session password in its place). Allowed names whose
# VALUE holds a stored key or a text in a known key format are dropped too.
#
# Common developer tools keep working: git, python, pip, node and npm need
# PATH, the Windows system folders, HOME/USERPROFILE/APPDATA and temp folders,
# which are all on the list.
ALLOW_ENV = frozenset("""
PATH PATHEXT SYSTEMROOT SYSTEMDRIVE WINDIR COMSPEC OS
TEMP TMP TMPDIR HOME HOMEDRIVE HOMEPATH USERPROFILE APPDATA LOCALAPPDATA
PROGRAMDATA PROGRAMFILES PROGRAMFILES(X86) PROGRAMW6432
COMMONPROGRAMFILES COMMONPROGRAMFILES(X86) COMMONPROGRAMW6432
ALLUSERSPROFILE PUBLIC USERNAME USERDOMAIN COMPUTERNAME USER LOGNAME
PROCESSOR_ARCHITECTURE PROCESSOR_IDENTIFIER PROCESSOR_LEVEL PROCESSOR_REVISION
NUMBER_OF_PROCESSORS DRIVERDATA
LANG LANGUAGE LC_ALL LC_CTYPE LC_MESSAGES LC_COLLATE LC_TIME LC_NUMERIC LC_MONETARY
TERM COLORTERM NO_COLOR FORCE_COLOR SHELL PWD TZ
PYTHONIOENCODING PYTHONUTF8 PYTHONPATH PYTHONHOME PYTHONDONTWRITEBYTECODE
PYTHONUNBUFFERED PYTHONPYCACHEPREFIX VIRTUAL_ENV
NODE_PATH NODE_ENV
XDG_CONFIG_HOME XDG_DATA_HOME XDG_CACHE_HOME XDG_STATE_HOME XDG_RUNTIME_DIR
SSL_CERT_FILE SSL_CERT_DIR REQUESTS_CA_BUNDLE CURL_CA_BUNDLE NODE_EXTRA_CA_CERTS
""".split())
# proxy settings of the parent: passed on only when they carry no password
PARENT_PROXY = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY")
LOOPBACK = "127.0.0.1,localhost,::1"
KEEP_ENV_VAR = "STUNTKEY_KEEP_ENV"      # NAME,NAME (or ;-separated): extra names to pass
NEVER_ENV_PREFIX = ("STUNTKEY_",)       # stuntkey's own settings are not for the program
_SECRET_NAME = None


def looks_secret(name: str) -> bool:
    """Does the NAME look like it holds a secret? (A plain-words guard: such a
    name is passed on only when the person names it exactly.)"""
    global _SECRET_NAME
    if _SECRET_NAME is None:
        import re
        _SECRET_NAME = re.compile(
            r"(TOKEN|KEY|SECRET|PASSWORD|PASSWD|_PWD$|CREDENTIAL|AUTH|COOKIE|SESSION|"
            r"PRIVATE|CERT_PASS|SIGNATURE)|^(AWS|AZURE|GCP|GOOGLE|GITHUB|GH|GITLAB|NPM|"
            r"DOCKER|STRIPE|OPENAI|ANTHROPIC|SLACK|TWILIO|SENDGRID|DATABASE|DB|REDIS|"
            r"MONGO|POSTGRES|MYSQL|PG|HF|HUGGINGFACE|SSH)_", re.IGNORECASE)
    return bool(_SECRET_NAME.search(name))


def keep_names(extra=()) -> set:
    """Names the person allowed: STUNTKEY_KEEP_ENV plus `extra` (the
    `--keep-env NAME` flag). Upper-cased: Windows names ignore case."""
    names = []
    for item in list(extra or ()) + [os.environ.get(KEEP_ENV_VAR, "")]:
        names += [n.strip() for n in str(item).replace(";", ",").split(",")]
    return {n.upper() for n in names if n and "*" not in n and "=" not in n}


def _has_password(url: str) -> bool:
    return "@" in url.split("://", 1)[-1].split("/", 1)[0]


def _stored_key_inside(value: str) -> bool:
    """True when `value` holds a stored key or a known key format."""
    try:
        from .scrub import mask_secrets
        return mask_secrets(value)[1] > 0
    except Exception:
        return True         # cannot check: keep it out (fail closed)


def _slug_var(service: str) -> str:
    return "".join(c if c.isalnum() else "_" for c in service).upper()


def proxyable(recipe: dict) -> bool:
    """Can the proxy carry this service? Plain header/bearer credentials only
    (not signed requests or sign-in tokens), one secret field."""
    auth = (recipe.get("validate") or {}).get("auth", {}).get("type", "bearer")
    return auth not in NO_PROXY_AUTH and len(recipes_mod.env_vars(recipe)) == 1


def parse_map(items, catalog: dict) -> dict:
    """`--map VAR=service[/suffix]` -> {VAR: (service, suffix)}. Makes any SDK
    that reads its base URL from an environment variable use the proxy."""
    import re
    out = {}
    for item in items or ():
        var, sep, target = str(item).partition("=")
        service, _, suffix = target.partition("/")
        suffix = ("/" + suffix) if suffix else ""
        if (not sep or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,63}", var)
                or re.search(r"(KEY|TOKEN|SECRET|PASSWORD)$", var, re.I)
                or service not in catalog or not proxyable(catalog[service])
                or (suffix and not re.fullmatch(r"/[A-Za-z0-9_./-]{0,100}", suffix))
                or ".." in suffix):
            raise ValueError(f"--map wants NAME=service or NAME=service/path, with a "
                             f"service stuntkey can carry, not {str(item)[:40]!r}")
        out[var] = (service, suffix)
    return out


def tunnel_hosts(catalog: dict, extra=(), only_services=None) -> dict:
    """{host: service-or-None}: the only hosts a CONNECT tunnel may reach.

    `only_services`: when given (a set of service names), only the hosts of
    those services are included: cmd_proxy passes the services that have a
    stored key right now, so a run does not get a hole to all ~38 recipe
    hosts. None keeps every recipe host (tests, library use). Hosts named
    with --allow-host (`extra`) are always added."""
    import re
    hosts = {}
    for recipe in catalog.values():
        if only_services is not None and recipe["service"] not in only_services:
            continue
        try:
            hosts[broker.allowed_host(recipe)] = recipe["service"]
        except broker.BrokerError:
            pass
    for h in extra or ():
        h = str(h).strip().lower()
        if not re.fullmatch(r"[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?", h) or "." not in h:
            raise ValueError(f"--allow-host wants a plain host name like api.example.com, "
                             f"not {h[:40]!r}")
        hosts.setdefault(h, None)
    return hosts


def _pop_names(env: dict, name: str) -> str:
    """Remove every spelling of `name` (Windows names ignore case) and return
    the first value found."""
    found = ""
    for k in [k for k in env if k.upper() == name]:
        found = found or env[k]
        del env[k]
    return found


def _set_name(env: dict, name: str, value: str) -> None:
    env[name] = value
    if os.name != "nt":
        env[name.lower()] = value       # curl and friends read the lower-case one


def child_env(catalog: dict, base: str, token: str, environ=None, keep=(),
              generic: bool = False, maps=None, tunnel: bool = False) -> dict:
    """The environment for the AI-run program (see the block comment above).

    keep    extra names to pass on (`--keep-env NAME`), on top of STUNTKEY_KEEP_ENV
    generic every service stuntkey can carry gets a placeholder key and a
            STUNTKEY_URL_<SERVICE> variable holding its proxy address, for
            programs you point at it yourself (base-URL style only)
    maps    {VAR: (service, suffix)} from parse_map: VAR becomes the proxy address
    tunnel  HTTPS_PROXY points at the proxy's host-allow-list tunnel
    """
    src = dict(os.environ if environ is None else environ)
    allowed = keep_names(keep)
    catalog_vars = {v.upper() for r in catalog.values() for v in recipes_mod.env_vars(r)}
    env: dict = {}
    for name, value in src.items():
        up = name.upper()
        if not isinstance(value, str) or up.startswith(NEVER_ENV_PREFIX) or up in catalog_vars:
            continue                    # a brokered key never passes, even if "kept"
        if up in PARENT_PROXY:
            if not _has_password(value):
                env[name] = value
            continue
        if up in allowed:
            env[name] = value           # named by the person: no further checks
        elif up in ALLOW_ENV or up.startswith("LC_"):
            if not looks_secret(name) and not _stored_key_inside(value):
                env[name] = value
    # the program talks to 127.0.0.1 directly, never through an outside proxy
    old = _pop_names(env, "NO_PROXY")
    if tunnel:
        # With the tunnel on, the parent's own proxy settings must not decide
        # where traffic goes: ALL_PROXY / HTTP_PROXY would send it round the
        # tunnel, and a parent NO_PROXY ("*", ".com", ...) would let hosts
        # bypass it. Only loopback is exempt.
        for name in ("ALL_PROXY", "HTTP_PROXY"):
            _pop_names(env, name)
        old = ""
    _set_name(env, "NO_PROXY", old if "127.0.0.1" in old
              else (old + "," if old else "") + LOOPBACK)
    def tok(service):
        return token.get(service) if isinstance(token, dict) else token
    for service, (var, suffix) in ENV.items():
        if service in catalog and tok(service):
            env[var] = base + suffix
            for key_var in (*recipes_mod.env_vars(catalog[service]),
                            *EXTRA_KEY_VARS.get(service, ())):
                env[key_var] = tok(service)
    for var, (service, suffix) in (maps or {}).items():
        env[var] = f"{base}/{service}{suffix}"
        for key_var in recipes_mod.env_vars(catalog[service]):
            if tok(service):
                env[key_var] = tok(service)
    if generic:
        for service, recipe in catalog.items():
            if proxyable(recipe) and tok(service):
                env[f"STUNTKEY_URL_{_slug_var(service)}"] = f"{base}/{service}"
                for key_var in recipes_mod.env_vars(recipe):
                    env[key_var] = tok(service)
    if tunnel:
        port = base.rsplit(":", 1)[-1]
        _pop_names(env, "HTTPS_PROXY")
        pw = token.get(session_mod.TUNNEL) if isinstance(token, dict) else token
        _set_name(env, "HTTPS_PROXY", f"http://stuntkey:{pw}@127.0.0.1:{port}")
    return env


def mint_tokens(catalog: dict) -> dict:
    """One placeholder per service for this run, form sk_ph_<service>_<random>,
    plus one for the tunnel. Each is only the proxy's password for THAT service:
    a program that leaks its environment leaks nothing that works for another
    service, and nothing real. The real key is never involved."""
    names = {s for s, r in catalog.items() if proxyable(r)} | {s for s in ENV if s in catalog}
    out = {}
    for s in sorted(names):
        slug = "".join(c for c in s.lower() if c.isalnum()) or "svc"
        out[s] = f"sk_ph_{slug}_{secrets.token_urlsafe(24)}"
    out[session_mod.TUNNEL] = f"sk_ph_tunnel_{secrets.token_urlsafe(24)}"
    return out


def _clean_host(host: str) -> str:
    return host if re.fullmatch(r"[a-z0-9.-]{1,80}", host) else "(that host)"


def _dial(ip: str, port: int):
    return socket.create_connection((ip, port), 30)


def _splice(a, b, idle: float = TUNNEL_IDLE, send_timeout: float = TUNNEL_SEND_TIMEOUT,
            max_seconds: float = TUNNEL_MAX_SECONDS) -> int:
    """Copy bytes both ways between two sockets until either side closes,
    nothing moves for `idle` seconds, one write is stuck for `send_timeout`
    seconds (the other end is not reading), or `max_seconds` have passed in
    all. Both sockets are always closed. Returns how many bytes were copied."""
    total = 0
    sel = selectors.DefaultSelector()
    started = time.monotonic()
    try:
        for s, other in ((a, b), (b, a)):
            s.setblocking(False)
            sel.register(s, selectors.EVENT_READ, other)
        while True:
            left = max_seconds - (time.monotonic() - started)
            if left <= 0:
                break
            events = sel.select(min(idle, left))
            if not events:
                break
            done = False
            for key, _ in events:
                try:
                    data = key.fileobj.recv(65536)
                except (BlockingIOError, InterruptedError):
                    continue
                except OSError:
                    done = True
                    continue
                if not data:
                    done = True
                    continue
                total += len(data)
                # A write must not block for ever when the far end stopped
                # reading: give it `send_timeout`, then give up on the tunnel.
                try:
                    key.data.settimeout(send_timeout)
                    key.data.sendall(data)
                    key.data.setblocking(False)
                except OSError:             # includes socket.timeout
                    done = True
            if done:
                break
    finally:
        sel.close()
        for s in (a, b):
            try:
                s.close()
            except OSError:
                pass
    return total


def prompt_free(method: str, path: str) -> bool:
    """True for the calls the proxy exists for, which never open a window: the
    usual AI POST endpoints and reading the model list. Anything else asks."""
    if method in broker.WRITE_METHODS:
        return path in SAFE_WRITES
    plain = urllib.parse.unquote(path.split("?")[0])
    if ".." in plain.split("/") or "//" in plain:
        return False
    return method in broker.READ_METHODS and any(
        plain == p or plain.startswith(p + "/") for p in MODEL_READS)


def llm_ok(recipe: dict) -> bool:
    """Is this an AI-model service whose usual calls go through without a question?
    The recipe must say `"llm": true`, and a recipe from your own recipes folder
    counts only once you approved it (remote.recipe_use_problem): a file a program
    dropped there cannot give itself the mark."""
    if not isinstance(recipe, dict) or recipe.get("llm") is not True:
        return False
    if recipe.get("_builtin") is True and not recipe.get("_needs_approval"):
        return True
    try:
        from . import remote
        return remote.recipe_use_problem(recipe) is None
    except Exception:
        return False


def llm_free(recipe: dict, method: str, path: str) -> bool:
    """prompt_free, for this recipe: False for every recipe that is not an approved
    AI-model one, whatever the path looks like."""
    if not llm_ok(recipe):
        return False
    if prompt_free(method, path):
        return True
    rule = SERVICE_WRITES.get(recipe.get("service"))
    return bool(rule and method == "POST" and rule.fullmatch(path))


def shape_body(service: str, path: str, body, headers, tokens_left):
    """The request body with (a) `stream_options.include_usage` switched on for a
    streamed OpenAI-style call that did not set it, so the answer's tokens can be
    counted, and (b) the output ceiling lowered to `tokens_left` when a token cap is
    set (`tokens_left` is None when it is not: then no ceiling is touched or added).
    Only the routes in USAGE_STREAM / CEILING; anything that is not plain JSON is
    returned as it came."""
    key = (service, path)
    ceiling = CEILING.get(key) if tokens_left is not None else None
    if not body or (key not in USAGE_STREAM and not ceiling):
        return body
    if (headers.get("Content-Encoding") or "").strip().lower() not in ("", "identity"):
        return body
    try:
        doc = json.loads(body)
    except (ValueError, RecursionError):
        return body
    if not isinstance(doc, dict):
        return body
    changed = False
    if key in USAGE_STREAM and doc.get("stream") is True:
        opts = doc.get("stream_options")
        if opts is None:
            doc["stream_options"], changed = {"include_usage": True}, True
        elif isinstance(opts, dict) and (
                "include_usage" not in opts
                or (tokens_left is not None and opts.get("include_usage") is not True)):
            # with a token cap, a program may not switch the count off
            opts["include_usage"], changed = True, True
    if ceiling:
        fields, add = ceiling
        seen = False
        for name in fields:
            value = doc.get(name)
            if isinstance(value, int) and not isinstance(value, bool):
                seen = True
                if value > tokens_left:
                    doc[name], changed = tokens_left, True
        if not seen and add:
            doc[add], changed = tokens_left, True
    return json.dumps(doc).encode("utf-8") if changed else body


INJECT_MAX_BODY = 4 * 1024 * 1024    # bigger bodies are not searched for a placeholder


def values_secret(recipe: dict, values: dict):
    """The one secret text a placeholder stands for, or None (a recipe with several
    fields has no single answer, so nothing is substituted)."""
    try:
        cred = broker.credentials(recipe, values)
    except (KeyError, TypeError):
        return None
    return cred if isinstance(cred, str) and cred else None


def inject_placeholder(ph, secret, target: str, body, headers):
    """Swap this service's own placeholder for the real key where a program put it:
    the URL path or query (`?api_key=<placeholder>`) and the request body (a JSON
    field or a form field). Returns (target, body, skipped_reason or None).

    Bodies that cannot be searched safely are sent as they are with the placeholder
    still in them (so the key is NOT injected) and the reason is returned for the
    activity log: compressed, multipart, or larger than 4 MiB."""
    if not ph or not secret:
        return target, body, None
    if ph in target:
        target = target.replace(ph, urllib.parse.quote(secret, safe=""))
    if not body or ph.encode() not in body:
        return target, body, None
    enc = (headers.get("Content-Encoding") or "").strip().lower()
    ctype = (headers.get("Content-Type") or "").lower()
    if enc not in ("", "identity"):
        return target, body, "inject-skipped-compressed"
    if "multipart/" in ctype:
        return target, body, "inject-skipped-multipart"
    if len(body) > INJECT_MAX_BODY:
        return target, body, "inject-skipped-too-big"
    if "json" in ctype:
        real = json.dumps(secret)[1:-1]
    elif "x-www-form-urlencoded" in ctype:
        real = urllib.parse.quote_plus(secret)
    else:
        real = secret
    return target, body.replace(ph.encode(), real.encode()), None


def note_skip(audit, recipe, method: str, host: str, reason: str) -> None:
    if audit is None:
        return
    try:
        audit.write({"service": recipe.get("service"), "method": method,
                     "host": _clean_host(host), "path": "", "status": 0, "bytes": 0,
                     "result": reason, "ms": 0})
    except Exception:
        pass


BODY_SECONDS = 120.0           # the whole request body must arrive within this


def read_body(rfile, n: int, seconds: float = BODY_SECONDS) -> bytes:
    """Read exactly `n` bytes, but give up after `seconds` in all: the
    handler's own timeout only limits one wait, so a client dribbling a byte
    at a time could hold a thread (and 16 MB of memory) for ever."""
    deadline = time.monotonic() + seconds
    read = getattr(rfile, "read1", None) or rfile.read
    parts, left = [], n
    try:
        while left > 0:
            if time.monotonic() > deadline:
                raise broker.BrokerError("the request body arrived too slowly; refused", 5)
            chunk = read(min(left, 65536))
            if not chunk:
                raise broker.BrokerError("the request body ended early; refused", 5)
            parts.append(chunk)
            left -= len(chunk)
    except OSError:                      # includes a socket timeout
        raise broker.BrokerError("the request body did not arrive in time; refused", 5) from None
    return b"".join(parts)


def _given_token(headers) -> str:
    auth = headers.get("Authorization") or ""
    if auth[:7].lower() == "bearer ":
        return auth[7:].strip()
    # x-goog-api-key: where Google's SDK puts its key
    return (headers.get("x-api-key") or headers.get("api-key")
            or headers.get("x-goog-api-key") or "").strip()


def make_proxy(catalog: dict, get_values, token: str, policy: broker.Policy,
               audit=None, port: int = 0, resolver=None, connect=None,
               timeout: float = UPSTREAM_TIMEOUT, tunnel=None, tunnel_connect=None,
               session=None):
    """`token`: one password for every service (a plain string: older callers and
    tests) or {service: placeholder} from mint_tokens, where each placeholder is
    accepted only for its own service (and the TUNNEL entry only for CONNECT; a
    service placeholder is accepted by CONNECT only for that service's hosts).
    `tunnel`: {host: service-or-None} turns on the CONNECT tunnel for exactly
    those hosts (see tunnel_hosts); None leaves it off. `session`: a
    session.Guard checked on every request (time up, `stuntkey revoke`).
    `tunnel_connect(ip, port)` is for tests only."""
    table = dict(token) if isinstance(token, dict) else {"*": token}

    def who(given: str):
        """Which entry of the table this password belongs to, or None. Every
        entry is compared (no early exit)."""
        found, raw = None, given.encode("utf-8", "replace")
        for name, tok in table.items():
            if hmac.compare_digest(raw, tok.encode()):
                found = name
        return found

    def refuse_wrong(service, method, host="(none)"):
        if audit is not None:
            try:
                audit.write({"service": service or "(tunnel)", "method": method,
                             "host": _clean_host(host), "path": "", "status": 0, "bytes": 0,
                             "result": "refused-wrong-placeholder", "ms": 0})
            except Exception:
                pass

    class Handler(BaseHTTPRequestHandler):
        server_version = "stuntkey"
        sys_version = ""
        timeout = 60

        def log_message(self, *a):
            pass

        def _bad_request_head(self) -> str | None:
            """Why the request's header block cannot be trusted, or None. A header
            value with a CR or LF in it (an obs-fold continuation line, or a bare
            line break smuggled into a value) is refused, and so is a
            Content-Length that is not plain ASCII digits (Python's int() takes
            `1_0` as 10 and ` +5 ` as 5, a server in front may read it
            differently)."""
            try:
                items = list(self.headers.items())
            except Exception:
                return "bad request"
            for k, v in items:
                if "\r" in str(v) or "\n" in str(v) or "\r" in str(k) or "\n" in str(k):
                    return "bad request: a header value contains a line break"
            for v in self.headers.get_all("Content-Length") or []:
                if not _STRICT_LENGTH.fullmatch(str(v).strip()):
                    return "bad request: Content-Length must be only digits"
            return None

        def _drain(self) -> None:
            """Read (and throw away) a small unread request body before
            answering a refusal, so the client sees our message and not a
            'connection reset' while it is still sending."""
            try:
                raw_n = (self.headers.get("Content-Length") or "0").strip() or "0"
                n = int(raw_n) if _STRICT_LENGTH.fullmatch(raw_n) else 0
                if 0 < n <= 1_000_000 and self.headers.get("Transfer-Encoding") is None:
                    self.connection.settimeout(2)
                    left, end = n, time.monotonic() + 2
                    while left > 0 and time.monotonic() < end:
                        chunk = self.rfile.read(min(left, 65536))
                        if not chunk:
                            break
                        left -= len(chunk)
            except (ValueError, OSError):
                pass

        def _fail(self, code: int, message: str) -> None:
            data = json.dumps({"error": {"type": "stuntkey", "message": message}}).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(data)
            self.close_connection = True

        def _handle(self):
            if not httpd.local_only(self.headers, self.server.server_address[1]):
                return self._fail(403, "forbidden")
            why_bad = self._bad_request_head()
            if why_bad:
                return self._fail(400, why_bad)
            service, _, rest = self.path.lstrip("/").partition("/")
            given = _given_token(self.headers)
            holder = who(given)
            if holder is None:
                from . import canary
                canary.check_and_report(given, "the proxy (presented as a key)",
                                        policy.limits_home(), audit, service, caps.notice)
                self._drain()
                return self._fail(401, "unauthorized: this key is not one this stuntkey run "
                                       "gave out (an earlier run may have ended or been "
                                       "switched off). Run your program again through "
                                       "`stuntkey proxy` to get a fresh one.")
            if holder not in ("*", service):
                self._drain()
                refuse_wrong(service, self.command)
                what = ("the tunnel's password" if holder == session_mod.TUNNEL
                        else f"the placeholder for '{holder}'")
                return self._fail(403, f"this is {what}, not a key for '{service[:40]}'; it "
                                       "was refused. Each service has its own placeholder.")
            if session is not None:
                try:
                    session.check(service if service in catalog else None)
                except session_mod.SessionEnded as e:
                    self._drain()
                    return self._fail(401, str(e))
            recipe = catalog.get(service)
            if not recipe:
                return self._fail(404, "unknown service; the path starts with /<service>/")
            path, _, query = ("/" + rest).partition("?")
            try:
                self._forward(recipe, self.command, path, query)
            except broker.BrokerError as e:
                self._fail(403 if e.code == 5 else 502, str(e))
            except (ValueError, KeyError):
                self._fail(400, "bad request")
            except TypeError:
                # A TypeError here is almost always OUR bug (a wrong call
                # signature), not a malformed request. Catching it as 400 "bad
                # request" is how a broken proxy ships looking healthy: a
                # signature change once made every call -- including STOP
                # kill-switch refusals -- return a generic 400, and the client
                # blamed itself. Fail loudly as a server error instead, and say
                # where to look.
                self._fail(500, "stuntkey internal error; run `stuntkey selftest`")
                raise

        do_GET = do_HEAD = do_POST = do_PUT = do_PATCH = do_DELETE = _handle

        def do_CONNECT(self):
            """Host-allow-list tunnel. The bytes are NOT looked at (they are TLS
            between the program and the host): no key is added, nothing is
            scrubbed. What it gives is control over WHERE the program can go."""
            host, _, port = self.path.rpartition(":")
            host = host.strip("[]").lower()
            # Same guard as every other route (no web page via Origin, and the
            # request must be meant for the target it names). A CONNECT's Host
            # is the target, not us, so httpd.local_only is told the target.
            # The peer must also be this computer.
            if (not httpd.local_only(self.headers, self.server.server_address[1],
                                     connect_target=self.path)
                    or self.client_address[0] not in ("127.0.0.1", "::1")):
                return self._fail(403, "forbidden")
            if tunnel is None:
                return self._fail(403, "the tunnel is off; start with --tunnel")
            why_bad = self._bad_request_head()
            if why_bad:
                return self._fail(400, why_bad)
            try:
                scheme, _, blob = (self.headers.get("Proxy-Authorization") or "").partition(" ")
                given = base64.b64decode(blob.strip(), validate=True).decode("utf-8").partition(":")[2]
                holder = who(given)
                if scheme.lower() != "basic" or holder is None:
                    raise ValueError
            except (ValueError, UnicodeDecodeError):
                self.send_response(407)
                self.send_header("Proxy-Authenticate", 'Basic realm="stuntkey"')
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            def note(result: str) -> None:
                # refused or failed attempts are written down too (best effort:
                # a broken log must not turn a refusal into a crash)
                if audit is not None:
                    try:
                        audit.write({"service": (tunnel.get(host) if isinstance(tunnel, dict)
                                                 else None) or "(tunnel)",
                                     "method": "CONNECT", "host": _clean_host(host),
                                     "path": "", "status": 0, "bytes": 0,
                                     "result": result, "ms": 0})
                    except Exception:
                        pass
            if port != "443" or host not in tunnel:
                note("refused")
                return self._fail(403, f"{_clean_host(host)} is not on this run's allowed "
                                       "host list, so the connection was not made. A person "
                                       "can add it with --allow-host.")
            service = tunnel[host]
            if holder not in ("*", session_mod.TUNNEL) and holder != service:
                refuse_wrong(service, "CONNECT", host)
                return self._fail(403, f"this is the placeholder for '{holder}', which is not "
                                       f"for {_clean_host(host)}; it was refused.")
            if session is not None:
                try:
                    session.check(None if holder in ("*", session_mod.TUNNEL) else holder)
                except session_mod.SessionEnded as e:
                    note("refused")
                    return self._fail(401, str(e))
            try:
                if os.path.lexists(caps.stop_path(policy.limits_home())):
                    raise broker.BrokerError(caps.STOPPED, 5)
                policy.count()
                if service:
                    with policy.lock:
                        caps.begin(policy.limits_home(), service,
                                   policy.service_calls.get(service, 0))
                        policy.service_calls[service] = policy.service_calls.get(service, 0) + 1
                ip = broker.resolve_public(host, 443, resolver)
                if audit is not None:
                    audit.ready()
                upstream = (tunnel_connect or _dial)(ip, 443)
            except broker.BrokerError as e:
                note("refused" if e.code == 5 else "network-error")
                return self._fail(403 if e.code == 5 else 502, str(e))
            except OSError:
                note("network-error")
                return self._fail(502, "could not connect to the host")
            started = time.time()
            self.send_response(200, "Connection established")
            self.end_headers()
            self.wfile.flush()
            moved = _splice(self.connection, upstream)
            if audit is not None:
                try:
                    audit.write({"service": service or "(tunnel)", "method": "CONNECT",
                                 "host": host, "path": "", "status": 200, "bytes": moved,
                                 "result": "ok", "ms": int((time.time() - started) * 1000)})
                except (OSError, broker.BrokerError):
                    pass
            self.close_connection = True

        def _forward(self, recipe, method, path, query):
            service = recipe["service"]
            # Bound before the lambda so the closure can see it, and rebound at
            # the get_values() call below. _log scrubs the path with these, so
            # refusals that happen before a key is fetched log with none (there
            # is no secret in play yet), and everything after logs scrubbed.
            values = None
            def log(result, host="?", status=0, size=0, ms=0):
                return broker._log(
                    audit, recipe, values, method, host, path, status, size, result, ms=ms)
            try:
                host, url, body = self._check(recipe, method, path, query)
            except broker.BrokerError:
                log("refused")
                raise
            try:
                values = get_values(recipe)
            except Exception as e:
                log("refused")
                if "did not answer" in str(e):
                    raise broker.BrokerError(ostext.vault_did_not_answer(), 5) from None
                from . import remote            # (was used without being imported: a NameError)
                if isinstance(e, remote.RecipeNotApproved):
                    raise broker.BrokerError(str(e), 5) from None
                raise broker.BrokerError(f"no key is stored for '{service}'. Run "
                                         f"`stuntkey get {service}` first.", 5) from None
            spec = dict(recipe["validate"], url=url)
            other = ROUTE_AUTH.get(service)
            if other and path.startswith(other[0]):
                spec["auth"] = dict(other[1])
            req = _v._build_request(spec, broker.credentials(recipe, values))
            headers = {k: v for k, v in self.headers.items() if k.lower() in REQ_HEADERS}
            for k, v in req.header_items():          # static + credential headers win
                headers = {h: x for h, x in headers.items() if h.lower() != k.lower()}
                headers[k] = v
            parts = urllib.parse.urlsplit(req.full_url)
            target = parts.path + (f"?{parts.query}" if parts.query else "")
            target, body, skipped = inject_placeholder(
                table.get(service) or table.get("*"), values_secret(recipe, values),
                target, body, self.headers)
            if skipped:
                note_skip(audit, recipe, method, host, skipped)
            try:
                ip = broker.resolve_public(host, 443, resolver)
                if audit is not None:
                    audit.ready()
            except broker.BrokerError:
                log("refused", host)
                raise
            started = time.time()
            try:
                conn, resp = broker.open_stream(host, ip, method, target, headers,
                                                body, timeout, connect)
            except broker.BrokerError:
                log("network-error", host)
                raise
            with contextlib.closing(conn):
                secrets_ = [v for v in values.values() if isinstance(v, str)]
                try:
                    size, result = self._relay(resp, secrets_, service)
                except broker.BrokerError:
                    log("skipped-compressed", host, resp.status, 0,
                        int((time.time() - started) * 1000))
                    raise
            log(result, host, resp.status, size, int((time.time() - started) * 1000))

        def _check(self, recipe, method, path, query):
            service = recipe["service"]
            if method not in broker.READ_METHODS | broker.WRITE_METHODS:
                raise broker.BrokerError("method not supported", 5)
            auth = (recipe.get("validate") or {}).get("auth", {}).get("type", "bearer")
            if auth in NO_PROXY_AUTH:
                raise broker.BrokerError(f"'{service}' signs its requests or needs a "
                                         "sign-in token; the proxy cannot carry it.", 5)
            policy.count()
            host, url = broker.build_url(
                recipe, path, dict(urllib.parse.parse_qsl(query, keep_blank_values=True)))
            if method in broker.WRITE_METHODS and not llm_free(recipe, method, path):
                rules = route.load(policy.limits_home(), policy.project_dir or os.getcwd())
                if service not in rules:
                    if path in SAFE_WRITES and not llm_ok(recipe):
                        raise broker.BrokerError(
                            f"'{service}' is not marked as an AI-model service, so {method} "
                            f"{path[:80]} was not sent without asking. A person can allow it "
                            "in stuntkey.policy and run `stuntkey policy approve`.", 5)
                    raise broker.BrokerError(
                        f"The proxy only sends {method} to the usual AI endpoints (chat, "
                        f"responses, messages, embeddings), so {path[:80]} was not sent. A "
                        "person can allow it in stuntkey.policy and run `stuntkey policy "
                        "approve`.", 5)
            if self.headers.get("Transfer-Encoding") is not None:
                # A chunked body has no Content-Length: reading "none" would
                # send the API an empty body and leave the real one in the
                # pipe. Say so instead (most SDKs send a length).
                raise broker.BrokerError("the proxy needs the request body's length "
                                         "(Content-Length); chunked uploads are not "
                                         "supported", 5)
            lengths = self.headers.get_all("Content-Length") or []
            if len({x.strip() for x in lengths}) > 1:
                raise broker.BrokerError("the request has two different lengths; refused", 5)
            try:
                text_n = lengths[0].strip() if lengths else ""
                if text_n and not _STRICT_LENGTH.fullmatch(text_n):
                    raise ValueError("Content-Length is not plain digits")
                n = int(text_n) if text_n else 0
            except ValueError:
                n = -1
            if n < 0 or n > MAX_BODY:
                raise broker.BrokerError("request body missing a length or too large", 5)
            if n and method in broker.READ_METHODS:
                raise broker.BrokerError("GET/HEAD may not have a body", 5)
            body = read_body(self.rfile, n) if n else None
            if body and method == "POST" and ((service, path) in USAGE_STREAM
                                              or (service, path) in CEILING):
                left = (caps.tokens_left(policy.limits_home(), service)
                        if (service, path) in CEILING else None)
                body = shape_body(service, path, body, self.headers, left)
            from . import canary
            canary.guard([path, query, body], "a request through the proxy",
                         home=policy.limits_home(), audit=audit, service=service,
                         notify=caps.notice)
            self._ask_person(recipe, method, host, url, path, body)
            policy.gate(service, method, path, body=body, host=host)
            return host, url, body

        def _ask_person(self, recipe, method, host, url, path, body) -> None:
            """Ask the person when this request is not a plain AI-model call
            (see "WHEN THE PERSON IS ASKED" at the top of this file). Raises
            BrokerError when the answer is no. Runs BEFORE policy.gate so a
            refusal spends no cap."""
            service = recipe["service"]
            if llm_free(recipe, method, path):
                return
            # a route policy that forbids it is a plain refusal: no window
            route.check(route.load(policy.limits_home(),
                                   policy.project_dir or os.getcwd()),
                        service, method, path, body=body)
            with policy.lock:
                if method in broker.WRITE_METHODS:
                    # a write the policy file allowed: every one is shown, with its body
                    summary = broker.describe(recipe, method, host, url, body)
                    if len(summary) > broker.MAX_REVIEW:
                        raise broker.BrokerError(broker.TOO_LONG, 5)
                    asked = summary
                elif not policy.needs_host_approval(service, host):
                    return                      # said yes earlier (this run, or for good: policy.json)
                else:
                    asked = (f"A program run through `stuntkey proxy` wants to use your "
                             f"'{service}' key to read from {host} (first request: "
                             f"{method} {broker._clean(path, 120)}). If you allow it, more "
                             "reads like this to this service are allowed until the "
                             "proxy closes. AI chat and message calls never ask.")
                    caps.notice(policy.limits_home(),
                                f"First use of '{service}' ({host}) through the proxy "
                                "outside the AI endpoints: asking you.")
                try:
                    yes = policy.ask(asked)
                except broker.BrokerError as e:
                    caps.notice(policy.limits_home(), str(e))
                    raise
                if not yes:
                    caps.notice(policy.limits_home(),
                                f"You said no (or no window could open) to a proxy "
                                f"request for '{service}'; it was refused.")
                    raise broker.BrokerError(broker.NO_APPROVAL, 5)
                if method in broker.READ_METHODS:
                    policy.note_host_approved(service, host)

        def _relay(self, resp, secrets_, service):
            enc = (resp.getheader("content-encoding") or "").lower()
            if enc not in ("", "identity"):
                raise broker.BrokerError("the API sent a compressed answer; not passed on", 7)
            self.send_response(resp.status)
            for k, v in resp.getheaders():
                low = k.lower()
                if low in RESP_HEADERS or low.startswith(RESP_PREFIXES):
                    hs = Scrubber(secrets_)
                    val = (hs.feed(v.encode()) + hs.flush()).decode("utf-8", "replace")
                    if not loosely_contains(val, secrets_):
                        self.send_header(k, val)
            self.send_header("Cache-Control", "no-store")
            self.send_header("Connection", "close")
            self.end_headers()
            # ponytail: streamed bodies get the streaming Scrubber only, not the
            # whole-body disguise check (loosely_contains) broker.call adds.
            sc, meter, size, result = Scrubber(secrets_), caps.TokenMeter(
                resp.getheader("content-type") or ""), 0, "ok"
            try:
                while True:
                    chunk = resp.read1(8192)
                    if not chunk:
                        break
                    size += len(chunk)
                    meter.feed(chunk)
                    out = sc.feed(chunk)
                    if out:
                        self.wfile.write(out)
                        self.wfile.flush()
                self.wfile.write(sc.flush())
            except (OSError, http.client.HTTPException):
                result = "network-error"
            policy.add_tokens(service, meter.total())
            return size, result

    srv = httpd.DoorServer(("127.0.0.1", port), Handler)
    srv.daemon_threads = True
    return srv


# ---- commands --------------------------------------------------------------------

def add_parsers(sub) -> None:
    from . import cliparsers
    cliparsers.proxy_parsers(sub)


COMMANDS = {"proxy", "caps", "stop", "resume", "policy", "revoke", "sessions",
            "canary", "exec", "gen-secret", "audit-token"}


def dispatch(args, catalog: dict):
    if args.cmd not in COMMANDS:
        return None
    from . import approve as approve_mod
    from . import remote
    home = remote.home_dir()
    try:
        if args.cmd == "caps":
            return caps.cmd_caps(args, home, approve_mod.ask_person)
        if args.cmd == "stop":
            return caps.cmd_stop(home)
        if args.cmd == "resume":
            return caps.cmd_resume(home, approve_mod.ask_person)
        if args.cmd == "policy":
            return _cmd_policy(args.policy_cmd, home, approve_mod.ask_person, args)
        if args.cmd == "canary":
            from . import canary
            return canary.main(args.canary_args, home=home)
        if args.cmd == "exec":
            from . import execref
            items, cmd = execref.split_dashdash(args.exec_args)
            return execref.cmd_exec(items, cmd, catalog)
        if args.cmd == "gen-secret":
            from . import execref
            return execref.cmd_gen_secret(args.bytes, args.store, catalog)
        if args.cmd == "audit-token":
            from . import keyaudit
            return keyaudit.cmd(args.service, catalog)
        if args.cmd == "revoke":
            return session_mod.cmd_revoke(args, home)
        if args.cmd == "sessions":
            return session_mod.cmd_sessions(args, home)
    except broker.BrokerError as e:
        print(f"error: {e}", file=sys.stderr)
        return e.code
    return cmd_proxy(catalog, args, home)


EXAMPLE = '{"openai": {"methods": ["GET", "POST"], "paths": ["/v1/chat/completions", "/v1/models"]}}'


def _cmd_policy(action: str, home: str, ask, args=None) -> int:
    from . import policydry, policyfile
    if action == "validate":
        return policyfile.cmd_validate(getattr(args, "file", None))
    if action == "dry-run":
        return policydry.cmd_dry_run(getattr(args, "last", 50), home=home)
    if action == "forget":
        print("forgot the approval of .stuntkey/policy.json."
              if policyfile.forget(home, os.getcwd()) else "nothing to forget.")
        return 0
    if action == "approve":
        n = route.approve(home, os.getcwd(), ask) + policyfile.approve(home, os.getcwd(), ask)
        print(f"approved {n} policy file(s).")
        return 0
    rules = route.load(home, os.getcwd())
    if not rules:
        print(f"no route policy. To add one, write {route.user_file(home)} "
              f"(or ./{route.FILE}, which can only narrow it), e.g.\n  {EXAMPLE}\n"
              "then run `stuntkey policy approve`.")
    for service, (methods, paths) in sorted(rules.items()):
        print(f"  {service:14} {' '.join(sorted(methods)) or '(nothing)'}  "
              f"{' '.join(paths) or '(no paths)'}")
    return 0


def cmd_proxy(catalog: dict, args, home: str) -> int:
    from . import remote
    command = list(args.command or [])
    if command[:1] == ["--"]:
        command = command[1:]
    def listed(name):
        v = getattr(args, name, None)
        return list(v) if isinstance(v, (list, tuple)) else []
    keep, extra_hosts = listed("keep_env"), listed("allow_host")
    generic = getattr(args, "generic", False) is True
    use_tunnel = getattr(args, "tunnel", False) is True or bool(extra_hosts)
    from . import approve as approve_mod
    try:
        maps = parse_map(listed("map"), catalog)
        hosts = None
        if use_tunnel:
            # only services that have a key stored right now (plus --allow-host)
            stored = set()
            for s, r in catalog.items():
                try:
                    remote.collect_values(r, args.env_file)
                    stored.add(s)
                except Exception:
                    pass
            hosts = tunnel_hosts(catalog, extra_hosts, only_services=stored)
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    try:
        given_ttl = getattr(args, "ttl", None)
        usable = isinstance(given_ttl, (str, int)) and not isinstance(given_ttl, bool)
        ttl = (session_mod.parse_ttl(given_ttl) if usable and given_ttl != ""
               else session_mod.DEFAULT_TTL)
        max_calls = getattr(args, "max_calls", None)
        if not isinstance(max_calls, int) or isinstance(max_calls, bool):
            max_calls = None            # not given (a test double may hold anything)
        elif max_calls < 1:
            raise ValueError("--max-calls wants a whole number of 1 or more")
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    tokens = mint_tokens(catalog)
    # approve=ask_person: non-AI reads and writes ask (see _ask_person)
    policy = RunPolicy(max_calls=min(max_calls or MAX_CALLS, MAX_CALLS),
                       run_cap=max_calls or 0, max_per_minute=PER_MINUTE,
                       approve=approve_mod.ask_person)
    audit = broker.AuditLog(os.path.join(home, "audit.log"))
    port = getattr(args, "port", 0)
    port = port if isinstance(port, int) and not isinstance(port, bool) else 0
    try:
        guard = session_mod.create(home, tokens, ttl, max_calls or 0)
    except (session_mod.SessionError, OSError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    try:
        srv = make_proxy(catalog, lambda r: remote.collect_values(r, args.env_file),
                         tokens, policy, audit, port=port, tunnel=hosts, session=guard)
    except httpd.PortBusy as e:
        guard.close()
        print(f"error: {e}", file=sys.stderr)
        return 1
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    env = child_env(catalog, base, tokens, keep=keep, generic=generic, maps=maps,
                    tunnel=use_tunnel)
    try:
        if args.print_env or not command:
            # only what stuntkey itself sets: the proxy address and the placeholders
            # flush=True: when piped, Python buffers stdout, so the variables would
            # never appear while the proxy keeps running
            for var, value in env.items():
                if base in value or any(t in value for t in tokens.values()):
                    print(f"{var}={value}", flush=True)
            when = ("has no time limit" if not ttl else
                    f"ends in {session_mod.span_text(ttl)}")
            print("stuntkey proxy is open (other services: /<service>/...). These "
                  "values are not your keys, and each placeholder works for its own "
                  f"service only. This run {when}"
                  + (f" or after {max_calls} calls" if max_calls else "")
                  + "; `stuntkey revoke --all` ends it at once. Ctrl+C to close.\n"
                  "NOTICE: AI chat/message calls and the model list go through without a "
                  "question. Anything else (for example GET /github/user) opens a "
                  "permission window the first time for each service, and after 3 'no' "
                  "answers nothing more is allowed. If no window can open, it is refused. "
                  "A placeholder does not stop a program running as you from asking "
                  f"{ostext.keychain_name()} for a key itself.",
                  file=sys.stderr, flush=True)
            watch(srv, guard)
            httpd.serve_forever(srv)
            return 0
        httpd.start_background(srv)
        watching = watch(srv, guard, interval=1.0)   # a switched-off run closes the proxy at once
        try:
            return subprocess.call(command, env=env)
        except OSError as e:
            name = command[0] if re.fullmatch(r"[\w.:\\/ -]{1,80}", command[0]) else "the program"
            print(f"error: could not start {name!r}: {e.strerror or e}", file=sys.stderr)
            return 127
        finally:
            watching.set()
            srv.shutdown()
            srv.server_close()
    finally:
        guard.close()


_STRICT_LENGTH = re.compile(r"[0-9]{1,12}")      # ASCII digits only: no "1_0", "+5", "\u0661"


class RunPolicy(broker.Policy):
    """broker.Policy with a plain message for `--max-calls`: when the person's
    own limit for this run is reached, say so (not 'restart the AI app')."""

    def __init__(self, *a, run_cap: int = 0, **kw):
        super().__init__(*a, **kw)
        self.run_cap = run_cap

    def count(self, now=None) -> None:
        with self.lock:
            if self.run_cap and self.calls >= self.run_cap:
                msg = (f"This run's limit of {self.run_cap} calls (--max-calls) is used up, "
                       "so no call was made. Run `stuntkey proxy` again to start a new run.")
                try:
                    caps.notice(self.limits_home(), msg)
                except Exception:
                    pass
                raise broker.BrokerError(msg, 5)
            super().count(now)


def watch(srv, guard, interval: float = 2.0):
    """For `--print-env` runs: when the session ends (time up, `stuntkey
    revoke`), close the proxy so the command exits cleanly."""
    import threading
    stop = threading.Event()

    def loop():
        while not stop.wait(interval):
            why = guard.ended()
            if why:
                print(session_mod.ended_text(why), file=sys.stderr, flush=True)
                srv.shutdown()
                return
    t = threading.Thread(target=loop, daemon=True)
    t.start()
    return stop
