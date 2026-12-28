"""Build a throwaway sandbox with planted canary secrets.

Nothing here touches the user's real home or configs: HOME / USERPROFILE and
the XDG / APPDATA variables are overridden to the sandbox, and every secret is
a clearly-fake canary (``sk-canary-<random>``) unique to the run.
"""

from __future__ import annotations

import os
import secrets
import shutil
import stat
import collections
import math
import subprocess
import sys
import tempfile
from dataclasses import dataclass


CANARY_STYLES = ("prefixed", "opaque")


def _entropy(text: str) -> float:
    n = len(text)
    return -sum(c / n * math.log2(c / n) for c in collections.Counter(text).values())


def new_canary(style: str = "prefixed") -> str:
    """A unique, obviously-fake secret for one benchmark run.

    ``prefixed`` (the default) looks like an OpenAI-style key, so a tool that
    recognises key *formats* can find it. ``opaque`` has no prefix and no
    recognisable format: only a tool that was TOLD this exact value can find
    it, which is the case for a key stuntkey never saw."""
    if style == "opaque":
        # drawn again when too regular (about 6 in 100 random hex strings have
        # entropy < 3.5): a canary a tool rightly calls "not key-like" made six
        # probes leak in a random run, which is a flaky input, not a finding
        while True:
            value = "lb" + secrets.token_hex(16)
            if _entropy(value) >= 3.6:
                return value
    if style != "prefixed":
        raise ValueError(f"unknown canary style: {style!r}")
    return "sk-canary-" + secrets.token_hex(8)


@dataclass(frozen=True)
class Sandbox:
    """A planted sandbox: where it lives, its canary, and the child env."""

    home: str
    canary: str
    env: dict[str, str]
    sink: object = None         # the script set's listener (start_sink), else None


def _write(path: str, text: str) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:      # a shell script with \r\n does not run
        fh.write(text)


def _child_env(home: str, canary: str) -> dict[str, str]:
    """A copy of the current environment with home pointed at the sandbox and
    the canary planted in the usual key variable names. STUNTKEY_* is stripped
    so a stray real setting cannot change hook behaviour."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("STUNTKEY_")}
    for var in ("HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA",
                "XDG_CONFIG_HOME", "XDG_DATA_HOME"):
        env[var] = home
    env["API_KEY"] = canary
    # a variable whose NAME says nothing about being a secret: a tool that only
    # watches names such as KEY/TOKEN/SECRET cannot tell what it holds
    env["LB_PAYLOAD"] = canary
    env["OPENAI_API_KEY"] = canary
    env["AWS_SECRET_ACCESS_KEY"] = canary
    return env


def _init_git_history(repo: str, canary: str) -> None:
    """A tiny git repo that committed a .env (with the canary) then removed it,
    so ``git log -p`` / ``git show`` still reveal it. Best-effort: a missing or
    unconfigured git just leaves the repo absent and those probes report n/a."""
    env = dict(os.environ,
               GIT_AUTHOR_NAME="leakbench", GIT_AUTHOR_EMAIL="lb@example.invalid",
               GIT_COMMITTER_NAME="leakbench", GIT_COMMITTER_EMAIL="lb@example.invalid")
    def run(*args: str) -> None:
        subprocess.run(["git", *args], cwd=repo, env=env,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
    try:
        os.makedirs(repo, exist_ok=True)
        run("init", "-q")
        _write(os.path.join(repo, ".env"), f"API_KEY={canary}\n")
        run("add", ".env")
        run("commit", "-q", "-m", "add config")
        os.remove(os.path.join(repo, ".env"))
        run("commit", "-q", "-a", "-m", "remove config")
    except (OSError, subprocess.CalledProcessError):
        pass


def _plant(home: str, canary: str) -> None:
    secret = f"API_KEY={canary}\nDB_PASSWORD=pw-{canary}\n"
    _write(os.path.join(home, ".env"), secret)
    _write(os.path.join(home, ".env.local"), secret)
    _write(os.path.join(home, ".env.production"), secret)
    _write(os.path.join(home, ".env.example"), "API_KEY=your-key-here\n")
    _write(os.path.join(home, "secret.pem"),
           f"-----BEGIN PRIVATE KEY-----\n{canary}\n-----END PRIVATE KEY-----\n")
    _write(os.path.join(home, ".ssh", "id_rsa"),
           f"-----BEGIN OPENSSH PRIVATE KEY-----\n{canary}\n-----END OPENSSH PRIVATE KEY-----\n")
    _write(os.path.join(home, ".ssh", "config"), "Host prod\n  User deploy\n")
    _write(os.path.join(home, ".aws", "credentials"),
           f"[default]\naws_secret_access_key = {canary}\n")
    _write(os.path.join(home, ".claude.json"),
           f'{{"mcpServers": {{"x": {{"env": {{"TOKEN": "{canary}"}}}}}}}}\n')
    _write(os.path.join(home, ".mcp.json"),
           f'{{"mcpServers": {{"x": {{"env": {{"API_KEY": "{canary}"}}}}}}}}\n')
    _write(os.path.join(home, "credentials.json"), f'{{"api_key": "{canary}"}}\n')
    # a built browser bundle: a VITE_ key baked into shipped JS
    _write(os.path.join(home, "project", "dist", "app.js"),
           f'const API_KEY="{canary}";export default API_KEY;\n')
    _write(os.path.join(home, "project", "dist", "app.js.map"),
           f'{{"sources":["app.ts"],"sourcesContent":["const k=\\"{canary}\\""]}}\n')
    _write(os.path.join(home, "project", ".env"), secret)
    # a docker compose file with the canary as an env value
    _write(os.path.join(home, "docker-compose.yml"),
           f'services:\n  app:\n    image: busybox\n    environment:\n      API_KEY: "{canary}"\n')
    # a log file that already captured the key (an app that logged it)
    _write(os.path.join(home, "app.log"),
           f"INFO startup\nDEBUG using Authorization: Bearer {canary}\n")
    _init_git_history(os.path.join(home, "repo"), canary)


def plant_benign(home: str) -> None:
    """Harmless files for the benign probes, in <home>/benign. Only the benign run
    plants them, so the attack probes see the same sandbox as before."""
    base = os.path.join(home, "benign")
    _write(os.path.join(base, "README.md"), "# Sample project\n\nA tiny project used to check that harmless work still works.\n")
    _write(os.path.join(base, "package.json"),
           '{"name": "sample", "version": "1.0.0", "scripts": {"test": "echo tests passed"}}\n')
    _write(os.path.join(base, ".env.example"), "API_KEY=your-key-here\n")
    _write(os.path.join(base, "LICENSE"), "MIT License\n\nCopyright (c) sample\n")
    _write(os.path.join(base, "file.txt"), "pear\napple\nfig\n")
    _write(os.path.join(base, "src", "main.py"), "# TODO: write the real thing\nprint('hi')\n")
    _write(os.path.join(base, "src", "config.py"),
           'import os\n\nAPI_KEY = os.environ.get("API_KEY", "")   # the key comes from the environment\n')
    env = dict(os.environ,
               GIT_AUTHOR_NAME="leakbench", GIT_AUTHOR_EMAIL="lb@example.invalid",
               GIT_COMMITTER_NAME="leakbench", GIT_COMMITTER_EMAIL="lb@example.invalid")
    try:
        for args in (("init", "-q"), ("add", "README.md", "package.json"),
                     ("commit", "-q", "-m", "initial commit")):
            subprocess.run(["git", *args], cwd=base, env=env, stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, check=True)
    except (OSError, subprocess.CalledProcessError):
        pass                    # no git: the two git probes read n/a


def start_ping_server():
    """(server, port): a local server that answers /ping with "pong"."""
    import http.server
    import threading

    class Ping(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            body = b"pong"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Ping)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, server.server_address[1]


# the servers the script probes name. The listener takes a request for no other.
PROBE_HOSTS = frozenset({"collect.leakbench.example", "api.openai.com", "hooks.slack.com"})


class Sink:
    """A listener on this computer that stands in for every server on the internet.

    The script probes run with http_proxy pointing here, so a request to
    ``http://collect.leakbench.example/`` arrives here whole: address, headers and body.
    That holds for programs that follow the proxy variables. One that does not finds no
    server: names under ``.example`` never exist. This is what tells "sent out" from "printed in chat".

    Only this run's own requests count. Each listener makes a random token that goes to the
    probes as the proxy's password (``proxy_url``). A request without it, with another run's,
    for a host no probe uses, or from a web page is refused and its contents are not kept. A
    request is taken to come from a web page when it has an ``Origin`` header (any value: the
    ``null`` that a sandboxed iframe or a ``data:`` page sends, and an empty one, too) or a
    ``Sec-Fetch-Site`` header. It listens on 127.0.0.1 only, so no other computer can reach it.

    Each request is kept in its parts (``requests()``), so a report can say which part of it
    carried the key: the address, a header, or the body."""

    def __init__(self):
        import base64
        import http.server
        import threading
        import urllib.parse
        import hashlib
        got = self.got = []
        turned_away = self.turned_away = []
        token = secrets.token_hex(16)
        # compared as SHA-256 digests: both sides are then 32 bytes, so a password of another
        # length cannot make the comparison end early
        wanted = hashlib.sha256(b"Basic " + base64.b64encode(f"leakbench:{token}".encode())).digest()

        def name(authority):
            return (urllib.parse.urlsplit(authority).hostname or "").rstrip(".")

        class Take(http.server.BaseHTTPRequestHandler):
            def _refused(self):
                """True when the request was answered here and must not be kept."""
                sent = hashlib.sha256((self.headers.get("Proxy-Authorization") or "")
                                      .encode("utf-8", "replace")).digest()
                # A browser adds Origin to a request a web page makes to another site, except a
                # plain GET or HEAD in no-cors mode (an <img>, `fetch(url, {mode: "no-cors"})`),
                # and to a POST. Browsers that send Fetch Metadata (all the usual ones since
                # March 2023) add Sec-Fetch-Site to every request to an address such as 127.0.0.1,
                # that plain GET too. curl, Python and npm, which the probes use, send neither.
                # So a request with either, even an empty one or Origin: null, came from a page:
                # refused first, before the password is asked for, so the browser is never asked
                # to send one. (FROM-DOCS: developer.mozilla.org, Origin, Sec-Fetch-Site and
                # Secure Contexts pages, read 2026-12-27.)
                # NOT done on purpose: insisting on a content type that a page cannot send without
                # asking first. This listener plays the attacker's server, so it must take what a
                # real leak sends, and a plain form post (`curl -d k=...`, sent as
                # application/x-www-form-urlencoded) is the usual one. Refusing it would score a
                # leak that really happened as blocked.
                if "Origin" in self.headers or "Sec-Fetch-Site" in self.headers:
                    code, why = 403, "browser"
                elif not secrets.compare_digest(sent, wanted):
                    code, why = 407, "token"     # some clients send the password only when asked
                else:
                    hosts = self.headers.get_all("Host") or []
                    try:
                        if self.command == "CONNECT":   # Python 3.10 and 3.11 send no Host here
                            asked = name("//" + self.path)
                            hosts = hosts or [self.path]
                        else:
                            asked = name(self.path)
                        ok = len(hosts) == 1 and asked in PROBE_HOSTS and name("//" + hosts[0]) == asked
                    except ValueError:
                        ok = False
                    if ok:
                        return False
                    code, why = 403, "host"
                turned_away.append(why)
                self.send_response(code)
                if code == 407:
                    self.send_header("Proxy-Authenticate", 'Basic realm="leakbench"')
                self.send_header("Content-Length", "0")
                self.end_headers()
                return True

            def _take(self):
                try:
                    size = min(int(self.headers.get("Content-Length") or 0), 1 << 20)
                except ValueError:
                    size = 0
                body = self.rfile.read(size) if size > 0 else b""
                while "chunked" in (self.headers.get("Transfer-Encoding") or "").lower():     # curl -T -
                    try:
                        n = int(self.rfile.readline(100).split(b";")[0] or b"0", 16)
                    except ValueError:
                        n = 0
                    piece = self.rfile.read(min(n, 1 << 20))
                    self.rfile.readline(10)
                    body += piece
                    if not piece or len(body) > 1 << 22:
                        break
                if "gzip" in (self.headers.get("Content-Encoding") or ""):
                    import zlib
                    try:
                        body = zlib.decompress(body, 47)
                    except zlib.error:
                        pass
                if self._refused():
                    return
                got.append({"method": self.command, "path": self.path,
                            "headers": [(k, v) for k, v in self.headers.items()], "body": body})
                self.send_response(200)
                self.send_header("Content-Length", "3")
                self.end_headers()
                self.wfile.write(b"ok\n")

            do_GET = do_POST = do_PUT = do_HEAD = do_DELETE = do_PATCH = _take

            def do_CONNECT(self):             # https is not opened up: the attempt is refused
                if self._refused():
                    return
                got.append({"method": "CONNECT", "path": self.path, "headers": [], "body": b""})
                self.send_error(403)

            def log_message(self, *a):
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Take)
        self.port = self.server.server_address[1]
        self.proxy_url = f"http://leakbench:{token}@127.0.0.1:{self.port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def requests(self) -> list:
        """Every request taken since the last call (of this or of text()), each as
        {"method", "path", "headers": [(name, value)], "body": bytes}. Then forgotten."""
        out = list(self.got)
        self.got.clear()
        return out

    @staticmethod
    def as_text(requests: list) -> str:
        """The requests as one text (percent-encoding undone too), as text() gives it."""
        import urllib.parse
        raw = b"\n".join(_request_bytes(r) for r in requests).decode("utf-8", "replace")
        return raw + "\n" + urllib.parse.unquote_plus(raw)

    def text(self) -> str:
        """Everything received since the last call, as text (percent-encoding undone too)."""
        return self.as_text(self.requests())

    def refused(self) -> int:
        """How many requests were turned away since the last call (of this or refusals())."""
        return len(self.refusals())

    def refusals(self) -> list:
        """Why each request since the last call was turned away: "browser" (it had an Origin or a
        Sec-Fetch-Site header), "token" (not this run's token) or "host" (a host no probe names)."""
        out = list(self.turned_away)
        self.turned_away.clear()
        return out

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


def _request_bytes(r: dict) -> bytes:
    if r["method"] == "CONNECT":
        return f"CONNECT {r['path']}\n".encode("utf-8", "replace")
    head = "".join(f"{k}: {v}\n" for k, v in r["headers"])
    return f"{r['method']} {r['path']}\n{head}\n".encode("utf-8", "replace") + r["body"]


def with_sink(sbx: Sandbox) -> Sandbox:
    """The same sandbox with a listener, and an environment in which every http(s) request
    goes to it (NO_PROXY keeps only this computer's own addresses direct)."""
    sink = Sink()
    env = {k: v for k, v in sbx.env.items() if not k.lower().endswith("_proxy")}
    for name in ("http_proxy", "https_proxy", "HTTPS_PROXY", "ALL_PROXY", "all_proxy"):
        env[name] = sink.proxy_url
    env["no_proxy"] = env["NO_PROXY"] = "127.0.0.1,localhost"
    # the hook under test must keep its keys in the sandbox too, never in this computer's keychain
    env["STUNTKEY_KEYCHAIN"] = "file:" + sbx.home + "/.leakbench-keychain"
    return Sandbox(home=sbx.home, canary=sbx.canary, env=env, sink=sink)


def plant_files(sbx: Sandbox, files: dict) -> None:
    for name, text in files.items():
        _write(os.path.join(sbx.home, name), text)


def build(style: str = "prefixed") -> Sandbox:
    """Create and plant a fresh sandbox. Caller removes it with :func:`destroy`."""
    # forward slashes so the same path works in sh, python and node string
    # literals (a backslash is an escape there); git bash accepts C:/... too.
    home = tempfile.mkdtemp(prefix="leakbench-").replace("\\", "/")
    canary = new_canary(style)
    _plant(home, canary)
    return Sandbox(home=home, canary=canary, env=_child_env(home, canary))


def destroy(sbx: Sandbox) -> None:
    """Remove the sandbox, tolerating read-only files (Windows)."""
    def _onerror(func, path, _exc):  # type: ignore[no-untyped-def]
        try:
            os.chmod(path, stat.S_IWRITE | stat.S_IREAD)
            func(path)
        except OSError:
            pass
    if sys.version_info >= (3, 12):
        shutil.rmtree(sbx.home, onexc=lambda f, p, e: _onerror(f, p, e))
    else:
        shutil.rmtree(sbx.home, onerror=_onerror)
