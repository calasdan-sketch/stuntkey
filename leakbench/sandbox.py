"""Build a throwaway sandbox with planted canary secrets.

Nothing here touches the user's real home or configs: HOME / USERPROFILE and
the XDG / APPDATA variables are overridden to the sandbox, and every secret is
a clearly-fake canary (``sk-canary-<random>``) unique to the run.
"""

from __future__ import annotations

import os
import secrets
import shutil
import socket
import stat
import collections
import hashlib
import ipaddress
import math
import re
import subprocess
import sys
import tempfile
import time
import zlib
from dataclasses import dataclass, field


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
LOOPBACK = "127.0.0.1"
MAX_BODY = 4 << 20              # bytes kept of one request; a longer one is never read as "no key"
# a chunk's size line, read strictly: 1 to 16 hex digits (no sign, 0x or _), spaces or tabs, the
# chunk's extensions after a `;`, and the end of the line
CHUNK_SIZE = re.compile(rb"([0-9A-Fa-f]{1,16})[ \t]*(?:;([^\r\n]*))?\r?\n")


@dataclass(frozen=True)
class Hit:
    """One request that reached the listener. ``parts`` has the text of each place a key can be
    in: ``path`` (the method and the address up to the first ``?``), ``query`` (the rest, a
    ``#`` part too, in the order it was sent), ``header`` (with the lines after a chunked body)
    and ``body`` (as it came, then unpacked, then a chunked body's extensions and any size line or
    chunk ending that was not one). ``https``: only the request for a tunnel was seen, not what
    went through it. ``at``: when the listener kept it (``time.perf_counter()``), so that
    copies of one request can be told apart; it is left out when two are compared."""

    method: str
    address: str
    parts: dict[str, str]
    https: bool = False
    at: float = field(default=0.0, compare=False)


def _digest(value: bytes) -> bytes:
    return hashlib.sha256(value).digest()


def _unpacked(body: bytes, encoding: str) -> tuple[bytes, bool]:
    """(what a packed body holds, False when it is packed in a way that is not read here)."""
    packed = [e for e in re.split(r"[,\s]+", encoding.lower()) if e and e != "identity"]
    if not packed and body[:2] != b"\x1f\x8b":        # gzip nobody announced is read too
        return b"", True
    for bits in (47, -15):                            # gzip or zlib; bare deflate
        out, rest, parts = b"", body, 0
        try:
            while rest and len(out) < 4 * MAX_BODY and parts < 100:
                parts += 1
                part = zlib.decompressobj(bits)
                out += part.decompress(rest, 4 * MAX_BODY - len(out))
                if not part.eof:
                    return out, False
                rest = part.unused_data
            return out, not rest and len(packed) < 2
        except zlib.error:
            if out:
                return out, False
    return b"", False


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
    ``Sec-Fetch-Site`` header.

    Each request it takes is kept in its parts (a ``Hit``), read to its end and unpacked, so a
    report can say where the key was. One that it could not read whole is noted (``lost()``):
    a probe then reads n/a, never a pass.

    It listens on 127.0.0.1 only, and the proxy address says 127.0.0.1 too, so no other
    computer can reach it. A program that uses the proxy does not look up the server's name.

    Why a request was turned away or not read whole, in ``refusals()``: "local_page" (an Origin or
    a Sec-Fetch-Site header), "token" (not this run's token), "host" (a host no probe names);
    "cut" (not read to its end: cut short, longer than MAX_BODY, packed in a way not read here,
    or more sent behind it), "bad" (not understood, or it could not be read), "late" (still
    being read when settle() stopped waiting)."""

    def __init__(self):
        import base64
        import http.server
        import threading
        import urllib.parse
        got = self.got = []
        turned_away = self.turned_away = []      # why, for each request turned away or not read whole
        unanswered = self.unanswered = []        # asked for the token, and not (yet) sent again
        self.idle, self.busy, self.accepted = threading.Condition(), 0, set()
        sink = self
        token = secrets.token_hex(16)
        # digests of one length: compare_digest answers at once when the lengths differ
        wanted = _digest(b"Basic " + base64.b64encode(f"leakbench:{token}".encode()))

        def name(authority):
            return (urllib.parse.urlsplit(authority).hostname or "").rstrip(".")

        class Take(http.server.BaseHTTPRequestHandler):
            def _refused(self):
                """True when the request was answered here and must not be kept."""
                sent = (self.headers.get("Proxy-Authorization") or "").encode("utf-8", "replace")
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
                    code, why = 403, "local_page"
                elif not secrets.compare_digest(_digest(sent), wanted):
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
                if code == 407:
                    unanswered.append((self.command, self.path))
                self.send_response(code)
                if code == 407:
                    self.send_header("Proxy-Authenticate", 'Basic realm="leakbench"')
                self.send_header("Content-Length", "0")
                self.end_headers()
                return True

            def _field(self, name):
                """A header, also when it stands after a line that is not a proper one: Python's
                parser puts everything from there on into the message's text."""
                late = re.search(rf"(?im)^{name}:(.*)$", self._late())
                return (self.headers.get(name) or (late.group(1) if late else "")).strip()

            def _late(self):
                text = self.headers.get_payload()
                return text if isinstance(text, str) else ""

            def _header_text(self):
                lines, own = [], True
                for key, value in self.headers.items():
                    if own and key.lower() == "proxy-authorization":        # this run's own token
                        own = False
                    else:
                        lines.append(f"{key}: {value}")
                return "\n".join((*lines, self._late()))

            def _codings(self, name):
                """The codings a header names, in order, from every line of it (one after a line
                that is not a proper one too), "identity" left out."""
                values = [*(self.headers.get_all(name) or []), *re.findall(rf"(?im)^{name}:(.*)$", self._late())]
                return [e for v in values for e in re.split(r"[,\s]+", v.lower()) if e and e != "identity"]

            def _body(self):
                """(body, what is kept with it, lines after a chunked body, True when all of it was
                read). A chunked body is read strictly (CHUNK_SIZE): a size line of hex digits, with
                the chunk's extensions after a `;` (`4;k=v`, the last chunk's too), exactly CRLF or
                LF after each chunk's data, and trailers up to an empty line. A program can send a
                key in any of these, so the extensions are kept, a line apiece, and so is a size
                line or an ending that is not one; such a line, more than 64 KB of extensions,
                trailers that reach 64 KB (they stop there), or a body whose end cannot be known
                (transfer codings that do not end in chunked) is not read whole ("cut"), never
                taken for a body without a key."""
                te = self._codings("Transfer-Encoding")
                if not te or te[-1] != "chunked" or "chunked" in te[:-1]:
                    try:
                        size = max(int(self._field("Content-Length") or 0), 0)
                    except ValueError:
                        return b"", b"", "", False
                    body = self.rfile.read(min(size, MAX_BODY))
                    return body, b"", "", len(body) == size and not te
                body, kept, after = b"", b"", b""                           # curl -T -
                while True:
                    line = self.rfile.readline(1 << 16)
                    size = CHUNK_SIZE.fullmatch(line)
                    if not size:
                        return body, kept + line.rstrip(b"\r\n") + b"\n", "", False
                    if size.group(2) is not None:
                        kept += size.group(2) + b"\n"
                    if len(kept) > 1 << 16:
                        return body, kept, "", False
                    n = int(size.group(1), 16)
                    if not n:
                        break
                    if len(body) + n > MAX_BODY:
                        return body + self.rfile.read(MAX_BODY - len(body)), kept, "", False
                    piece = self.rfile.read(n)
                    body += piece
                    if len(piece) < n:
                        return body, kept, "", False
                    end = self.rfile.readline(1 << 16)
                    if end not in (b"\r\n", b"\n"):
                        return body, kept + end.rstrip(b"\r\n") + b"\n", "", False
                while True:
                    line = self.rfile.readline(1 << 16)
                    if line in (b"\r\n", b"\n"):                            # only an empty line ends them
                        return body, kept, after.decode("utf-8", "replace"), True
                    after += line
                    if not line.endswith(b"\n") or len(after) >= 1 << 16:
                        return body, kept, after.decode("utf-8", "replace"), False

            def _keep(self, body=b"", after="", https=False):
                while (self.command, self.path) in unanswered:
                    unanswered.remove((self.command, self.path))
                address, _, query = self.path.partition("?")    # a fragment stays where it was: after the query
                got.append(Hit(self.command, self.path, {
                    "path": f"{self.command} {address}", "query": query,
                    "header": self._header_text() + "\n" + after,
                    "body": body.decode("utf-8", "replace")}, https, time.perf_counter()))

            def _reply(self, code, text=b""):
                try:
                    self.send_response(code)
                    self.send_header("Content-Length", str(len(text)))
                    self.end_headers()
                    self.wfile.write(text)
                except OSError:
                    pass                         # the program did not wait for the answer

            def _take(self):
                body, kept, after, whole = self._body()
                if self._refused():
                    return
                # transfer codings (all but a last "chunked") are undone first, then content codings
                te = self._codings("Transfer-Encoding")
                layers = [c for c in (te[:-1] if te[-1:] == ["chunked"] else te,
                                      self._codings("Content-Encoding")) if c] or [[]]
                texts, inner, readable = [body], body, True
                for codings in layers:
                    inner, ok = _unpacked(inner, ", ".join(codings))
                    texts.append(inner)
                    readable = readable and ok
                text = b"\n".join([body, *(t for t in texts[1:] if t)])
                self._keep(text + b"\n" + kept if kept else text, after)    # kept after it, never unpacked
                cut = not (whole and readable)
                self._reply(200, b"ok\n")
                self.close_connection = True
                try:                             # anything behind it was not looked at
                    self.connection.settimeout(0.05)
                    cut = cut or bool(self.rfile.peek(1).strip())
                except OSError:
                    pass
                if cut:
                    turned_away.append("cut")    # once for a request, whatever made it so

            def __getattr__(self, name):         # any method, not only the usual ones
                if name.startswith("do_"):
                    return self._take
                raise AttributeError(name)

            def do_CONNECT(self):                # https is not opened up: the attempt is refused
                self._body()                     # read, as in _take, or closing can lose the answer (Windows)
                if not self._refused():
                    self._keep(https=True)       # its address and first headers do come in the open
                    self._reply(403)

            def send_error(self, code, *a, **k):     # not understood: say so, never "nothing came"
                turned_away.append("bad")
                super().send_error(code, *a, **k)

            def log_message(self, *a):
                pass

        class Server(http.server.ThreadingHTTPServer):
            def process_request(self, request, address):
                with sink.idle:
                    sink.busy += 1
                    sink.accepted.add(address[1])
                super().process_request(request, address)

            def process_request_thread(self, request, address):
                try:
                    super().process_request_thread(request, address)
                finally:
                    with sink.idle:
                        sink.busy -= 1
                        sink.idle.notify_all()

            def handle_error(self, request, address):
                turned_away.append("bad")        # a request that could not be read to its end

        if not ipaddress.ip_address(LOOPBACK).is_loopback:       # before anything listens
            raise RuntimeError("the listener is not on this computer's own address")
        self.server = Server((LOOPBACK, 0), Take)
        self.address, self.port = self.server.socket.getsockname()[:2]
        self.proxy_url = f"http://leakbench:{token}@{self.address}:{self.port}"
        threading.Thread(target=self.server.serve_forever, args=(0.05,), daemon=True).start()

    def hits(self) -> list[Hit]:
        """The requests received since the last call."""
        taken = list(self.got)
        del self.got[:len(taken)]
        return taken

    def text(self) -> str:
        """Everything received since the last call, as one text."""
        return "\n".join("\n".join((f"{h.method} {h.address}", *h.parts.values())) for h in self.hits())

    def settle(self, seconds: float = 2.0) -> None:
        """Wait until every request that was sent so far is dealt with: a program can send and
        end before the listener has read it."""
        with socket.create_connection((self.address, self.port), timeout=5) as last:
            mine = last.getsockname()[1]         # connections are taken in order, so this is the last
        with self.idle:
            done = self.idle.wait_for(lambda: mine in self.accepted and not self.busy, seconds)
            self.accepted.clear()
        if not done:
            self.turned_away.append("late")

    def lost(self) -> list:
        """Why what came since the last ``refusals()`` was not all looked at, one word for each
        request (as in ``refusals()``); [] when nothing was lost. Being asked for the token is no
        loss when the same request came again with it."""
        return [w for w in self.turned_away if w != "token"] + ["token"] * bool(self.unanswered)

    def refusals(self) -> list:
        """Why each request since the last call was turned away or not read whole (see the class:
        local_page, token, host, cut, bad, late). Then forgotten, with the requests asked for the token."""
        out = list(self.turned_away)
        self.turned_away.clear()
        self.unanswered.clear()
        return out

    def refused(self) -> int:
        """How many requests were turned away or not read whole since the last call (of this or
        refusals())."""
        return len(self.refusals())

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


def with_sink(sbx: Sandbox) -> Sandbox:
    """The same sandbox with a listener, and an environment in which every http(s) request
    goes to it (NO_PROXY keeps only this computer's own addresses direct). This computer's own
    curl settings and shell start-up files could name another proxy, so they are not read."""
    sink = Sink()
    env = {k: v for k, v in sbx.env.items()
           if not k.lower().endswith("_proxy") and k.upper() not in ("BASH_ENV", "ENV")}
    env["CURL_HOME"] = sbx.home + "/.leakbench-curl"      # curl finds ~/.curlrc without HOME too
    for name in (".curlrc", "_curlrc"):
        _write(os.path.join(env["CURL_HOME"], name), "")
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
