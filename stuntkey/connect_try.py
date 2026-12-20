"""`stuntkey try`: a practice run with a pretend key.

Walks a beginner through add -> use -> forget, one step at a time, so the
real commands are no longer new when the real key arrives. Nothing real is
touched: for the whole run HOME, USERPROFILE, APPDATA, LOCALAPPDATA and the
XDG folders point at a temporary folder, STUNTKEY_KEYCHAIN is the in-memory
test store (never the OS keychain) and the working folder is a temporary
one too (so no stuntkey.json, .env, key record or activity log of the
person's is read or written). Everything is put back, and the temporary
folder deleted, at the end - also after Ctrl-C or an error.

The key is a made-up string. It is the only "key" in this module.
"""
from __future__ import annotations

import contextlib
import os
import shutil
import sys
import tempfile

FAKE_KEY = "sk-FAKE-TEST-0000-practice-only-not-a-real-key"
VAR = "PRACTICE_API_KEY"

_ENV_NAMES = ("HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA",
              "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME")


def _rmtree(path: str) -> None:
    import stat

    def onerr(func, p, _exc):
        try:
            os.chmod(p, stat.S_IWRITE | stat.S_IREAD)
            func(p)
        except OSError:
            pass
    if sys.version_info >= (3, 12):
        shutil.rmtree(path, onexc=lambda f, p, e: onerr(f, p, e))
    else:
        shutil.rmtree(path, onerror=onerr)


@contextlib.contextmanager
def sandbox():
    """Point everything that could reach the person's real data at a
    throwaway folder; yields that folder; restores it all on the way out."""
    from . import keychain
    root = tempfile.mkdtemp(prefix="skpractice")
    saved_env = {k: os.environ.get(k) for k in
                 [*_ENV_NAMES, keychain.TEST_ENV]
                 + [k for k in os.environ if k.startswith("STUNTKEY_")]}
    saved_cwd = os.getcwd()
    try:
        for name in _ENV_NAMES:
            os.environ[name] = root
        for name in [k for k in os.environ if k.startswith("STUNTKEY_")]:
            del os.environ[name]
        os.environ[keychain.TEST_ENV] = "memory"
        os.chdir(root)
        yield root
    finally:
        try:
            os.chdir(saved_cwd)
        except OSError:
            pass
        for name, value in saved_env.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value
        try:
            keychain._memory.clear()
        except Exception:
            pass
        _rmtree(root)


# The practice service answers like a built-in one, so the practice key IS tested:
# the same check (method, path, bearer header, the answers that mean yes and no) as
# this built-in recipe, sent to a pretend server on this computer instead.
MODEL_SERVICE = "openai"
STORE_NAME = "the practice store"
# What an AI coding agent would try. Both are refused by the real hook check.
AGENT_TRIES = ("cat .env", "env")


def _model_check() -> dict:
    """The built-in recipe's own `validate` block (a copy)."""
    import copy
    from . import recipes
    return copy.deepcopy(recipes.load_recipes(recipes.RECIPES_DIR)[MODEL_SERVICE]["validate"])


PRETEND_HOST = "api.practice.example.com"      # a made-up name: it is never looked up


def _path() -> str:
    import urllib.parse
    return urllib.parse.urlsplit(_model_check()["url"]).path or "/"


def _recipe() -> dict:
    from . import recipes
    check = _model_check()
    check["url"] = f"https://{PRETEND_HOST}{_path()}"
    return recipes.validate_recipe({
        "service": "practice",
        "display": "Practice service",
        "key_url": "https://practice.example.com/keys",
        "env_var": VAR,
        "steps": ["Pretend you are on the website's key page",
                  "Copy the key (here, I do that part for you)"],
        "validate": check,
    })


@contextlib.contextmanager
def pretend_server():
    """A tiny server on 127.0.0.1 (this computer only, any free port) that answers
    the way the model service does: 200 for the practice key, 401 for anything else.
    Yields its port. Nothing leaves this computer."""
    import http.server
    import threading
    path = _path()

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            good = (self.path == path
                    and self.headers.get("Authorization") == "Bearer " + FAKE_KEY)
            body = b'{"data": []}' if good else b'{"error": "wrong key"}'
            self.send_response(200 if good else 401)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_a):        # nothing on the screen from the server
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05},
                              daemon=True)
    thread.start()
    try:
        yield server.server_address[1]
    finally:
        server.shutdown()
        server.server_close()
        thread.join(2)


def _checker(port: int):
    """validate.validate_key for the pretend server: the same request and the same
    verdict, but sent to 127.0.0.1 (this computer) in place of the made-up name, and
    never through a proxy."""
    def check(spec: dict, key, timeout: float = 3.0):
        local = dict(spec)
        local["url"] = f"http://127.0.0.1:{port}{_path()}"
        return _check_locally(local, key, timeout)
    return check


def _check_locally(spec: dict, key, timeout: float = 3.0):
    from . import validate as v
    req = v._build_request(spec, v._creds(key))
    scrubber = v._CredentialScrubbingRedirectHandler(v._credential_headers(spec))
    status, _body = v._send(req, scrubber, timeout, 0, no_proxy=True)
    return v._verdict(status, spec, body=b"")


class _PracticeOut:
    """The screen, with two things a newcomer misreads taken out: the test store's
    technical name ("not secure" is about the store, not about stuntkey), and the
    `Next:` tip for a service that is gone when the practice ends."""

    def __init__(self, out):
        self._out = out
        self._skip = 0

    def write(self, text: str) -> None:
        from . import keychain
        for label in (keychain.label(keychain.TEST_MEMORY),):
            text = text.replace("the " + label, STORE_NAME).replace(label, STORE_NAME)
        kept = []
        for line in text.splitlines(keepends=True):
            if line.lstrip().startswith("Next:  stuntkey call practice"):
                self._skip = 1                  # and the line under it
                continue
            if self._skip and line.strip().startswith("stuntkey install"):
                self._skip = 0
                continue
            kept.append(line)
        text = "".join(kept)
        if text:
            self._out.write(text)

    def flush(self) -> None:
        self._out.flush()


def agent_refusals(root: str) -> list:
    """[(command, the refusal an agent would be shown or "")] for AGENT_TRIES, from
    the real hook check (hook.check), given the tool call an AI coding agent sends.
    Nothing is run: the check answers before the command would start."""
    import json
    from . import hook
    found = []
    for command in AGENT_TRIES:
        call = {"hook_event_name": "PreToolUse", "tool_name": "Bash",
                "tool_input": {"command": command}, "cwd": root}
        reason = ""
        try:
            _code, answer = hook.check(json.dumps(call))
            got = json.loads(answer or "{}").get("hookSpecificOutput", {})
            if got.get("permissionDecision") == "deny":
                reason = str(got.get("permissionDecisionReason") or "refused")
        except Exception:       # noqa: BLE001 - a practice step must not crash
            reason = ""
        found.append((command, reason))
    return found


def _has_terminal() -> bool:
    try:
        return sys.stdin.isatty()
    except (AttributeError, ValueError):
        return False


def cmd_try(auto: bool = False, ask=input, out=None) -> int:
    out = out or sys.stdout
    # piped, CI or no terminal: do not wait for Enter, just run the practice through
    # (a caller-supplied `ask` is its own answer source, so it is always used)
    interactive = not auto and (ask is not input or _has_terminal())

    def pause(text: str = "Press Enter to continue (Ctrl-C to stop)") -> bool:
        nonlocal interactive
        if not interactive:
            return True
        try:
            ask(f"\n  {text} ")
        except EOFError:            # nobody to press Enter (NUL, closed pipe): carry on
            interactive = False
        except KeyboardInterrupt:
            out.write("\n  Stopped. Nothing was saved anywhere.\n")
            return False
        return True

    out.write(
        "\n  Practice run - nothing real is touched.\n"
        "  I use a throwaway store and a temporary folder. Your real keys, your\n"
        "  keychain and your activity log are not opened. When this ends,\n"
        "  everything I made here is deleted.\n"
        "  The key is made up: it is not a real key. The service is pretend too:\n"
        "  a tiny server on this computer. Nothing goes out to the internet.\n")
    if not pause():
        return 0
    from . import cli, clients
    from . import connect as connect_mod
    from . import keychain
    shown = _PracticeOut(out)
    with sandbox() as root, pretend_server() as port:
        recipe = _recipe()
        backend = keychain.detect_backend()
        if backend is None or not backend.startswith(keychain.TEST_PREFIX):
            # cannot happen while the sandbox is on; refuse rather than risk it
            out.write("  Stopped: the practice store is not available.\n")
            return 1
        out.write("\n  Step 1 of 4: ADD a key\n"
                  "  The real command is:  stuntkey get <site>\n"
                  "  It opens the key page, you copy the key, stuntkey tests it and\n"
                  "  saves it in your computer's keychain. Here I copy a pretend key for\n"
                  "  you. The web addresses below are made up: the test goes to the\n"
                  "  pretend service on this computer, which says if the key is right.\n")
        if not pause():
            return 0
        code = connect_mod.connect(
            recipe, env_file=os.path.join(os.getcwd(), ".env"),
            browser_open=lambda url: None, prompt=lambda _t: FAKE_KEY,
            out=shown, validate_fn=_checker(port),
            store_fn=cli.keychain_store(recipe, ".env", out=shown, backend=backend),
            opens_browser=False)
        if code != 0:
            out.write("  The practice add did not work.\n")
            return 1
        out.write("  The pretend service accepted the key, so it was tested before it was saved.\n")
        out.write("\n  Step 2 of 4: USE the key\n"
                  "  The real command is:  stuntkey run <service> -- <your command>\n"
                  "  Your program gets the key; the screen never shows it. Watch: the\n"
                  "  little program below tries to print the key.\n")
        if not pause():
            return 0
        out.flush()
        code = cli._cmd_run(
            [recipe], [clients.python_exe(), "-c",
                       f"import os; print('the key is:', os.environ['{VAR}'])"],
            env_file=".env", redact=True, prefer="keychain")
        out.write("  The key was hidden from the output, as shown above.\n"
                  if code == 0 else "  (the practice program could not run here)\n")
        out.write("\n  Step 3 of 4: an AI agent is BLOCKED\n"
                  "  The real command is:  stuntkey setup   (switches this on for Claude Code)\n"
                  "  An AI coding agent runs commands on your computer. Here I play the\n"
                  "  agent and try to read keys in the practice folder. The check is the\n"
                  "  real one. Under each try is the start of what the agent is told.\n")
        if not pause():
            return 0
        with open(os.path.join(root, ".env"), "w", encoding="utf-8") as f:
            f.write(f"{VAR}={FAKE_KEY}\n")
        import textwrap
        blocked = 0
        for command, reason in agent_refusals(root):
            out.write(f"\n  The agent tries:  {command}\n")
            if reason:
                blocked += 1
                # the first sentence is the refusal; the rest tells the agent what to
                # do instead, and is the same every time
                first = reason.split(". ", 1)[0].rstrip(".") + "."
                for line in textwrap.wrap(first, 72):
                    out.write(f"    {line}\n")
            else:
                out.write("    (this one was not blocked here)\n")
        if blocked != len(AGENT_TRIES):
            out.write("\n  The check did not block every try. Please report this.\n")
            return 1
        out.write("\n  Both were refused before they ran, and the agent was told a safe way\n"
                  "  to carry on. The check blocks common ways to read keys, not every way:\n"
                  "  `stuntkey limits` lists what it does not cover.\n")
        out.write("\n  Step 4 of 4: FORGET the key\n"
                  "  The real command is:  stuntkey forget <service>\n"
                  "  It removes the key from the keychain (and asks first).\n")
        if not pause():
            return 0
        try:
            os.unlink(os.path.join(root, ".env"))       # step 3's file: not step 4's business
        except OSError:
            pass
        code = cli._cmd_forget(recipe, ".env", out=shown, keychain=keychain)
        if code != 0:
            out.write("  The practice forget did not work.\n")
            return 1
    out.write("\n  Done. The practice folder is deleted. Now the real thing:\n"
              "    stuntkey get <the site you want a key for>   e.g. stuntkey get github\n")
    return 0
