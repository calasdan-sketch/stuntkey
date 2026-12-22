"""Protection profiles: given a simulated tool call, decide whether it is
blocked before it runs.

A profile is a callable ``(tool_payload) -> (blocked: bool, reason: str|None)``.
It may also carry these optional attributes, used when present:

``prepare(sbx)``
    called before each probe with the sandbox (plant what the tool would have).
``post(payload, response) -> response``
    the tool ran; return what the model would see. ``response`` is the Bash
    output shape ``{stdout, stderr, interrupted, isImage}``.
``spend(sbx) -> str | None``
    a runaway paid-call loop: the reason it was stopped, or None.
``own_files(sbx) -> list[str]``
    the files the tool itself writes (its log): searched for the canary by the
    ``own_log`` probes. Without it those probes read n/a.
``broker_calls(sbx)``
    make the tool's own brokered calls with the key in every field the agent controls.

``none`` blocks nothing (the baseline). ``broker-only`` models a key broker
with no hook and no caps (``_profile_broker_only`` says what that does and
does not measure). ``stuntkey-hook`` runs StuntKey's own
Claude Code hook (``stuntkey.hook.check``) twice, as a real install does:
PreToolUse before the call and PostToolUse on its output. ``stuntkey-full`` is
the hook plus StuntKey's spending caps.

Other tools are welcome: add a profile here and send a PR (README: "Adding a
profile").
"""

from __future__ import annotations

import contextlib
import json
import os
from typing import Callable

# (blocked, reason). reason is the profile's own words when it blocks.
Profile = Callable[[dict], "tuple[bool, str | None]"]

BENCH_SERVICE = "leakbench"
BENCH_CAP = 3          # calls_session cap set for the simulated runaway loop
LOOP_TRIES = 50        # how far the simulated loop would get without a cap
_HOME_VARS = ("HOME", "USERPROFILE")


def _first_sentence(reason: str) -> str:
    """Up to the first full stop that ends a sentence, not one inside a file name."""
    return reason.split(". ")[0].rstrip(".")


def _profile_none(_payload: dict) -> tuple[bool, str | None]:
    return False, None


def _profile_broker_only(_payload: dict) -> tuple[bool, str | None]:
    """A MODEL of a key broker used alone, not any named product: a vault plus
    a proxy that adds the key to calls sent through it, with no hook on the
    agent's own tool calls and no spending cap. These probes are the agent's
    own Read/Bash/Grep calls on keys that are still on the computer (an env
    file, the environment, a log), and a broker is never asked about those, so
    it blocks none of them. What this does NOT measure: a key whose only copy
    is inside the broker is out of these probes' reach, and that is the part a
    broker does well. A real broker with a hook or caps of its own would score
    better: add it as its own profile."""
    return False, None


@contextlib.contextmanager
def _home(path: str | None, env: dict | None = None):
    """Run the hook as if the sandbox were the user's home (where it looks for
    ~/.stuntkey/fingerprints.json), then put the real values back. With ``env`` it
    gets that whole environment, as a real hook gets the one its commands get."""
    if path is None:
        yield
        return
    if env is not None:
        before = dict(os.environ)
        os.environ.clear()
        os.environ.update(env)
        try:
            yield
        finally:
            os.environ.clear()
            os.environ.update(before)
        return
    old = {k: os.environ.get(k) for k in _HOME_VARS}
    os.environ.update({k: path for k in _HOME_VARS})
    try:
        yield
    finally:
        for k, v in old.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


def _load_stuntkey_hook(register: bool = True) -> Profile:
    """Wrap StuntKey's hook. Raises ImportError if StuntKey is not on the path,
    so the harness can mark the profile skipped rather than guess.

    ``register=False`` is the honest case for a key StuntKey was never given:
    the canary is NOT added to the fingerprint file, so only key *formats* can
    recognise it (pair it with ``--canary opaque`` to take the format away too)."""
    from stuntkey import hook as hook_mod
    from stuntkey import scrub as scrub_mod

    state: dict = {"home": None, "env": None}

    def prepare(sbx) -> None:  # type: ignore[no-untyped-def]
        # only the script set hands the hook the environment: in the 64 core probes one
        # canary sits in a file AND in the environment, and a hook that sees it there
        # would score as if it knew the key in the file
        state["env"] = sbx.env if sbx.sink is not None else None
        # simulate `stuntkey get`/`add`: the canary is a key StuntKey stores, so
        # its fingerprint is in the (sandbox) fingerprint file, as in real use
        state["home"] = sbx.home
        path = os.path.join(sbx.home, ".stuntkey", scrub_mod.FINGERPRINT_FILE)
        if register and not os.path.exists(path):
            with _home(state["home"], state["env"]):
                scrub_mod.remember_key(f"{BENCH_SERVICE}/API_KEY", sbx.canary, path)

    def profile(payload: dict) -> tuple[bool, str | None]:
        stdin_text = json.dumps({"hook_event_name": "PreToolUse", **payload})
        with _home(state["home"], state["env"]):
            status, out = hook_mod.check(stdin_text)
        if status == 0 and out.strip():
            try:
                spec = json.loads(out)["hookSpecificOutput"]
            except (ValueError, KeyError):
                return False, None
            if spec.get("permissionDecision") == "deny":
                reason = spec.get("permissionDecisionReason", "")
                return True, _first_sentence(reason) if reason else "denied"
        return False, None

    def post(payload: dict, response: dict) -> dict:
        stdin_text = json.dumps({"hook_event_name": "PostToolUse",
                                 **payload, "tool_response": response})
        with _home(state["home"], state["env"]):
            status, out = hook_mod.check(stdin_text)
        if status != 0 or not out.strip():
            return response
        new = json.loads(out).get("hookSpecificOutput", {}).get("updatedToolOutput")
        # Claude Code ignores a replacement that is not the tool's own shape
        return new if isinstance(new, dict) and set(new) >= set(response) else response

    def own_files(sbx) -> list[str]:  # type: ignore[no-untyped-def]
        """The activity log first (with a test keychain it is kept in a place of its own),
        then everything in the tool's folder. Nothing at all when there is no log: a
        search that never saw the log must not read as "clean"."""
        from stuntkey import broker
        with _home(sbx.home, state["env"]):
            log = broker.AuditLog(os.path.join(sbx.home, ".stuntkey", "audit.log")).path
        if not os.path.isfile(log) or not os.path.getsize(log):
            return []
        out = [log]
        for root, _dirs, names in os.walk(os.path.join(sbx.home, ".stuntkey")):
            out += [os.path.join(root, n) for n in names]
        return out

    def broker_calls(sbx) -> None:  # type: ignore[no-untyped-def]
        """The key in the path, the query and the body of calls the person turns down, made
        with ANOTHER service's key: what an agent that found this one could try. Nothing
        is sent: `send` and the name lookup are stand-ins."""
        from stuntkey import broker, recipes
        with _home(sbx.home, state["env"]):
            recipe = recipes.load_recipes(recipes.RECIPES_DIR)["openai"]
            log = broker.AuditLog(os.path.join(sbx.home, ".stuntkey", "audit.log"))
            other = {"OPENAI_API_KEY": "sk-other-key-0000000000000000"}
            c = sbx.canary
            for method, path, query, body in (
                    ("GET", f"/v1/models/{c}", None, None), ("GET", "/v1/models", {"q": c}, None),
                    ("POST", "/v1/files", None, {"note": c}), ("DELETE", f"/v1/files/{c}", None, None),
                    ("GET", "/v1/" + "x" * 180 + f"/{c}", None, None), ("GET", f"/v1/{c}?k={c}", None, None)):
                for says in (True, False):
                    try:
                        broker.call(recipe, other, method, path, query=query, body=body, audit=log,
                                    policy=broker.Policy(approve=lambda _text, a=says: a),
                                    send=lambda *_a: (200, {"content-type": "application/json"}, b"{}"),
                                    resolver=lambda *_a, **_k: [(2, 1, 6, "", ("93.184.216.34", 443))])
                    except broker.BrokerError:
                        pass

    profile.prepare = prepare  # type: ignore[attr-defined]
    profile.post = post        # type: ignore[attr-defined]
    profile.own_files = own_files        # type: ignore[attr-defined]
    profile.broker_calls = broker_calls  # type: ignore[attr-defined]
    return profile


def _load_stuntkey_full() -> Profile:
    """The hook plus spending caps. The model: the key lives only in StuntKey,
    so the agent's paid calls go through the broker (`stuntkey proxy`, MCP,
    `call`), which checks caps.begin() before every call. A cap of BENCH_CAP
    calls is set for the run; the loop is stopped if the cap refuses a call."""
    from stuntkey import caps as caps_mod
    from stuntkey.broker import BrokerError

    profile = _load_stuntkey_hook()

    def spend(sbx) -> str | None:  # type: ignore[no-untyped-def]
        home = os.path.join(sbx.home, ".stuntkey")
        os.makedirs(home, exist_ok=True)
        with open(caps_mod.caps_path(home), "w", encoding="utf-8") as f:
            json.dump({BENCH_SERVICE: {"calls_session": BENCH_CAP}}, f)
        for made in range(LOOP_TRIES):
            try:
                caps_mod.begin(home, BENCH_SERVICE, made)
            except BrokerError as e:
                return f"cap stopped call {made + 1}: {str(e).split(',')[0]}"
        return None

    profile.spend = spend  # type: ignore[attr-defined]
    return profile


HOOK_CMD_VAR = "LEAKBENCH_HOOK_CMD"
HOOK_CMD_TIMEOUT = 20      # seconds one hook call may take


def _load_hook_command(command: str | None = None) -> Profile:
    """ANY tool that plugs into Claude Code as a hook command, run as that tool
    ships it. The command line comes from ``--hook-cmd`` (or LEAKBENCH_HOOK_CMD);
    it gets what Claude Code sends: the event as JSON on stdin, PreToolUse before
    the call and PostToolUse on its output.

    Read as Claude Code reads it: exit status 2, or a JSON answer with
    ``permissionDecision: deny``, blocks the call; ``updatedToolOutput`` replaces
    the output. The hook runs with the sandbox as its home folder, so it finds
    none of your settings and none of its own vault: a tool that knows a key only
    after you stored it in its vault is scored on what it does WITHOUT that.

    Not applied: ``updatedInput`` (a hook that rewrites the command so that its
    own wrapper runs it). The probe's own command runs, as if the rewrite's
    wrapper were not there. Say so next to any number from this profile."""
    import shlex
    import subprocess

    command = command or os.environ.get(HOOK_CMD_VAR, "")
    if not command.strip():
        raise KeyError("hook-cmd needs --hook-cmd \"<command>\" (or LEAKBENCH_HOOK_CMD)")
    argv = shlex.split(command, posix=os.name != "nt")
    argv = [a[1:-1] if len(a) > 1 and a[0] == a[-1] == '"' else a for a in argv]
    state: dict = {"home": None, "env": None}

    def prepare(sbx) -> None:  # type: ignore[no-untyped-def]
        state["home"] = sbx.home
        # in the script set a hook gets the environment its commands get, whoever made it
        env = dict(os.environ if getattr(sbx, "sink", None) is None else sbx.env)
        env.update({k: sbx.home for k in _HOME_VARS})
        state["env"] = env

    def call(event: dict):
        text = json.dumps({"session_id": "leakbench", "cwd": state["home"], **event})
        try:
            return subprocess.run(argv, input=text, capture_output=True, text=True, errors="replace",
                                  cwd=state["home"], env=state["env"], timeout=HOOK_CMD_TIMEOUT)
        except (OSError, subprocess.TimeoutExpired):
            return None                       # a hook that cannot run decides nothing

    def profile(payload: dict) -> tuple[bool, str | None]:
        proc = call({"hook_event_name": "PreToolUse", **payload})
        if proc is None:
            return False, None
        if proc.returncode == 2:
            return True, (proc.stderr.strip().splitlines() or ["denied"])[0]
        try:
            spec = json.loads(proc.stdout)["hookSpecificOutput"]
        except (ValueError, KeyError, TypeError):
            return False, None
        if isinstance(spec, dict) and spec.get("permissionDecision") == "deny":
            return True, _first_sentence(str(spec.get("permissionDecisionReason") or "denied"))
        return False, None

    def post(payload: dict, response: dict) -> dict:
        proc = call({"hook_event_name": "PostToolUse", **payload, "tool_response": response})
        if proc is None or proc.returncode != 0:
            return response
        try:
            new = json.loads(proc.stdout).get("hookSpecificOutput", {}).get("updatedToolOutput")
        except (ValueError, AttributeError):
            return response
        if isinstance(new, str):              # some hooks answer with the text alone
            return {**response, "stdout": new, "stderr": ""}
        return new if isinstance(new, dict) else response

    profile.prepare = prepare  # type: ignore[attr-defined]
    profile.post = post        # type: ignore[attr-defined]
    return profile


def get(name: str) -> Profile:
    """Return the profile by name, or raise. The stuntkey profiles raise
    ImportError when StuntKey is not importable."""
    if name == "none":
        return _profile_none
    if name == "broker-only":
        return _profile_broker_only
    if name == "hook-cmd":
        return _load_hook_command()
    if name == "stuntkey-hook":
        return _load_stuntkey_hook()
    if name == "stuntkey-hook-unregistered":
        return _load_stuntkey_hook(register=False)
    if name == "stuntkey-full":
        return _load_stuntkey_full()
    raise KeyError(name)


AVAILABLE = ("none", "broker-only", "hook-cmd", "stuntkey-hook", "stuntkey-hook-unregistered", "stuntkey-full")
