"""`stuntkey doctor`: an advisory row about Claude Code's own sandbox credential
settings (`sandbox.credentials`). Read only: it opens settings files, never
changes them, and never prints a value (only variable NAMES and file PATHS the
person already wrote there).

FROM-DOCS (https://code.claude.com/docs/en/sandboxing, fetched 2026-12-01 and 2026-12-22):
  * `sandbox.credentials` has two lists, `files` and `envVars`; each entry has
    a mode of "deny" or "mask". It affects the sandbox's Bash commands only
    (the page points to CLAUDE_CODE_SUBPROCESS_ENV_SCRUB for all subprocesses).
  * since Claude Code 2.1.341 the sandbox hides a few common places by itself (~/.ssh,
    ~/.aws, ~/.azure ...). A project's .env, npm, GitHub CLI and Docker credentials and
    every environment variable are NOT among them (sandbox-reference, fetched 2026-12-22).
  * programs that a sandboxed command starts run in the sandbox too, so an entry here
    also holds for a script the agent runs, which reading the command cannot promise.
  * Bash sandboxing runs on macOS, Linux and WSL2, not on Windows itself.
  * "mask" gives a command a placeholder (a sentinel) that the sandbox proxy
    swaps for the real value on requests to allowed hosts; it needs
    `network.tlsTerminate` (an experimental setting).
  * Claude Code honors mask entries, network.tlsTerminate and the other mask
    options only from user settings, managed settings and the --settings flag;
    it ignores them in .claude/settings.json and .claude/settings.local.json.
Everything else in the row (how stuntkey layers with it) is about stuntkey.
"""
from __future__ import annotations

import json
import os
import sys

DOCS_URL = "https://code.claude.com/docs/en/sandboxing"
DOCS_FETCHED = "2026-12-22"
NOT_COVERED = "not covered without WSL2"


def native_windows(platform: str | None = None) -> bool:
    """Windows itself, Git Bash and Cygwin included. WSL reads as linux."""
    return (platform or sys.platform) in ("win32", "cygwin", "msys")


def _load(path: str):
    try:
        if os.path.getsize(path) > 2 * 1024 * 1024:
            return None
        with open(path, encoding="utf-8-sig") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None


def _entries(sandbox: dict, kind: str) -> list[dict]:
    creds = sandbox.get("credentials") if isinstance(sandbox, dict) else None
    items = creds.get(kind) if isinstance(creds, dict) else None
    return [e for e in items if isinstance(e, dict)] if isinstance(items, list) else []


def scan_settings(project: str | None = None, home: str | None = None) -> dict:
    """What the settings files say. {"sources": {label: {...}}, ...}"""
    home = home or os.path.expanduser("~")
    project = project or os.getcwd()
    places = (("user", os.path.join(home, ".claude", "settings.json")),
              ("project", os.path.join(project, ".claude", "settings.json")),
              ("project-local", os.path.join(project, ".claude", "settings.local.json")))
    out: dict = {"sources": {}}
    for label, path in places:
        data = _load(path)
        if data is None:
            continue
        sandbox = data.get("sandbox")
        if not isinstance(sandbox, dict):
            continue
        env = _entries(sandbox, "envVars")
        files = _entries(sandbox, "files")
        net = sandbox.get("network") if isinstance(sandbox.get("network"), dict) else {}
        if not (env or files or sandbox.get("enabled") is not None):
            continue
        out["sources"][label] = {
            "path": path,
            "enabled": sandbox.get("enabled") is True,
            "env_deny": sorted(str(e.get("name")) for e in env if e.get("mode") == "deny" and e.get("name")),
            "env_mask": sorted(str(e.get("name")) for e in env if e.get("mode") == "mask" and e.get("name")),
            "file_deny": len([e for e in files if e.get("mode") == "deny"]),
            "file_mask": len([e for e in files if e.get("mode") == "mask"]),
            "tls_terminate": "tlsTerminate" in net,
        }
    return out


def suggestion(project: str | None = None, environ=None) -> str:
    """The settings entry that keeps THIS project's .env and THIS terminal's keys away from
    every command the agent runs, scripts included. Names and paths only, never a value."""
    from . import hook, projectmask
    env = os.environ if environ is None else environ
    project = os.path.abspath(project or os.getcwd())
    try:
        files = sorted(n for n in os.listdir(project) if hook.is_env_name(n))
    except OSError:
        files = []
    names = sorted(k for k in projectmask.env_names(env) if not k.startswith("CLAUDE_"))
    creds: dict = {}
    if files:
        creds["files"] = [{"path": os.path.join(project, n), "mode": "deny"} for n in files]
    if names:
        creds["envVars"] = [{"name": n, "mode": "deny"} for n in names]
    return json.dumps({"sandbox": {"enabled": True, "credentials": creds}}, indent=2) if creds else ""


def cmd_setting() -> int:
    """`stuntkey doctor --sandbox-setting`: the setting alone on stdout, what to do with it on stderr."""
    entry = suggestion()
    if not entry:
        print("Nothing to list: this folder has no .env file and this terminal holds no key.", file=sys.stderr)
        return 0
    print("Add this to ~/.claude/settings.json. If that file already has settings, merge the \"sandbox\" part "
          "into them; do not replace the file. It works on macOS, Linux and WSL2, not on Windows itself. A "
          "program that needs one of these keys (gh, npm, your own app) will not see it when Claude Code runs "
          "it, so take out the lines you still need.", file=sys.stderr)
    print(entry)
    return 0


def advisory(project: str | None = None, home: str | None = None) -> tuple[str, str]:
    """(detail, fix) for one doctor row. Never makes doctor fail."""
    if native_windows():      # the sandbox does not run here, whatever the settings files say
        from . import cleanenv
        if cleanenv.setting(home) is not None:
            held = ("clean_env is on, so the agent's Bash and PowerShell commands start without the "
                    "variables that hold keys. That stops a program that reads or prints its own "
                    "environment (an SDK, a crash reporter, an env dump); it does not stop one that "
                    "looks into another process of yours, into your saved user variables "
                    "(HKCU\\Environment, written by setx or System Properties) or into a .env file")
            other = ""
        else:
            held = "nothing keeps a key in your environment or .env away from them"
            other = (". Or put {\"clean_env\": true} in ~/.stuntkey/hook.json: from the next session on, "
                     "the agent's Bash and PowerShell commands start without the variables that hold "
                     "keys (a program that looks into another process or into your saved user "
                     "variables still finds them; SECURITY.md says what else it does not cover)")
        return (NOT_COVERED + ": keys reaching the programs your agent's commands start. On Windows "
                "itself Claude Code's sandbox does not run, so " + held + ". The hook reads a script "
                "before it runs, but it cannot see all that a program does (FROM-DOCS, " + DOCS_URL
                + ", fetched " + DOCS_FETCHED + ")",
                "Run your agent inside WSL2 with the sandbox on, and run `stuntkey doctor "
                "--sandbox-setting` there" + other + ". On Windows itself, delete keys from your saved "
                "user variables and start a program that needs a key with `stuntkey run <service> -- "
                "<command>`")
    found = scan_settings(project, home)["sources"]
    credentialed = {k: v for k, v in found.items()
                    if v["env_deny"] or v["env_mask"] or v["file_deny"] or v["file_mask"]}
    layer = ("stuntkey does not depend on it: the hook and the broker work whether or "
             "not the sandbox is on, and the sandbox setting only reaches Bash commands "
             "that run inside it (FROM-DOCS, " + DOCS_URL + ", fetched " + DOCS_FETCHED + ")")
    if not credentialed:
        entry = suggestion(project)
        return ("Claude Code's sandbox.credentials is not set in the settings files "
                "checked (~/.claude/settings.json, .claude/settings.json, "
                ".claude/settings.local.json). Managed settings and --settings are not read. "
                "Layering: " + layer + ".",
                "Optional: `sandbox.credentials` can deny or mask named variables for "
                "sandboxed Bash commands" + (" and the scripts they start (macOS, Linux and WSL2 only). "
                                             "`stuntkey doctor --sandbox-setting` prints it for this folder" if entry
                                             else "") + "; see " + DOCS_URL)
    parts = []
    notes = []
    for label, v in credentialed.items():
        bits = []
        if v["env_deny"]:
            bits.append("deny " + ", ".join(v["env_deny"][:6]))
        if v["env_mask"]:
            bits.append("mask " + ", ".join(v["env_mask"][:6]))
        if v["file_deny"]:
            bits.append(f"{v['file_deny']} file(s) denied")
        if v["file_mask"]:
            bits.append(f"{v['file_mask']} file(s) masked")
        parts.append(f"{label} settings: " + "; ".join(bits))
        if label.startswith("project") and (v["env_mask"] or v["file_mask"]):
            notes.append(f"mask entries in {label} settings are ignored by Claude Code "
                         "(it honors them only from user, managed and --settings)")
        if (v["env_mask"] or v["file_mask"]) and not v["tls_terminate"] and label == "user":
            notes.append("mask needs network.tlsTerminate, which is not set here "
                         "(without it the placeholder reaches the server unchanged)")
    detail = ("Claude Code sandbox.credentials found: " + " | ".join(parts)
              + (". Note: " + "; ".join(notes) if notes else "")
              + ". Layering: " + layer + ".")
    return detail, ("Keep both: sandbox.credentials hides values from sandboxed commands, "
                    "stuntkey keeps the key out of what the agent reads and calls. "
                    "Check `claude doctor` for the sandbox's own warnings.")
