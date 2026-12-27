"""Opt-in: the agent's Bash and PowerShell commands start without the keys in your environment.

Off unless you turn it on in ~/.stuntkey/hook.json:
    {"clean_env": true}
    {"clean_env": {"keep": ["GH_TOKEN"]}}        a variable named in "keep" is left in

Why. On Windows itself Claude Code's sandbox does not run, so a key exported in your terminal
reaches every program a command starts, scripts included, and reading a command cannot tell
what a program it starts will do (SECURITY.md, "Closing the script gap").

How. FROM-DOCS (https://code.claude.com/docs/en/hooks, read 2026-12-26): a PreToolUse hook may
answer with `updatedInput`, which "Replaces the entire input object", and "Claude Code evaluates
permission rules against the input your hook returns". So the hook gives back the same call with
one statement in front of the command that removes the variables that hold keys:
    Bash        unset -v NAME1 NAME2; <the command as it was>
    PowerShell  $env:NAME1 = $null; $env:NAME2 = $null; <the command as it was>
No permission decision goes with it, so your own permission rules still decide: an "allow" here
would skip them. FROM-DOCS (https://code.claude.com/docs/en/permissions, read 2026-12-26): every
part of a command must be allowed for it to run without a question, and `unset` is not among the
read-only commands, so add `Bash(unset -v *)` to your allow rules or such a command asks first.

What goes: a variable whose NAME is a key's (the hook's rule for the environment, projectmask:
..._TOKEN, ..._API_KEY, ..._KEY, ..._SECRET, ..._PASSWORD and the usual names in keyhosts.py),
and one whose VALUE holds a key stuntkey stores (by its fingerprint). What always stays: KEEP
(what a program needs to start, on Windows too, and the proxy settings, as Claude Code's own
scrub keeps them), STUNTKEY_*, LC_* and the names in "keep". When no variable has to go, the
call is left exactly as it was.

Not covered (and said in SECURITY.md): Monitor commands (not changed); a variable that only the
command's own shell sets (its start files, CLAUDE_ENV_FILE), because the hook sees Claude Code's
environment; a program that reads a .env file by itself; a PowerShell command that must begin
with `param`, `using` or a named block (left as it was). In auto mode Claude Code can turn a changed call down
once; FROM-DOCS (hooks page): Claude then sends the changed call again, and a command hook in the
settings, as this one is, is not turned down in the terminal or VS Code on a direct connection to
the Anthropic API.
"""
from __future__ import annotations

import os
import re

SETTING = "clean_env"
SHELLS = ("Bash", "PowerShell")
# what a program needs to start, on Windows too: never removed, whatever a rule below says
KEEP = frozenset(n.upper() for n in (
    "PATH", "PATHEXT", "HOME", "USERPROFILE", "HOMEDRIVE", "HOMEPATH", "USER", "USERNAME", "LOGNAME",
    "USERDOMAIN", "COMPUTERNAME", "HOSTNAME", "SHELL", "TERM", "PWD", "OLDPWD", "LANG", "LANGUAGE", "TZ",
    "TEMP", "TMP", "TMPDIR", "SystemRoot", "SystemDrive", "windir", "ComSpec", "OS", "PSModulePath",
    "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "ProgramData", "CommonProgramFiles",
    "CommonProgramFiles(x86)", "CommonProgramW6432", "APPDATA", "LOCALAPPDATA", "ALLUSERSPROFILE",
    "PUBLIC", "DriverData", "NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE", "PROCESSOR_IDENTIFIER",
    "PROCESSOR_LEVEL", "PROCESSOR_REVISION", "MSYSTEM", "XDG_RUNTIME_DIR", "XDG_CONFIG_HOME",
    "XDG_DATA_HOME", "XDG_CACHE_HOME", "SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE",
    "NODE_EXTRA_CA_CERTS", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY"))
KEEP_STARTS = ("LC_", "STUNTKEY_")                  # locale settings, and stuntkey's own
NAME_RE = re.compile(r"\A[A-Za-z_][A-Za-z0-9_]*\Z")       # a name either shell can remove; others stay
# what PowerShell allows nothing in front of: `param(...)` (and the [attributes] before it), `using`,
# and the named blocks of a script (`begin {`, `process {` ...), after spaces and comments
PS_FIRST_RE = re.compile(r"\A(?:\s+|#[^\n]*(?:\n|\Z)|<#.*?#>|\[[A-Za-z][\w.]*(?:\([^\]]*\))?\])*"
                         r"(?:param\s*\(|using\s|(?:begin|process|end|clean|dynamicparam)\s*\{)", re.I | re.S)
NOTE = ("stuntkey started this command without {names} from your environment (the variable{s} "
        "hold{v} keys). If the command needed one, ask the person to run it with "
        "`stuntkey run <service> -- <command>`.")
CHECK_SECONDS = 0.5      # the fingerprint check of the values; out of time counts as "holds a key"
# This module imports nothing that imports the hook: the test of a value against the stored keys
# (scrub, by fingerprint) is handed in by the hook (value_test), so no import cycle grows.


def setting(home: str | None = None):
    """None when it is off; else the names (in capitals) to keep. A value that is not true or
    an object leaves it off (`stuntkey config validate` says what is wrong)."""
    from .keyhosts import settings
    value = settings(home).get(SETTING)
    if value is True:
        return frozenset()
    if isinstance(value, dict):
        keep = value.get("keep", [])
        keep = [keep] if isinstance(keep, str) else keep if isinstance(keep, list) else []
        return frozenset(k.strip().upper() for k in keep if isinstance(k, str) and k.strip())
    return None


def _environ(environ=None, windows: bool | None = None):
    """The hook's own environment, with each name spelled as Windows gave it: os.environ spells
    names in capitals there, and Git Bash would not remove My_Token as MY_TOKEN. (nt.environ has
    the spelling, as it was when the program started; os.environ says what is there now.)"""
    env = os.environ if environ is None else environ
    if not (os.name == "nt" if windows is None else windows):
        return env
    try:
        import nt                              # type: ignore[import-not-found]
        spelled = {k.upper(): k for k in nt.environ}
    except (ImportError, AttributeError, TypeError):
        return env
    return {spelled.get(k.upper(), k): v for k, v in env.items()}


def named_like_a_key(var: str) -> bool:
    from . import keyhosts, projectmask
    if projectmask.ENV_NOT_RE.search(var):     # PUBLIC..., CACHE_KEY, ..._CLIENT_ID and the like
        return False
    return bool(projectmask.ENV_NAME_RE.search(var) or var in keyhosts.OWNERS
                or projectmask.ENV_ANY_KEY_RE.search(var))


def to_remove(environ, holds_key=None, keep=frozenset()) -> list:
    """The names of the variables that hold keys, sorted. Never a value. `holds_key(value)`:
    True when the value holds a key stuntkey stores (the hook passes one); None: names only."""
    out = []
    for var, value in environ.items():
        up = var.upper()
        if (not value or not NAME_RE.match(var) or up in KEEP or up.startswith(KEEP_STARTS)
                or up in keep):
            continue
        if named_like_a_key(var) or (holds_key is not None and holds_key(value)):
            out.append(var)
    return sorted(out)


def prefix(names, powershell: bool) -> str:
    if powershell:
        return "".join(f"$env:{n} = $null; " for n in names)
    return "unset -v " + " ".join(names) + "; "


def rewrite(payload, environ=None, home: str | None = None, value_test=None) -> dict | None:
    """The hookSpecificOutput that starts this Bash or PowerShell call without the key variables,
    or None: off, not such a call, or nothing to remove. Never a permission decision.
    `value_test()`: called only when it is on; gives holds_key for to_remove(), or None."""
    if not isinstance(payload, dict) or payload.get("hook_event_name") != "PreToolUse":
        return None
    tool, args = payload.get("tool_name"), payload.get("tool_input")
    if tool not in SHELLS or not isinstance(args, dict) or not isinstance(args.get("command"), str):
        return None
    keep = setting(home)
    if keep is None:
        return None
    command, powershell = args["command"], tool == "PowerShell"
    if powershell and PS_FIRST_RE.match(command):
        return None                     # nothing may come before `param` or `using` in PowerShell
    names = to_remove(_environ(environ), value_test() if value_test else None, keep)
    if not names:
        return None
    head = prefix(names, powershell)
    if command.startswith(head):        # the changed call, sent again
        return None
    one = len(names) == 1
    return {"hookEventName": "PreToolUse", "updatedInput": {**args, "command": head + command},
            "additionalContext": NOTE.format(names=", ".join(names), s="" if one else "s",
                                             v="s" if one else "")}
