"""Opt-in: the agent's Bash and PowerShell commands start without the keys in your environment.

Off unless you turn it on in ~/.stuntkey/hook.json:
    {"clean_env": true}
    {"clean_env": {"keep": ["GH_TOKEN"]}}        a variable named in "keep" is left in
An object with any other setting in it leaves clean_env off (`stuntkey config validate` says so),
so `{"clean_env": {"enabled": false}}` does not turn it on by mistake.

Why. On Windows itself Claude Code's sandbox does not run, so a key exported in your terminal
reaches every program a command starts, scripts included, and reading a command cannot tell
what a program it starts will do (SECURITY.md, "Closing the script gap").

How. FROM-DOCS (https://code.claude.com/docs/en/hooks and /env-vars, read 2026-12-27):
  Bash: a SessionStart hook is given CLAUDE_ENV_FILE, a shell script that Claude Code runs
  before each Bash command, in the same shell process. session_start() appends one line per
  key variable to it, `export NAME=''`, so every Bash command of the session starts with those
  variables empty. No command is changed: no permission rule is needed, auto mode has nothing
  to turn down, and your own rules match your commands as before. The lines are plain
  assignments on purpose: PowerShell commands get the file's variables only when every line in
  it is a plain assignment, a blank line or a comment, and one `unset` line would take every
  other hook's variables away from them. The file is written when a session starts, so turning
  clean_env on takes effect at the next session.
  PowerShell never runs that file, so a PowerShell call is changed instead (rewrite()): a
  PreToolUse hook may answer with `updatedInput`, which replaces the whole input, so the call
  comes back with `$env:NAME = $null; ` in front. Claude Code checks permission rules against
  the changed call and every part of a compound command must be allowed, so a changed
  PowerShell command may ask for approval.
No permission decision goes with either: an "allow" here would skip your own rules.

What goes: a variable whose NAME is a key's (the hook's rule for the environment, projectmask:
..._TOKEN, ..._API_KEY, ..._KEY, ..._SECRET, ..._PASSWORD and the usual names in keyhosts.py),
and one whose VALUE holds a key stuntkey stores (by its fingerprint). A value is never removed
only because its check ran out of time: what was not checked is judged by its name and named on
stderr. What always stays: KEEP (what a program needs to start, on Windows too, the proxy
settings, as Claude Code's own scrub keeps them, and CLAUDE_PLUMBING, what Claude Code itself
gives Bash commands for its own features), STUNTKEY_*, LC_* and the names in "keep". An emptied
variable is still there, empty: python-dotenv's load_dotenv() then does not fill it from .env,
and os.getenv(NAME, default) or ${NAME-default} give "" (use "keep", or override=True).

What it stops: a program that reads or prints its own environment (an SDK, a crash reporter,
an env dump). What it does not stop, and SECURITY.md says so: a program that looks into another
process (on Linux /proc/<pid>/environ of the shell or of Claude Code; on Windows another
process of yours), or into your saved Windows user variables (HKCU\\Environment, written by
setx or System Properties); a key in a tool's own config file or a .env file; a variable whose
name and value say nothing (PGPASSWORD, a DATABASE_URL with a password in it, when the value
is not a stored key); a variable whose name is not letters, digits and _ (MY-API-TOKEN: named
on stderr); one that only the command's own shell sets; Monitor commands; and agents other
than Claude Code.
"""
from __future__ import annotations

import contextlib
import json
import os
import re
import stat
import sys
import tempfile
import time

SETTING = "clean_env"
SETTING_KEYS = ("keep", "powershell")   # the only settings the object may hold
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
# What Claude Code itself gives Bash commands for its own features, by name (FROM-DOCS,
# https://code.claude.com/docs/en/env-vars, read 2026-12-27): never emptied. Among them is
# CLAUDE_CODE_MESSAGING_TOKEN, a per-session token: a script that posts back into its own session's
# inbox sends it to prove it is one of the session's own commands (on native Windows a post without
# it is refused), and Claude Code delivers such a message where it might hold another one for your
# approval. Your account's credentials are NOT on this list (CLAUDE_CODE_OAUTH_TOKEN,
# ANTHROPIC_API_KEY, ANTHROPIC_AUTH_TOKEN): they are emptied like any key, unless named in "keep".
CLAUDE_PLUMBING = frozenset((
    "CLAUDECODE", "CLAUDE_CODE_CHILD_SESSION", "CLAUDE_CODE_SESSION_ID", "CLAUDE_CODE_BRIDGE_SESSION_ID",
    "CLAUDE_CODE_REMOTE", "CLAUDE_CODE_REMOTE_SESSION_ID", "CLAUDE_CODE_MESSAGING_SOCKET",
    "CLAUDE_CODE_MESSAGING_TOKEN", "CLAUDE_EFFORT", "CLAUDE_JOB_DIR", "CLAUDE_PID", "CLAUDE_ENV_FILE",
    "TRACEPARENT"))
KEEP = KEEP | CLAUDE_PLUMBING
KEEP_STARTS = ("LC_", "STUNTKEY_")                  # locale settings, and stuntkey's own
NAME_RE = re.compile(r"\A[A-Za-z_][A-Za-z0-9_]*\Z")       # a name either shell can remove; others stay
_NOT_A_NAME_CHAR = re.compile(r"[^A-Za-z0-9_]")          # MY-API-TOKEN is read as MY_API_TOKEN, to say so
# what PowerShell allows nothing in front of: `param(...)` (and the [attributes] before it), `using`,
# and the named blocks of a script (`begin {`, `process {` ...)
_PS_FIRST_WORD = re.compile(r"(?:param\s*(?:\(|\Z)|using\s|(?:begin|process|end|clean|dynamicparam)\s*(?:\{|\Z))",
                            re.I)
NOTE = ("stuntkey started this command without {names} from your environment ({what}). If the "
        "command needed one, ask the person to run it with `stuntkey run <service> -- <command>`.")
SESSION_NOTE = ("stuntkey: the Bash commands in this session start with {names} empty ({what}). If a "
                "command needs one, ask the person to run it with `stuntkey run <service> -- <command>`.")
CHECK_SECONDS = 0.5      # the fingerprint check of the values, for one PowerShell call
SESSION_SECONDS = 2.0    # the same at the start of a session (once, so it may take longer)
VALUE_CAP = 16 * 1024    # a longer value is not checked: it is judged by its name
ENV_HEADER = "# stuntkey clean_env: these variables hold keys, so Bash commands start with them empty"
ENV_FILE_READ = 1 << 20  # what is read of CLAUDE_ENV_FILE to see which lines are there already
STATUS_FILE = "clean_env_session.json"     # in ~/.stuntkey: what the last session start did, for doctor
SHOWN = 8                # names listed in one line on stderr
# This module imports nothing that imports the hook: the test of a value against the stored keys
# (scrub, by fingerprint) is handed in by the hook (value_test), and doctor_rows() is handed what
# it needs from the hook's settings, so no import cycle grows.


def setting(home: str | None = None):
    """None when it is off; else the names (in capitals) to keep. A value that is not true or
    an object leaves it off, and so does an object with a setting other than "keep" in it
    (`stuntkey config validate` says what is wrong)."""
    from .keyhosts import settings
    value = settings(home).get(SETTING)
    if value is True:
        return frozenset()
    if isinstance(value, dict):
        if any(k not in SETTING_KEYS for k in value):
            return None
        keep = value.get("keep", [])
        keep = [keep] if isinstance(keep, str) else keep if isinstance(keep, list) else []
        return frozenset(k.strip().upper() for k in keep if isinstance(k, str) and k.strip())
    return None


def powershell_change(home: str | None = None) -> bool:
    """Is each PowerShell command changed (the prefix)? Yes, unless {"clean_env": {"powershell":
    false}}: only a real false turns it off (any other value is a mistake, and `config validate`
    says so). For when PowerShell commands already get the empty values from CLAUDE_ENV_FILE
    (Claude Code 2.1.296 or later, every line in it a plain assignment): `stuntkey doctor`, run by
    Claude with its PowerShell tool, says whether they do."""
    from .keyhosts import settings
    value = settings(home).get(SETTING)
    return not (isinstance(value, dict) and value.get("powershell") is False)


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


class Plan:
    """What clean_env found in an environment. Names only, never a value."""

    def __init__(self, names=(), unchecked=(), odd=()):
        self.names = sorted(names)            # hold keys: these go
        self.unchecked = sorted(unchecked)    # value not checked (out of time, or too long): judged by name
        self.odd = sorted(odd)                # hold keys, but not a name clean_env removes: these stay


def plan(environ, holds_key=None, keep=frozenset()) -> Plan:
    """`holds_key(value)`: True when the value holds a key stuntkey stores, False when not, None
    when it was not checked (then the name alone decides, and the variable is in .unchecked);
    holds_key None: names only."""
    names, unchecked, odd = [], [], []
    for var, value in environ.items():
        if not (isinstance(var, str) and isinstance(value, str) and value):
            continue
        up = var.upper()
        if up in KEEP or up.startswith(KEEP_STARTS) or up in keep:
            continue
        shell_name = bool(NAME_RE.match(var))
        hit = named_like_a_key(var if shell_name else _NOT_A_NAME_CHAR.sub("_", var))
        if not hit and holds_key is not None:
            got = holds_key(value)
            if got is None:
                unchecked.append(var)
            hit = got is True
        if hit:
            (names if shell_name else odd).append(var)
    return Plan(names, unchecked, odd)


def to_remove(environ, holds_key=None, keep=frozenset()) -> list:
    """The names of the variables that hold keys and that a shell can remove, sorted."""
    return plan(environ, holds_key, keep).names


def _shown(name: str) -> str:
    """A name as it may be printed: a control character in it is shown as "?"."""
    return "".join(c if c.isprintable() else "?" for c in name)[:60]


def _listed(names) -> str:
    names = [_shown(n) for n in names]
    more = len(names) - SHOWN
    names = names[:SHOWN] if more > 0 else names
    text = names[0] if len(names) == 1 else ", ".join(names[:-1]) + " and " + names[-1]
    return text + (f" and {more} more" if more > 0 else "")


def _one(names, singular: str, plural: str) -> str:
    return singular if len(names) == 1 else plural


def notes(found: Plan) -> list:
    """Lines for stderr about what stays although it may hold a key. Names only."""
    out = []
    if found.odd:
        out.append(f"stuntkey: {_listed(found.odd)} {_one(found.odd, 'holds a key', 'hold keys')}, but "
                   f"{_one(found.odd, 'its name is not one', 'their names are not ones')} clean_env can "
                   f"remove (letters, digits and _ only), so the agent's commands still get "
                   f"{_one(found.odd, 'it', 'them')}. Rename "
                   f"{_one(found.odd, 'it', 'them')}, or keep the key in stuntkey and start the program "
                   "with `stuntkey run`.")
    if found.unchecked:
        out.append(f"stuntkey: the {_one(found.unchecked, 'value', 'values')} of {_listed(found.unchecked)} "
                   f"{_one(found.unchecked, 'was', 'were')} not checked against your stored keys (out of "
                   f"time, or longer than {VALUE_CAP // 1024} KB), so {_one(found.unchecked, 'it was', 'they were')} "
                   "judged by name only.")
    return out


def _say(err, found: Plan) -> None:
    err = sys.stderr if err is None else err
    for line in notes(found):
        err.write(line + "\n")


def _note(template: str, names) -> str:
    return template.format(names=", ".join(names),
                           what="it holds a key" if len(names) == 1 else "they hold keys")


# ---- Bash: a line per key variable in CLAUDE_ENV_FILE, written when a session starts ----

def env_line(name: str) -> str:
    """A plain assignment (so PowerShell commands still get the file's other variables)."""
    return f"export {name}=''"


def append_env_file(path: str, names) -> int:
    """Adds `export NAME=''` for each name the file does not have yet: appended, never written
    over (other hooks write to the same file), and the same session start run twice adds
    nothing. Returns how many lines were added. Raises OSError."""
    try:
        info = os.stat(path)
    except FileNotFoundError:
        have = ""
    else:
        if not stat.S_ISREG(info.st_mode):       # a pipe would hang the session start
            raise OSError("CLAUDE_ENV_FILE is not a plain file")
        with open(path, "rb") as f:
            have = f.read(ENV_FILE_READ).decode("utf-8", "replace")
    present = {ln.strip() for ln in have.splitlines()}
    new = [env_line(n) for n in dict.fromkeys(names) if NAME_RE.match(n) and env_line(n) not in present]
    if not new:
        return 0
    # it starts on a line of its own, whatever the file ended with (a blank line is allowed)
    block = "\n" + ("" if ENV_HEADER in present else ENV_HEADER + "\n") + "\n".join(new) + "\n"
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_BINARY", 0), 0o600)
    try:
        os.write(fd, block.encode("ascii"))      # one write: a whole block, in Unix-style lines
    finally:
        os.close(fd)
    return len(new)


def status_path(home: str | None = None) -> str:
    return os.path.join(home or os.path.expanduser("~"), ".stuntkey", STATUS_FILE)


SESSIONS_KEPT = 32       # session ids remembered in the status file (each started, or warned once)


def _status_data(home: str | None = None) -> dict:
    try:
        with open(status_path(home), encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _write_status(home, data: dict) -> None:
    """Never raises: what is written is for `stuntkey doctor` and for one warning, not for protection."""
    path = status_path(home)
    tmp = None
    try:
        os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=".ce-", suffix=".tmp", dir=os.path.dirname(path))
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f)
        os.replace(tmp, path)
        tmp = None
    except Exception:                          # noqa: BLE001  best effort: never in the way
        pass
    finally:
        if tmp:
            with contextlib.suppress(OSError):
                os.unlink(tmp)


def _recent(values, new: str) -> list:
    out = [v for v in values if isinstance(v, str) and v != new] + [new]
    return out[-SESSIONS_KEPT:]


def _record(home, session_id: str = "", **facts) -> None:
    """What this session start did, for `stuntkey doctor`: counts and yes/no only, and the session's
    id (Claude Code's, not a secret), so a Bash call can tell whether its session had this step."""
    old = _status_data(home)
    started = old.get("started") if isinstance(old.get("started"), list) else []
    warned = old.get("warned") if isinstance(old.get("warned"), list) else []
    if isinstance(session_id, str) and session_id:
        started = _recent(started, session_id[:200])
    _write_status(home, {"v": 1, "when": int(time.time()), **facts, "started": started, "warned": warned})


def last_session(home: str | None = None) -> dict | None:
    """What the last session start recorded, or None."""
    data = _status_data(home)
    return data if isinstance(data.get("when"), int) else None


MISSING_STEP = ("stuntkey: clean_env is on, but its step that runs when a session starts is not set up, so "
                "the Bash commands in this session still get your keys. Run `stuntkey fix`, then start a "
                "new session.")
LATE_STEP = ("stuntkey: clean_env is on, but it did not run when this session started (it was turned on "
             "later, or an older session was resumed), so the Bash commands in this session still get "
             "your keys. Start a new session.")


def bash_notice(payload, home: str | None = None, entry=None) -> str:
    """For a Bash call while clean_env is on: once per session, the words that tell the person that
    this session's Bash commands still get the keys, because the session step did not run for it;
    else "". Off, or no session id: "" without reading more than hook.json. `entry()`: is the
    session step in Claude Code's settings (the hook knows; passed in, as for doctor_rows)."""
    if not isinstance(payload, dict) or payload.get("tool_name") != "Bash":
        return ""
    sid = payload.get("session_id")
    if not isinstance(sid, str) or not sid or setting(home) is None:
        return ""
    sid = sid[:200]
    data = _status_data(home)
    started = data.get("started") if isinstance(data.get("started"), list) else []
    warned = data.get("warned") if isinstance(data.get("warned"), list) else []
    if sid in started or sid in warned:
        return ""
    _write_status(home, {**data, "warned": _recent(warned, sid)})
    return MISSING_STEP if entry is not None and not entry() else LATE_STEP


def _session_answer(context: str = "", tell=()) -> str:
    """A SessionStart answer: `context` for Claude, `tell` (lines) shown to the person."""
    out: dict = {}
    if tell:
        out["systemMessage"] = " ".join(tell)
    if context:
        out["hookSpecificOutput"] = {"hookEventName": "SessionStart", "additionalContext": context}
    return json.dumps(out) + "\n" if out else ""


def session_start(payload, environ=None, home: str | None = None, value_test=None, err=None) -> str:
    """SessionStart: the hook's answer (JSON), or "". When clean_env is on, the names of the key
    variables go into the file Claude Code gives in CLAUDE_ENV_FILE (append_env_file); Claude is
    told which (additionalContext), and the person is told what went wrong, if anything
    (systemMessage: stderr of a hook that exits 0 is only in the debug log).
    Off: back at once, nothing read past hook.json, nothing written, nothing said.
    `value_test(seconds)`: called only when it is on; gives holds_key for plan(), or None."""
    if not isinstance(payload, dict) or payload.get("hook_event_name") != "SessionStart":
        return ""
    keep = setting(home)
    if keep is None:
        return ""
    env = os.environ if environ is None else environ
    err = sys.stderr if err is None else err
    found = plan(_environ(environ), value_test(SESSION_SECONDS) if value_test else None, keep)
    _say(err, found)
    tell = notes(found)
    sid = payload.get("session_id") if isinstance(payload.get("session_id"), str) else ""
    target = env.get("CLAUDE_ENV_FILE") or ""
    facts = {"env_file": bool(target), "found": len(found.names), "written": False, "problem": ""}
    if not target:
        _record(home, sid, **facts)
        if found.names:
            line = ("stuntkey: clean_env is on, but Claude Code gave this session-start step no "
                    "CLAUDE_ENV_FILE, so this session's Bash commands start with the key variables. "
                    "`stuntkey doctor` says more.")
            err.write(line + "\n")
            tell.append(line)
        return _session_answer(tell=tell)
    if not found.names:
        _record(home, sid, **facts)
        return _session_answer(tell=tell)
    try:
        append_env_file(target, found.names)
    except OSError as exc:
        _record(home, sid, **{**facts, "problem": type(exc).__name__})
        line = (f"stuntkey: could not add to CLAUDE_ENV_FILE ({type(exc).__name__}), so this session's "
                "Bash commands start with the key variables.")
        err.write(line + "\n")
        return _session_answer(tell=tell + [line])
    _record(home, sid, **{**facts, "written": True})
    return _session_answer(_note(SESSION_NOTE, found.names), tell)


# ---- PowerShell: the call is changed, because PowerShell never runs CLAUDE_ENV_FILE -----------

def prefix(names) -> str:
    return "".join(f"$env:{n} = $null; " for n in names)


# `stuntkey doctor` run with the PowerShell tool gets only this in front, and keeps its
# variables: so it sees the environment a PowerShell command starts with, and can say whether
# the change above is still needed. Only that whole command, nothing joined to it, and it is
# stuntkey's own program, which never prints a value.
CHECK_MARK = "$env:STUNTKEY_CLEAN_ENV_CHECK = 'powershell'; "
CHECK_ENV = "STUNTKEY_CLEAN_ENV_CHECK"
_DOCTOR_RE = re.compile(r"\A\s*stuntkey(?:\.exe)?\s+doctor(?:\s+--[a-z][a-z-]*)*\s*\Z", re.I)


def _first_word(line: str) -> bool:
    """Does this line begin, after spaces and [attributes] (brackets inside them too, as in
    [OutputType([string])]) and a <# comment #>, with what PowerShell allows nothing before?"""
    i, n = 0, len(line)
    while True:
        while i < n and line[i] in " \t\r\ufeff":
            i += 1
        if line.startswith("<#", i):
            end = line.find("#>", i + 2)
            if end < 0:
                return False
            i = end + 2
            continue
        if i < n and line[i] == "[":
            depth = 0
            while i < n:
                if line[i] == "[":
                    depth += 1
                elif line[i] == "]":
                    depth -= 1
                    if depth == 0:
                        break
                i += 1
            if i >= n:
                return False
            i += 1
            continue
        return bool(_PS_FIRST_WORD.match(line, i))


def must_stay_first(command: str) -> bool:
    """True when a line of this PowerShell command starts with `param(`, `using` or a named block
    (`begin {` ...): nothing may come before those, so the command is left as it is. Any line,
    not only the first statement: a command is never broken by a prefix in the wrong place."""
    return any(_first_word(line) for line in command.split("\n"))


def rewrite(payload, environ=None, home: str | None = None, value_test=None, err=None) -> dict | None:
    """The hookSpecificOutput that starts this PowerShell call without the key variables, or
    None: off, not such a call, nothing to remove, or a command that must start with `param`
    or `using` (said on stderr). Never a permission decision. Bash is not changed: its key
    variables are emptied when the session starts (session_start).
    `value_test(seconds)`: called only when it is on; gives holds_key for plan(), or None."""
    if not isinstance(payload, dict) or payload.get("hook_event_name") != "PreToolUse":
        return None
    args = payload.get("tool_input")
    if (payload.get("tool_name") != "PowerShell" or not isinstance(args, dict)
            or not isinstance(args.get("command"), str)):
        return None
    keep = setting(home)
    if keep is None:
        return None
    command = args["command"]
    bom = "\ufeff" if command.startswith("\ufeff") else ""
    body = command[len(bom):]
    if _DOCTOR_RE.match(body):
        return {"hookEventName": "PreToolUse", "updatedInput": {**args, "command": bom + CHECK_MARK + body}}
    if body.startswith(CHECK_MARK) or not powershell_change(home):
        return None                     # (the check sent again; or the change turned off)
    found = plan(_environ(environ), value_test(CHECK_SECONDS) if value_test else None, keep)
    if not found.names:
        _say(err, found)
        return None
    head = prefix(found.names)
    if body.startswith(head):           # the changed call, sent again
        return None
    _say(err, found)
    if must_stay_first(body):
        (sys.stderr if err is None else err).write(
            f"stuntkey: this PowerShell command was left as it was, so it still starts with "
            f"{_listed(found.names)}: it has a line that begins with `param(`, `using` or a named "
            "block, and PowerShell allows nothing before those.\n")
        return None
    return {"hookEventName": "PreToolUse", "updatedInput": {**args, "command": bom + head + body},
            "additionalContext": _note(NOTE, found.names)}


# ---- stuntkey doctor ------------------------------------------------------------------------

SAVED_KEY = r"Environment"           # HKEY_CURRENT_USER\Environment: setx and System Properties


def saved_user_variables(read=None, holds_key=None) -> list | None:
    """Windows: the names (never the values) of the variables saved for your account
    (HKCU\\Environment) that hold keys, by name or, with holds_key, by value. None when they
    could not be read (not Windows, or no registry). `read()`: [(name, value)], for tests."""
    if read is None:
        if os.name != "nt":
            return None
        read = _read_saved
    try:
        pairs = list(read())
    except OSError:
        return None
    found = plan({n: v for n, v in pairs if isinstance(n, str) and isinstance(v, str)}, holds_key)
    return sorted(set(found.names) | set(found.odd))


def _read_saved():
    import winreg                              # type: ignore[import-not-found]  (Windows only)
    out = []
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, SAVED_KEY) as key:
        i = 0
        while True:
            try:
                name, value, _kind = winreg.EnumValue(key, i)
            except OSError:                     # no more values
                break
            out.append((name, value if isinstance(value, str) else ""))
            i += 1
    return out


LIMITS = "It stops a program that reads or prints its own environment (an SDK, a crash reporter, an env dump), "
LIMITS_NOT = {True: "not one that looks into another process of yours or into your saved user variables "
                    "(HKCU\\Environment)",
              False: "not one that looks into another process (/proc/<pid>/environ of the shell or of "
                     "Claude Code)"}


def _when(stamp: int) -> str:
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(stamp))


def doctor_rows(home: str | None = None, environ=None, entry=None, windows: bool | None = None,
                read_saved=None, holds_key=None) -> list:
    """[(check, detail, fix, gap)] for `stuntkey doctor`. Names and counts only.
    `entry()`: is the SessionStart step in Claude Code's settings (the hook knows; passed in so
    this module imports no hook); `read_saved`, `holds_key`: as for saved_user_variables."""
    env = os.environ if environ is None else environ
    windows = os.name == "nt" if windows is None else windows
    rows = []
    keep = setting(home)
    if keep is not None:
        parts, fixes, gap, new_session = [], [], False, False
        parts.append("on: when a session starts, the hook empties the variables that hold keys for "
                     "that session's Bash commands, and it changes each PowerShell command to remove "
                     "them first (such a command may ask for approval; run `stuntkey doctor` with "
                     "Claude's PowerShell tool to see whether that is still needed)")
        if entry is not None and not entry():
            gap = True
            parts.append("but its session-start step is not in Claude Code's settings, so Bash commands "
                         "keep the keys")
            fixes.append("Run `stuntkey fix`.")
            new_session = True
        last = last_session(home)
        if last is None:
            parts.append("no session has started since it was turned on: it takes effect at the next one")
        elif not last.get("env_file"):
            gap = True
            parts.append(f"at the last session start ({_when(last['when'])}) Claude Code gave the hook no "
                         "CLAUDE_ENV_FILE, so Bash commands kept the keys")
            fixes.append("Update Claude Code, and until then start programs that need a key with "
                         "`stuntkey run <service> -- <command>`.")
        elif last.get("problem"):
            gap = True
            parts.append(f"at the last session start ({_when(last['when'])}) CLAUDE_ENV_FILE could not be "
                         f"written ({str(last['problem'])[:40]}), so Bash commands kept the keys")
        else:
            n = int(last.get("found") or 0)
            parts.append(f"at the last session start ({_when(last['when'])}) "
                         + (f"{n} variable{'' if n == 1 else 's'} {'was' if n == 1 else 'were'} emptied "
                            "for Bash commands" if n else "no variable held a key"))
        changed = powershell_change(home)
        if env.get(CHECK_ENV) == "powershell":         # run with the PowerShell tool: see CHECK_MARK
            left = plan(_environ(environ), None, keep).names
            if left and changed:
                parts.append(f"this PowerShell command started with {_listed(left)} set, so PowerShell commands "
                             "here do not get the empty values from CLAUDE_ENV_FILE: the change to each "
                             "PowerShell command is still needed")
            elif left:
                gap = True
                parts.append(f"this PowerShell command started with {_listed(left)} set, and the change to "
                             "PowerShell commands is off, so they keep the keys")
                fixes.append('Take out "powershell": false.')
            elif changed:
                parts.append("this PowerShell command started with no key variable set: PowerShell commands "
                             "here already get the empty values from CLAUDE_ENV_FILE, so the change to each "
                             "PowerShell command only adds approval prompts")
                fixes.append('{"clean_env": {"powershell": false}} turns that change off; run this check '
                             "again after you add other hooks.")
            else:
                parts.append("this PowerShell command started with no key variable set, so the change to "
                             "PowerShell commands is not needed here")
        elif env.get("CLAUDE_CODE_CHILD_SESSION") == "1":     # this doctor runs in a command Claude Code started
            left = plan(_environ(environ), None, keep).names
            if left:
                gap = True
                parts.append(f"this command, started by Claude Code, still has {_listed(left)} (a session "
                             "started before it was turned on, or one resumed, may not have the step)")
                new_session = True
            else:
                parts.append("this command, started by Claude Code, has no key variable left")
        if not changed:
            parts.append("PowerShell commands are not changed (\"powershell\": false)")
        if new_session:
            fixes.append("Then start a new session." if fixes else "Start a new session.")
        rows.append(("clean_env", "; ".join(parts) + ". " + LIMITS + LIMITS_NOT[windows] + ".",
                     " ".join(fixes), gap))
    if windows:
        saved = saved_user_variables(read_saved, holds_key)
        if saved is None:
            rows.append(("saved user variables", "could not be read", "", False))
        elif saved:
            rows.append(("saved user variables",
                         f"{len(saved)} variable{'' if len(saved) == 1 else 's'} saved for your Windows account "
                         f"{'holds a key' if len(saved) == 1 else 'hold keys'}: {_listed(saved)}. Every program "
                         "you start can read them from the registry (HKCU\\Environment), clean_env or not.",
                         "Save each key in stuntkey (`stuntkey get <service>`), then delete it from your saved "
                         "variables: Start menu, type \"environment\", open \"Edit environment variables for "
                         "your account\", pick the variable, Delete, OK. Start programs that need a key with "
                         "`stuntkey run <service> -- <command>`.", True))
        else:
            rows.append(("saved user variables", "none of the variables saved for your Windows account "
                         "holds a key", "", False))
    return rows
