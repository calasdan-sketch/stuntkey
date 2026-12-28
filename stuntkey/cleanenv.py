"""Opt-in: the agent's Bash and PowerShell commands start without the keys in your environment.

Off unless you turn it on in ~/.stuntkey/hook.json:
    {"clean_env": true}
    {"clean_env": {"keep": ["GH_TOKEN"]}}        a variable named in "keep" is left in
    {"clean_env": {"powershell": false}}         PowerShell commands are not changed (see below)
An object with any setting but "keep" and "powershell" in it leaves clean_env off (`stuntkey
config validate` says so), so `{"clean_env": {"enabled": false}}` does not turn it on by mistake.

Why. On Windows itself Claude Code's sandbox does not run, so a key exported in your terminal
reaches every program a command starts, scripts included, and reading a command cannot tell
what a program it starts will do (SECURITY.md, "Closing the script gap").

How. FROM-DOCS (https://code.claude.com/docs/en/hooks and /env-vars, read 2026-12-27):
  Bash: a SessionStart hook is given CLAUDE_ENV_FILE, a shell script that Claude Code runs
  before each Bash command, in the same shell process. session_start() appends one line per
  key variable to it, `export NAME=''`, so every Bash command of the session starts with those
  variables empty, and one more, `export STUNTKEY_ENV_FILE_SEEN='<the session's id>'`. No
  command is changed: no permission rule is needed, auto mode has nothing to turn down, and
  your own rules match your commands as before. The lines are plain assignments on purpose:
  in Claude Code 2.1.296 or later PowerShell commands get the file's variables too, but only
  when every line that every hook wrote is a plain assignment, a blank line or a comment, and
  then all of them, or else none: one `unset` line would take every other hook's variables away
  from them. The file is written when a session starts, so turning clean_env on takes effect at
  the next session.
  PowerShell never runs that file, so a PowerShell call is changed instead (powershell_answer()):
  a PreToolUse hook may answer with `updatedInput`, which replaces the whole input, so the call
  comes back with `$env:NAME = $null; ` for each key variable and `$env:STUNTKEY_SHELL =
  'powershell'; ` in front. Every PowerShell command is changed, `stuntkey doctor` too: no
  command keeps the keys because of what it says. The comments and `using` statements at the
  top of a script stay first; a script that must start with `param(...)` or named blocks runs
  inside a script block, `& { ... }`, which may start with them, with the status of its last
  command kept (changed_command()). Only a `using` line that cannot be read is left as it was,
  and `using module` loads its module before the prefix runs; the person is told either once a
  session (a systemMessage). Claude Code checks permission rules against the changed call and
  every part of a compound command must be allowed, so a changed PowerShell command may ask
  for approval. doctor, run with the PowerShell tool, tells from STUNTKEY_SHELL which tool ran
  it and from STUNTKEY_ENV_FILE_SEEN whether this session's file reached it (all or none: the
  empty values too). Only then, only when the session step emptied variables in that file, and
  only when the hook saw that very call as exactly `stuntkey doctor` (a ticket with a random
  number that only that changed command is given, used up by doctor, and that holds long enough
  for the person to approve the command), does it hint that the change can be turned off
  ("powershell": false): a hint, not proof. With it off, powershell_notice() tells the person
  once per session when the session step did not write its lines for that session; what the
  hook cannot see (another hook's line that is not a plain assignment, an older Claude Code, a
  sandboxed command) it cannot tell.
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
import hashlib
import hmac
import json
import os
import re
import secrets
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
# PowerShell allows nothing in front of a script's `param(...)` (and the [attributes] before it) or
# its named blocks (`begin {`, `process {` ...), but a script block may start with them; `using`
# statements must come before everything, comments aside (learn.microsoft.com, about_Using, read
# 2026-12-28), so they, and the comments at the top (#Requires, help), stay where they are.
_PS_USING = re.compile(r"using[ \t]+(namespace|module|assembly)[ \t]+(?:@\{[^{}]*\}|(?!@\{)[^\r\n;]*)[ \t]*"
                       r"(?:;|\r?\n|\Z)", re.I)
_PS_USING_WORD = re.compile(r"using(?:\s|\Z)", re.I)
_PS_PARAM = re.compile(r"param\s*\(", re.I)
_PS_PARAM_AT_END = re.compile(r"param\s*\Z", re.I)
_PS_BLOCK = re.compile(r"(?:begin|process|end|clean|dynamicparam)\s*\{", re.I)
_PS_SQ, _PS_DQ = "'\u2018\u2019\u201a\u201b", '"\u201c\u201d\u201e'     # PowerShell's quote marks
_PS_HERE_END = {q: re.compile("\n[" + re.escape(q) + "]@") for q in (_PS_SQ, _PS_DQ)}   # a here-string ends
_PS_CLOSER = {"(": ")", "[": "]", "{": "}"}
# a command that must start with param(...) or named blocks runs inside a script block, with the
# prefix in front of it; with param(...) and statements, the status of its last command ($?) is
# kept, so a failing command still ends as a failure (pwsh -Command exits 1 when the last $? is false)
PS_OPEN = "& {\n"
PS_OPEN_KEEPING_STATUS = "$global:STUNTKEY_OK = $null; & {\n"
PS_CLOSE = "\n}"
PS_CLOSE_KEEPING_STATUS = ("\n$global:STUNTKEY_OK = $?\n}; if ($global:STUNTKEY_OK -eq $false) "
                           "{ Write-Error 'stuntkey: the last command failed' -ErrorAction SilentlyContinue }")
DOCTOR_COMMAND = "stuntkey doctor"   # the one command that gets a ticket (see _issue_ticket)
TICKET_ENV = "STUNTKEY_DOCTOR_TICKET"     # set in that command only: the ticket's own number
TICKET_SECONDS = 600     # how long a ticket holds: the changed command may wait for the person's approval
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
SESSIONS_DIR = "clean_env_sessions"        # in ~/.stuntkey: a small file for each session, by its id
SESSION_DAYS = 7         # a session is forgotten this long after it started or was resumed
SWEEP_EVERY = 3600       # seconds between two sweeps of the files of forgotten sessions
SWEEP_MAX = 5000         # files looked at in one sweep
# the only names the sweep may take away: those this module makes (see _session_path)
_OUR_FILE = re.compile(r"\A[0-9a-f]{32}\.(?:start|bash|powershell|doctor|psusing|psmodule)\Z")
SEEN_ENV = "STUNTKEY_ENV_FILE_SEEN"        # its line in CLAUDE_ENV_FILE holds the session's id
SHELL_ENV = "STUNTKEY_SHELL"               # the change to a PowerShell command sets it: see prefix()
SHELL_MARK = f"$env:{SHELL_ENV} = 'powershell'; "
SHOWN = 8                # names listed in one line on stderr
# This module imports nothing that imports the hook: the test of a value against the stored keys
# (scrub, by fingerprint) is handed in by the hook (value_test), and doctor_rows() is handed what
# it needs from the hook's settings, so no import cycle grows.


def setting(home: str | None = None):
    """None when it is off; else the names (in capitals) to keep. A value that is not true or
    an object leaves it off, and so does an object with a setting other than "keep" and
    "powershell" in it (`stuntkey config validate` says what is wrong)."""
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
    Claude with its PowerShell tool, says whether they do in that session. Off, a PowerShell
    command keeps the keys in any session where the file does not reach it, and the hook can tell
    the person only when the session step did not write its lines (powershell_notice())."""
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
    # (names in capitals for the table: on Windows a name keeps the spelling it was given, and
    # Ebay_Cert_Id is EBAY_CERT_ID there; the patterns above ignore case already)
    return bool(projectmask.ENV_NAME_RE.search(var) or var.upper() in keyhosts.OWNERS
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


def seen_value(session_id: str) -> str:
    """A session id as its line in CLAUDE_ENV_FILE holds it: letters, digits and _ . : - only, so
    the line stays a plain assignment and Windows copies it into PowerShell commands too (it leaves
    out a value with / or \\ in it); at most 100 characters."""
    return re.sub(r"[^A-Za-z0-9_.:-]", "_", session_id)[:100]


def seen_line(session_id: str) -> str:
    return f"export {SEEN_ENV}='{seen_value(session_id)}'"


def append_env_file(path: str, names, session_id: str = "") -> int:
    """Adds `export NAME=''` for each name the file does not have yet and, when a session id is
    given and the file's last line of that kind is for another session, `export
    STUNTKEY_ENV_FILE_SEEN='<id>'`: Claude Code copies the file's variables into a PowerShell
    command all or none, so a PowerShell command that has that one has the empty ones too.
    Appended, never written over (other hooks write to the same file), and the same session start
    run twice adds nothing. Returns how many lines were added. Raises OSError."""
    try:
        info = os.stat(path)
    except FileNotFoundError:
        have = ""
    else:
        if not stat.S_ISREG(info.st_mode):       # a pipe would hang the session start
            raise OSError("CLAUDE_ENV_FILE is not a plain file")
        with open(path, "rb") as f:
            have = f.read(ENV_FILE_READ).decode("utf-8", "replace")
    lines = [ln.strip() for ln in have.splitlines()]
    present = set(lines)
    wanted = [n for n in dict.fromkeys(names) if NAME_RE.match(n)]
    new = [env_line(n) for n in wanted if env_line(n) not in present]
    if wanted and session_id:
        last = next((ln for ln in reversed(lines) if ln.startswith(f"export {SEEN_ENV}=")), "")
        if last != seen_line(session_id):
            new.append(seen_line(session_id))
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


# ---- what each session start did: ~/.stuntkey/clean_env_session.json (the last one, for doctor),
# and a small file for each session in ~/.stuntkey/clean_env_sessions, named by a digest of its id

def status_path(home: str | None = None) -> str:
    return os.path.join(home or os.path.expanduser("~"), ".stuntkey", STATUS_FILE)


def _sessions_dir(home) -> str:
    return os.path.join(home or os.path.expanduser("~"), ".stuntkey", SESSIONS_DIR)


def _session_path(home, session_id: str, kind: str) -> str:
    """kind "start": what the session step did for that session; "bash" or "powershell": the
    person was told about that session's commands."""
    key = hashlib.sha256(session_id.encode("utf-8", "surrogatepass")).hexdigest()[:32]
    return os.path.join(_sessions_dir(home), f"{key}.{kind}")


def _read_json(path: str) -> dict:
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _write_json(path: str, data: dict) -> None:
    """Never raises: what is written is for `stuntkey doctor` and for the notices, not for protection."""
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


_REPARSE = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
# can a folder be read, and a name in it taken away, through a handle that never follows a link?
_BY_HANDLE = (hasattr(os, "O_NOFOLLOW") and hasattr(os, "O_DIRECTORY") and os.open in os.supports_dir_fd
              and os.unlink in os.supports_dir_fd and os.scandir in os.supports_fd)


def _plain(st, kind: str) -> bool:
    """Is this lstat() a real folder (kind "dir") or a regular file ("file"): not a link, and on
    Windows not a junction or any other reparse point?"""
    if stat.S_ISLNK(st.st_mode) or getattr(st, "st_file_attributes", 0) & _REPARSE:
        return False
    return stat.S_ISDIR(st.st_mode) if kind == "dir" else stat.S_ISREG(st.st_mode)


def _sweep(home, now: float) -> None:
    """Takes away the files of sessions forgotten (older than SESSION_DAYS), at most once in
    SWEEP_EVERY and SWEEP_MAX files at a time, so the folder stays small however many sessions
    start. Only names this module makes (_OUR_FILE), only regular files, and only in the folder
    itself: when the folder is a link or (on Windows) a junction, or its .swept mark is not a
    regular file, nothing is swept and nothing is followed. Never raises."""
    folder = _sessions_dir(home)
    try:
        if not _plain(os.lstat(folder), "dir"):
            return
        try:
            mark = os.lstat(os.path.join(folder, ".swept"))
        except FileNotFoundError:
            mark = None
        if mark is not None and (not _plain(mark, "file") or now - mark.st_mtime < SWEEP_EVERY):
            return
        (_sweep_by_handle if _BY_HANDLE else _sweep_by_path)(folder, now)
    except OSError:
        pass


def _old(st, now: float) -> bool:
    return _plain(st, "file") and now - st.st_mtime > SESSION_DAYS * 86400


def _sweep_by_handle(folder: str, now: float) -> None:
    """(Linux, macOS) Through a handle on the folder opened with O_NOFOLLOW, each name taken away
    relative to it: a link put in its place meanwhile is never followed."""
    fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        if not _plain(os.fstat(fd), "dir"):
            return
        with contextlib.suppress(FileNotFoundError):        # the mark first, made anew (never followed)
            os.unlink(".swept", dir_fd=fd)
        os.close(os.open(".swept", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=fd))
        with os.scandir(fd) as found:
            for i, entry in enumerate(found):
                if i >= SWEEP_MAX:
                    break
                if _OUR_FILE.match(entry.name):
                    with contextlib.suppress(OSError):     # (one that went away meanwhile: the next)
                        if _old(entry.stat(follow_symlinks=False), now):
                            os.unlink(entry.name, dir_fd=fd)
    finally:
        os.close(fd)


def _sweep_by_path(folder: str, now: float) -> None:
    """(Windows) By path, the folder looked at again before each name is taken away: it must still
    be the same folder, and still no junction."""
    before = os.lstat(folder)
    mark = os.path.join(folder, ".swept")
    with contextlib.suppress(FileNotFoundError):
        os.unlink(mark)                                     # (a link is taken away, never followed)
    os.close(os.open(mark, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
    with os.scandir(folder) as found:
        for i, entry in enumerate(found):
            if i >= SWEEP_MAX:
                break
            if not _OUR_FILE.match(entry.name):
                continue
            with contextlib.suppress(OSError):
                if not _old(entry.stat(follow_symlinks=False), now):
                    continue
                again = os.lstat(folder)
                if not _plain(again, "dir") or (again.st_ino, again.st_dev) != (before.st_ino, before.st_dev):
                    return
                os.unlink(entry.path)


def _record(home, session_id: str = "", **facts) -> None:
    """What this session start did: counts and yes/no for `stuntkey doctor` (the last start), and
    by the session's id (Claude Code's, not a secret) with the names it emptied (names, never a
    value), so a later command of that session can be told whether its session had this step.
    A session is forgotten SESSION_DAYS after it started or was resumed, however many others
    start in between."""
    now = time.time()
    _write_json(status_path(home), {"v": 1, "when": int(now), **{k: v for k, v in facts.items() if k != "names"}})
    if isinstance(session_id, str) and session_id:
        _write_json(_session_path(home, session_id, "start"), {"v": 1, "when": int(now), **facts})
        _sweep(home, now)


def last_session(home: str | None = None) -> dict | None:
    """What the last session start recorded, or None."""
    data = _read_json(status_path(home))
    return data if isinstance(data.get("when"), int) else None


def session_facts(home, session_id) -> dict | None:
    """What the session step did for this session, or None: it did not run for it, or it ran more
    than SESSION_DAYS ago."""
    if not isinstance(session_id, str) or not session_id:
        return None
    data = _read_json(_session_path(home, session_id, "start"))
    when = data.get("when")
    if not isinstance(when, int) or time.time() - when > SESSION_DAYS * 86400:
        return None
    return data


def _first_time(home, session_id: str, kind: str) -> bool:
    """True once for each session and kind: the file that says so is made with O_EXCL, so two
    hooks that run at the same moment do not both say it. False when it cannot be made (said
    never, rather than at every command)."""
    path = _session_path(home, session_id, kind)
    try:
        os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except OSError:                            # (FileExistsError: said already)
        return False
    os.close(fd)
    return True


def _issue_ticket(home, session_id: str) -> str:
    """When a PowerShell call is exactly `stuntkey doctor` (and the change to it is made): a
    ticket for this session, with a random number that only that changed command is given (in
    STUNTKEY_DOCTOR_TICKET), holding TICKET_SECONDS. doctor gives its hint about the change only
    with it, so a command that sets STUNTKEY_SHELL or the session's line itself, in Bash or in
    PowerShell, gets none. A hint, not proof: a program that can read or write ~/.stuntkey can
    get round it. Returns the number."""
    number = secrets.token_hex(16)
    _write_json(_session_path(home, session_id, "doctor"), {"v": 1, "when": time.time(), "number": number})
    return number


def _take_ticket(home, session_id: str, number: str) -> bool:
    """Is there a ticket for this session with this number, younger than TICKET_SECONDS? Used up
    either way."""
    path = _session_path(home, session_id, "doctor")
    data = _read_json(path)
    with contextlib.suppress(OSError):
        os.unlink(path)                            # (a link is taken away, never followed)
    when, kept = data.get("when"), data.get("number")
    return (isinstance(when, (int, float)) and not isinstance(when, bool)
            and 0 <= time.time() - when <= TICKET_SECONDS and isinstance(kept, str) and bool(kept)
            and isinstance(number, str) and hmac.compare_digest(kept.encode(), number.encode()))


MISSING_STEP = ("stuntkey: clean_env is on, but its step that runs when a session starts is not set up, so "
                "the Bash commands in this session still get your keys. Run `stuntkey fix`, then start a "
                "new session.")
LATE_STEP = ("stuntkey: clean_env is on, but it did not run when this session started (it was turned on "
             "later, or an older session was resumed), so the Bash commands in this session still get "
             "your keys. Start a new session.")
PS_KEEPS = ('stuntkey: clean_env is on with "powershell": false, so PowerShell commands are not changed, and '
            "{why}, so the PowerShell commands in this session still get your keys. {fix}")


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
    if session_facts(home, sid) is not None or not _first_time(home, sid, "bash"):
        return ""
    return MISSING_STEP if entry is not None and not entry() else LATE_STEP


def powershell_notice(payload, environ=None, home: str | None = None, value_test=None, entry=None) -> str:
    """For a PowerShell call while clean_env is on with "powershell": false: once per session, the
    words that tell the person that this session's PowerShell commands still get the keys because
    the session step did not write its lines for this session (so neither the empty values nor
    its STUNTKEY_ENV_FILE_SEEN line can reach them); else "". What the hook cannot see it does not
    say: another hook's line that is not a plain assignment, a Claude Code older than 2.1.296, a
    sandboxed command (`stuntkey doctor` run with the PowerShell tool looks for those). With the
    change on, or off: "" without reading more than hook.json."""
    if (not isinstance(payload, dict) or payload.get("hook_event_name") != "PreToolUse"
            or payload.get("tool_name") != "PowerShell"):
        return ""
    sid = payload.get("session_id")
    if not isinstance(sid, str) or not sid:
        return ""
    keep = setting(home)
    if keep is None or powershell_change(home):
        return ""
    facts = session_facts(home, sid)
    if (facts is not None and facts.get("seen") is True) or os.path.exists(_session_path(home, sid, "powershell")):
        return ""                              # its lines are in the file, or the person was told
    found = plan(_environ(environ), value_test(CHECK_SECONDS) if value_test else None, keep)
    if not found.names or not _first_time(home, sid, "powershell"):
        return ""
    off = 'take out "powershell": false.'
    if facts is None and entry is not None and not entry():
        why, fix = ("its step that runs when a session starts is not set up",
                    "Run `stuntkey fix`, then start a new session, or " + off)
    elif facts is None:
        why, fix = ("it did not run when this session started (it was turned on later, or an older session "
                    "was resumed)"), "Start a new session, or " + off
    elif not facts.get("env_file"):
        why, fix = "Claude Code gave its session-start step no CLAUDE_ENV_FILE", off[0].upper() + off[1:]
    elif facts.get("problem"):
        why, fix = "its session-start step could not write to CLAUDE_ENV_FILE", off[0].upper() + off[1:]
    else:
        why, fix = ("when this session started, its session-start step found no variable to empty",
                    "Start a new session, or " + off)
    return PS_KEEPS.format(why=why, fix=fix)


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
    variables go into the file Claude Code gives in CLAUDE_ENV_FILE (append_env_file), with the
    session's id; Claude is told which (additionalContext), and the person is told what went
    wrong, if anything (systemMessage: stderr of a hook that exits 0 is only in the debug log).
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
    facts = {"env_file": bool(target), "found": len(found.names), "written": False, "problem": "",
             "seen": False, "names": found.names[:500]}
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
        append_env_file(target, found.names, sid)
    except OSError as exc:
        _record(home, sid, **{**facts, "problem": type(exc).__name__})
        line = (f"stuntkey: could not add to CLAUDE_ENV_FILE ({type(exc).__name__}), so this session's "
                "Bash commands start with the key variables.")
        err.write(line + "\n")
        return _session_answer(tell=tell + [line])
    _record(home, sid, **{**facts, "written": True, "seen": bool(sid)})
    return _session_answer(_note(SESSION_NOTE, found.names), tell)


# ---- PowerShell: the call is changed, because PowerShell never runs CLAUDE_ENV_FILE -----------

def prefix(names) -> str:
    """What goes in front of a PowerShell command: each key variable taken away, then a mark that
    says the PowerShell change ran (STUNTKEY_SHELL, for `stuntkey doctor`, which has no other way
    to tell which tool started it). The mark lets nothing through: every PowerShell command gets
    the whole prefix, doctor too, and one that starts with the mark gets it in front of the mark."""
    return "".join(f"$env:{n} = $null; " for n in names) + SHELL_MARK


def _skip_string(text: str, i: int) -> int:
    """text[i] opens a PowerShell string: the index after it, or -1 when it is not closed. A
    quote doubled is one quote; in a double-quoted string a backtick escapes the next character,
    and $( ... ) is code, read as such."""
    quotes = _PS_SQ if text[i] in _PS_SQ else _PS_DQ
    double = quotes is _PS_DQ
    i, n = i + 1, len(text)
    while i < n:
        c = text[i]
        if double and c == "`":
            i += 2
        elif double and text.startswith("$(", i):
            i = _skip_balanced(text, i + 1)
            if i < 0:
                return -1
        elif c in quotes:
            if i + 1 < n and text[i + 1] in quotes:
                i += 2
            else:
                return i + 1
        else:
            i += 1
    return -1


def _skip_here_string(text: str, i: int) -> int:
    """text[i:i+2] is @' or @" : the index after the here-string it opens, -1 when it is not
    closed, or i + 1 when it is not one (the opening must end its line)."""
    quotes = _PS_SQ if text[i + 1] in _PS_SQ else _PS_DQ
    j = i + 2
    while j < len(text) and text[j] in " \t":
        j += 1
    if j < len(text) and text[j] not in "\r\n":
        return i + 1
    m = _PS_HERE_END[quotes].search(text, j)
    return m.end() if m else -1


def _skip_balanced(text: str, i: int) -> int:
    """text[i] is (, [ or {: the index after the bracket that closes it, past strings, here-strings,
    comments and escapes; -1 when it is not closed, or the brackets do not match."""
    want, i, n = [_PS_CLOSER[text[i]]], i + 1, len(text)
    while i < n:
        c = text[i]
        if c == "`":
            i += 2
        elif c in _PS_SQ or c in _PS_DQ:
            i = _skip_string(text, i)
        elif c == "@" and i + 1 < n and (text[i + 1] in _PS_SQ or text[i + 1] in _PS_DQ):
            i = _skip_here_string(text, i)
        elif text.startswith("<#", i):
            end = text.find("#>", i + 2)
            i = end + 2 if end >= 0 else -1
        elif c == "#" and (i == 0 or text[i - 1] in " \t\r\n;(){}[],|"):
            end = text.find("\n", i)
            i = end + 1 if end >= 0 else -1
        elif c in _PS_CLOSER:
            want.append(_PS_CLOSER[c])
            i += 1
        elif c in ")]}":
            if c != want.pop():
                return -1
            i += 1
            if not want:
                return i
        else:
            i += 1
        if i < 0:
            return -1
    return -1


def _skip_space(text: str, i: int) -> int:
    """Past spaces, line ends and comments; -1 inside a comment that is not closed."""
    n = len(text)
    while i < n:
        if text[i] in " \t\r\n":
            i += 1
        elif text.startswith("<#", i):
            end = text.find("#>", i + 2)
            if end < 0:
                return -1
            i = end + 2
        elif text[i] == "#":
            end = text.find("\n", i)
            if end < 0:
                return n
            i = end + 1
        else:
            break
    return i


def split_lead(text: str) -> tuple:
    """(what must stay at the top of a PowerShell script, the rest, whether the top loads code):
    the comments and blank lines at the very start (#Requires, help) and the `using` statements,
    which must come before every other statement. `using module` and `using assembly` load what
    they name when the script starts, before any statement of it runs. Spaces before the first
    statement stay with the rest; a comment with no line end after it is not taken."""
    i = end = 0
    loads = False
    n = len(text)
    while True:
        j = i
        while j < n and text[j] in " \t\r\n":
            j += 1
        if text.startswith("<#", j):
            k = text.find("#>", j + 2)
            if k < 0:
                break
            i = end = k + 2
            continue
        if j < n and text[j] == "#":
            k = text.find("\n", j)
            if k < 0:
                break
            i = end = k + 1
            continue
        m = _PS_USING.match(text, j)
        if not m:
            break
        loads = loads or m.group(1).lower() in ("module", "assembly")
        i = end = m.end()
    return text[:end], text[end:], loads


def first_statement(text: str) -> str:
    """What a PowerShell script starts with, to know how to put the prefix in front of it:
    "plain" (anything else: the prefix goes right in front); "param" (`param(...)`, with
    [attributes] before it, then statements: run inside a script block, its status kept);
    "blocks" (named blocks, alone or after param(...), or a start that cannot be read for sure:
    run inside a script block); "using" (a `using` statement split_lead() could not read: nothing
    may come before it)."""
    i = _skip_space(text, 0)
    if i < 0:
        return "plain"                         # all of it in a comment that is never closed
    if _PS_USING_WORD.match(text, i):
        return "using"
    attributes = False
    while i < len(text) and text[i] == "[":
        j = _skip_balanced(text, i)
        if j < 0:
            return "blocks"
        attributes = True
        i = _skip_space(text, j)
        if i < 0:
            return "blocks"
    if _PS_BLOCK.match(text, i):
        return "blocks"
    if not _PS_PARAM.match(text, i):
        if attributes and _PS_PARAM_AT_END.match(text, i):
            return "blocks"
        return "plain"
    j = _skip_balanced(text, text.index("(", i))
    if j < 0:
        return "blocks"
    k = _skip_space(text, j)
    return "blocks" if k < 0 or _PS_BLOCK.match(text, k) else "param"


def changed_command(body: str, head: str) -> tuple:
    """(the command with `head` in front of what it runs, or None when it cannot be; what to tell
    the person once, or ""). The top of the script (split_lead) stays where it is; a script that
    starts with param(...) or named blocks runs inside a script block, `& { ... }`, which may."""
    lead, rest, loads = split_lead(body)
    if rest.startswith(head):
        return body, ""                        # (the changed call, sent again: the caller leaves it)
    kind = first_statement(rest)
    if kind == "using":
        return None, "psusing"
    sep = "\n" if lead and not lead.endswith(("\n", ";", "#>")) else ""
    if kind == "param":
        new = lead + sep + head + PS_OPEN_KEEPING_STATUS + rest + PS_CLOSE_KEEPING_STATUS
    elif kind == "blocks":
        new = lead + sep + head + PS_OPEN + rest + PS_CLOSE
    else:
        new = lead + sep + head + rest
    return new, "psmodule" if loads else ""


PS_TOLD = {"psusing": ("stuntkey: a PowerShell command in this session starts with a `using` statement that "
                       "stuntkey could not read to its end, and nothing may come before one, so it was left as "
                       "it was: it starts with your keys. Write the `using` line on a line of its own."),
           "psmodule": ("stuntkey: a PowerShell command in this session starts with `using module` or `using "
                        "assembly`, which PowerShell loads before anything else in the command runs, so what it "
                        "loads starts with your keys; the rest of the command starts without them.")}


def powershell_answer(payload, environ=None, home: str | None = None, value_test=None, err=None) -> tuple:
    """(the hookSpecificOutput that starts this PowerShell call without the key variables, or None;
    the words to show the person, or ""). None: off, the change turned off ("powershell": false;
    powershell_notice() says when that leaves the keys), not such a call, nothing to remove, the
    changed call sent again, or a `using` statement that cannot be read (said once per session).
    Every command alike: none keeps its variables because of what it says. Never a permission
    decision. Bash is not changed: its key variables are emptied when the session starts.
    `value_test(seconds)`: called only when it is on; gives holds_key for plan(), or None."""
    if not isinstance(payload, dict) or payload.get("hook_event_name") != "PreToolUse":
        return None, ""
    args = payload.get("tool_input")
    if (payload.get("tool_name") != "PowerShell" or not isinstance(args, dict)
            or not isinstance(args.get("command"), str)):
        return None, ""
    keep = setting(home)
    if keep is None or not powershell_change(home):
        return None, ""
    command = args["command"]
    bom = "\ufeff" if command.startswith("\ufeff") else ""
    body = command[len(bom):]
    found = plan(_environ(environ), value_test(CHECK_SECONDS) if value_test else None, keep)
    if not found.names:
        _say(err, found)
        return None, ""
    head = prefix(found.names)
    new, told = changed_command(body, head)
    if new == body:
        return None, ""                       # the changed call, sent again: it takes them away itself
    _say(err, found)
    sid = payload.get("session_id") if isinstance(payload.get("session_id"), str) else ""
    words = PS_TOLD.get(told, "") if told and (not sid or _first_time(home, sid, told)) else ""
    if new is None:
        return None, words
    if sid and body.strip(" \t\r\n") == DOCTOR_COMMAND and new == head + body:
        new = head + f"$env:{TICKET_ENV} = '{_issue_ticket(home, sid)}'; " + body
    return ({"hookEventName": "PreToolUse", "updatedInput": {**args, "command": bom + new},
             "additionalContext": _note(NOTE, found.names)}, words)


def rewrite(payload, environ=None, home: str | None = None, value_test=None, err=None) -> dict | None:
    """powershell_answer() without the words for the person."""
    return powershell_answer(payload, environ, home, value_test, err)[0]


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


OPT_OUT = ('This is a hint, not proof: what doctor sees is what the command it runs in was given. '
           '{"clean_env": {"powershell": false}} turns that change off. Then a PowerShell command keeps the '
           "keys in any session whose CLAUDE_ENV_FILE does not reach it (a hook that writes a line that is not a "
           "plain assignment, an older Claude Code, a sandboxed command), and you are told only about a session "
           "that did not get the session step. Run this check again after you add a hook or change Claude Code.")


def _count(value) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else 0


def _powershell_check(env, environ, home, keep) -> tuple:
    """For doctor in a command the PowerShell change ran in front of (STUNTKEY_SHELL): (what it
    saw, a fix or "", a gap). The hint that the change may be turned off comes only when the hook
    saw this very command as exactly `stuntkey doctor` (a ticket for this session with a number
    that only that command was given, used up here, at most TICKET_SECONDS old), this command
    got this session's CLAUDE_ENV_FILE (its STUNTKEY_ENV_FILE_SEEN
    holds this session's id, and the file's variables come all or none), and the session step
    emptied variables in that file. Never from "no key variable set" alone: the change itself
    takes them away. A command that has the empty variables as a Bash command of the session has
    them (the change would have taken them away) is not taken for a PowerShell command either."""
    sid = env.get("CLAUDE_CODE_SESSION_ID") or ""
    ticket = _take_ticket(home, sid, env.get(TICKET_ENV) or "") if sid else False
    facts = session_facts(home, sid) if sid else None
    names = facts.get("names") if facts else None
    emptied = [n for n in names if isinstance(n, str)] if isinstance(names, list) else []
    have = {k.upper() for k in env}
    as_in_bash = [n for n in emptied if n.upper() in have]
    left = plan(_environ(environ), None, keep).names
    if left:
        return (f"this command was started with {SHELL_ENV} set, as the change to PowerShell commands does, "
                f"but it still has {_listed(left)}"), "", True
    if as_in_bash:
        return (f"this command has {SHELL_ENV} set, as the change to PowerShell commands does, but it also has "
                f"{_listed(as_in_bash)}, empty, as this session's Bash commands have them (the change takes them "
                "away), so it is not taken for a PowerShell command and nothing is said about the change"), "", False
    if not sid:
        return ("this PowerShell command cannot tell which session it is in (no CLAUDE_CODE_SESSION_ID), so the "
                "change to each PowerShell command is still needed"), "", False
    if env.get(SEEN_ENV) != seen_value(sid):
        return ("this PowerShell command did not get this session's CLAUDE_ENV_FILE (Claude Code older than "
                "2.1.296, a line in the file that is not a plain assignment, or a sandboxed command), so the "
                "change to each PowerShell command is still needed"), "", False
    n = _count(facts.get("found")) if facts else 0
    if not facts or facts.get("written") is not True or not n:
        return ("this PowerShell command got this session's CLAUDE_ENV_FILE, but there is no record that the "
                "session step emptied a variable in it, so the change to each PowerShell command is still "
                "needed"), "", False
    if not ticket:
        return (f"this command was not one the hook saw as exactly `{DOCTOR_COMMAND}` in the last "
                f"{TICKET_SECONDS // 60} minutes, so doctor gives no hint about the change to PowerShell commands: "
                f"ask Claude to run exactly `{DOCTOR_COMMAND}` with its PowerShell tool"), "", False
    return (f"this PowerShell command got this session's CLAUDE_ENV_FILE, with the {n} variable"
            f"{'' if n == 1 else 's'} the session step emptied in it: PowerShell commands here seem to get the "
            "empty values, so the change to each PowerShell command may only add approval prompts"), OPT_OUT, False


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
                     "them first (such a command may ask for approval; ask Claude to run exactly "
                     "`stuntkey doctor` with its PowerShell tool for a hint whether that is still needed)")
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
        sid = env.get("CLAUDE_CODE_SESSION_ID") or ""
        seen = bool(sid) and env.get(SEEN_ENV) == seen_value(sid)
        later = ""                                      # a fix that comes after "start a new session"
        if changed and env.get(SHELL_ENV) == "powershell":     # the PowerShell change ran in front of this one
            part, fix, bad = _powershell_check(env, environ, home, keep)
            parts.append(part)
            gap = gap or bad
            if fix:
                fixes.append(fix)
        elif env.get("CLAUDE_CODE_CHILD_SESSION") == "1":     # this doctor runs in a command Claude Code started
            left = plan(_environ(environ), None, keep).names
            if left:
                gap = True
                parts.append(f"this command, started by Claude Code, still has {_listed(left)} (a session "
                             "started before it was turned on, or one resumed, may not have the step)")
                if not changed and not seen:
                    parts.append("if Claude ran it with its PowerShell tool, this session's CLAUDE_ENV_FILE did "
                                 "not reach PowerShell commands, and with \"powershell\": false nothing else "
                                 "takes the keys away from them")
                    later = 'If it ran in PowerShell, take out "powershell": false.'
                new_session = True
            else:
                parts.append("this command, started by Claude Code, has no key variable left")
        if not changed:
            parts.append("PowerShell commands are not changed (\"powershell\": false): they keep the keys in "
                         "any session whose CLAUDE_ENV_FILE does not reach them, and you are told only about "
                         "a session that did not get the session step")
        if new_session:
            fixes.append("Then start a new session." if fixes else "Start a new session.")
        if later:
            fixes.append(later)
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
