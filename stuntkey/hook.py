"""`stuntkey hook`: stop an AI agent reading your .env files.

Claude Code can run a small program before every tool call (a "PreToolUse
hook") and that program can say no. `hook install` adds one to Claude Code's
settings; `hook check` is that program. When the agent tries to Read, Grep,
or run a Bash, PowerShell or Monitor command that touches a .env file, or
tries to Edit, Write, MultiEdit or NotebookEdit one, the answer is "deny" and
the reason is handed back to the agent in plain words.

This is a guardrail, not a sandbox. It catches the direct ways (cat .env,
Read .env, grep KEY .env, source .env). A determined or confused program can
still build a file name out of pieces, sweep a folder (`grep -r KEY .`) or go
through a tool this hook is not attached to; keep keys out of the files too
(`stuntkey connect <service> --store keychain`). The README lists what it
does NOT stop.

Two safety rules for the code below:
* Nothing read from a settings file is ever executed. `hook status` runs only
  the command THIS install would generate, never one it found in a file (a
  cloned repository's .claude/settings.json is not trusted).
* Our own entry is recognised by a marker or by an exact command, never by
  "it looks like ours", and `install` always writes into a group of its own.

The hook format lives in decision_json() and the settings shape in
hook_handler() / hook_entry(): the places to change if Claude Code changes
either. Checked against https://code.claude.com/docs/en/hooks (see the
README for what could not be confirmed).
"""

from __future__ import annotations

import json
import os
import fnmatch
import posixpath
import re
import sys
import time

from ._lazy import LazyModule as _LazyModule
from . import hooksec
_rx = hooksec.lazy_re   # a pattern is compiled when first used (see hooksec.LazyRegex)
from . import logfacts
from . import recipes as recipes_mod

# Needed only on a rare path (installing the hook, a backup, a diff, a base64
# disguise to decode), so loaded when first used: this program starts again for
# every tool call, and each of these is a millisecond or two.
base64 = _LazyModule("base64")
binascii = _LazyModule("binascii")
datetime = _LazyModule("datetime")
difflib = _LazyModule("difflib")
hashlib = _LazyModule("hashlib")
shlex = _LazyModule("shlex")
shutil = _LazyModule("shutil")
subprocess = _LazyModule("subprocess")
sysconfig = _LazyModule("sysconfig")
tempfile = _LazyModule("tempfile")
urlparse = _LazyModule("urllib.parse")

# Tools that can show a file's contents or run a command that does:
#   Read, Grep      - the file tools (tool_input: file_path / path / glob)
#   Bash, PowerShell - shell commands (tool_input.command)
#   Monitor         - runs a command in the background and streams its output
# Tools that would put a key INTO a file (0.5.2):
#   Edit, Write, MultiEdit, NotebookEdit - refused for a real .env file, because
#   a key typed by the agent has passed through the agent, and a Write can
#   overwrite the person's keys. Templates (.env.example) stay writable, and
#   STUNTKEY_HOOK_ALLOW_WRITE=1 turns the write check off. Glob (names
#   only) is not matched.
# Round 12 added WebFetch, WebSearch, Task and Agent: a key typed into a URL or
# into a sub-agent prompt leaves the machine just as one typed into an MCP call.
MATCHER = "Read|Grep|Bash|PowerShell|Monitor|Edit|Write|MultiEdit|NotebookEdit|WebFetch|WebSearch|Task|Agent|mcp__.*"
# what earlier versions wrote; still recognised (is_ours goes by the marker), and
# `hook install` rewrites it in place
LEGACY_MATCHERS = ("Read|Grep|Bash|PowerShell|Monitor|Edit|Write|MultiEdit|NotebookEdit|mcp__.*",
                   "Read|Grep|Bash|PowerShell|Monitor|Edit|Write|MultiEdit|NotebookEdit",
                   "Read|Grep|Bash|PowerShell|Monitor")
SHELL_TOOLS = frozenset({"Bash", "PowerShell", "Monitor"})
KNOWN_TOOLS = frozenset({"Read", "Grep", "Edit", "Write", "MultiEdit", "NotebookEdit"}) | SHELL_TOOLS
# A command longer than this is refused unread: the checks below are regexes,
# and a huge command could keep them busy until the hook times out. Other
# text (an MCP tool's arguments) is checked in overlapping windows.
MAX_COMMAND = 100_000
CHUNK = 20_000
OVERLAP = 2_000
SCAN_BUDGET = 600_000        # characters of non-shell text checked per call
WRITE_SCAN_BUDGET = 2_000_000  # code an agent writes is scanned whole, up to this
MAX_STRINGS = 2_000
MAX_DEPTH = 20
WRITE_TOOLS = frozenset({"Edit", "Write", "MultiEdit", "NotebookEdit"})
ALLOW_WRITE_VAR = "STUNTKEY_HOOK_ALLOW_WRITE"
MARKER = "stuntkey hook"      # the statusMessage that marks our handler
LEGACY_MARKERS = ("oathkey hook",)   # what 0.8 (oathkey) wrote: replaced by `hook install`
OUR_FOLDERS = (".stuntkey", ".oathkey")   # the store, and the 0.8 copy migration leaves behind
HOOK_TIMEOUT = 10            # seconds (Claude Code's own default is 600)
HOOK_BUDGET = 6.0           # seconds the whole PreToolUse check may take; then it says no
BIG_CALL_EXTRA = 2.0         # most extra seconds a call over half a megabyte may take (HOOK_TIMEOUT stays above the sum)


class HookTimeout(hooksec.TooMuchWork):
    """The one time allowance for a PreToolUse check ran out. The answer is
    then NO (deny), never "let it through": a command so odd that it could not
    be read in HOOK_BUDGET seconds is not one to run unread."""


_DEADLINE: list = hooksec.DEADLINE   # a time.monotonic() value while check() runs, else None (hooksec's loops tick it too)


def _tick() -> None:
    """Called between the small steps of a check (each rule, each piece of text)."""
    d = _DEADLINE[0]
    if d is not None and time.monotonic() > d:
        raise HookTimeout


TIMEOUT_REASON = (
    "stuntkey blocked this because the call has more parts than it can check in "
    "time (a very long or machine-made command). Nothing was run. Split it into "
    "a few short commands, or put the long part in a script with the Write tool "
    "and run that file.")

INTERNAL_REASON = (
    "stuntkey blocked this because it hit an unexpected problem while checking "
    "the call ({kind}), and it does not let a call through unchecked. Nothing was "
    "run. Try a shorter or simpler command; if it keeps happening, tell the "
    "person to run `stuntkey doctor`.")
MAX_STDIN = 64 * 1024 * 1024  # read this much of Claude Code's JSON, no less
BACKUPS_TO_KEEP = 20
TEMPLATE_SUFFIXES = frozenset({"example", "sample", "template", "dist",
                               "defaults", "default", "tpl", "schema"})
_ON_WINDOWS = os.name == "nt"

# .env, .env.local, .env.production, prod.env, .envrc - not a word that
# merely contains "env" (environment.py, my.environment). A match must start
# at the beginning of a path part, and end the name.
ENV_NAME_RE = _rx(
    r"(?<![\w.\-])(?P<name>(?:\.env(?:rc)?(?P<suffix>(?:\.[\w\-]+)*)|[\w\-]+(?:\.[\w\-]+)*\.env))"
    r"(?![\w\-]|\.\w)", re.IGNORECASE, hint=('.env',))

REASON = (
    "stuntkey blocked this because {what} is a .env file, which holds secret API keys, "
    "and anything you read goes into the chat log. "
    "Instead: read .env.example to see which variables exist, or call the stuntkey tool "
    "`capture_key` (service name) - the person clicks the vendor's Copy button and stuntkey "
    "takes the key without showing it to you (`needs_keys` lists what is missing; if capture is "
    "unavailable, tell the person to run `stuntkey connect <service>`). "
    "If a command needs the key to run, ask the person to run it themselves "
    "(`stuntkey run <service> -- <command>`); never ask for a key in chat.")

WRITE_REASON = (
    "Claude can't write to {what} - your keys stay out of the chat. "
    "Call the stuntkey tool `capture_key` (or `needs_keys` to see which key is "
    "missing) - or, if capture is unavailable, tell the person to run: "
    "stuntkey connect <service>  (or edit the file yourself). "
    "Templates such as .env.example are fine to write.")

# A plain copy of the template onto the real file shows no key, so the usual "anything you read" reason
# would be wrong: the risk is replacing a file that already holds the person's keys.
COPY_REASON = (
    "stuntkey blocked this because it would replace {what}, which may already hold the person's keys. "
    "Instead: copy only when the file is not there yet, as the whole command and nothing else: "
    "`cp -n <template> <file>` or `test -f <file> || cp <template> <file>`. "
    "That is allowed because it shows nothing and overwrites nothing.")


OVERSIZE_UNPARSED_REASON = (
    "stuntkey blocked this because the call is larger than 4 MB and could not be read "
    "as a whole, so the part in the middle could not be checked. Nothing was run. "
    "Instead: send it in smaller pieces, or ask the person to run it.")

OVERSIZE_REASON = (
    "stuntkey blocked this because the command is {n} characters long, more than "
    "the {limit} the hook can check safely. Instead: put the long part in a file with the "
    "Write tool and run a short command, or ask the person to run it.")

PROTECTED_REASON = (
    "stuntkey blocked this because {what} decides which hooks and tools your AI "
    "may run, so only the person may change it. Instead: tell the person exactly "
    "which change you need and let them make it; the rest of the project is yours to edit.")

STEAL_REASON = (
    "stuntkey blocked this because it would {what}. Stored keys must stay "
    "out of the chat. {instead}")

# what to do instead, by what was blocked (the first match wins); the last is the general answer
_INSTEAD = (
    ("environment variable", "Instead: `printenv NAME` for one variable, or `compgen -e` / "
                             "`env | cut -s -d= -f1` for the NAMES only."),
    ("variables of the shell", "Instead: `compgen -v` lists the names without their values."),
    ("compose file with every variable", "Instead: `docker compose config --services` (names only), or ask the person."),
    ("shell history", "Instead: ask the person which command they ran."),
    ("stuntkey's own", "Instead: `stuntkey status` and `stuntkey list` show what is stored, without the keys."),
    ("search the whole home folder", "Instead: search the project folder (`grep -rn word src`), not `~`."),
    ("wildcard that matches", "Instead: name the file literally (for example `cat config.json`)."),
    ("a stuntkey command", "Instead: ask the person to run it in their own terminal; `stuntkey status` and `stuntkey list` are fine."),
    ("clipboard", "Instead: call the stuntkey tool `capture_key`; it takes the key from the clipboard without showing it to you."),
)
_INSTEAD_DEFAULT = ("Instead: call the stuntkey tool `capture_key` (or `needs_keys`); if capture is "
                    "unavailable, ask the person to run the command in their own terminal.")


class _Reason(str):
    """A complete deny message (not the `what` of STEAL_REASON)."""


def _steal_reason(what) -> str:
    if isinstance(what, _Reason):
        return str(what)
    low = what.lower()
    for key, text in _INSTEAD:
        if key in low:
            return STEAL_REASON.format(what=what, instead=text)
    return STEAL_REASON.format(what=what, instead=_INSTEAD_DEFAULT)


CODE_REASON = (
    "stuntkey blocked this write because the code would {what} once it runs - "
    "even though you are only writing it now. A file's output cannot be masked "
    "after the fact the way a command's can, so it is caught before it is saved. "
    "Instead: write the code without that part (read .env.example for names, or call the "
    "stuntkey tool `capture_key` for a key), or ask the person to run it with "
    "`stuntkey run <service> -- <command>`.")

BIG_WRITE_REASON = (
    "stuntkey blocked this write because it is too large to check whole for "
    "code that would print secret keys. Instead: write it in smaller parts.")

_WRITE_TOOL_RE = _rx(r'"tool_name"\s*:\s*"(?:Write|Edit|MultiEdit|NotebookEdit)"', hint=('"tool_name"',))
_POST_EVENT_RE = _rx(r'"hook_event_name"\s*:\s*"PostToolUse"', hint=('"hook_event_name"',))

CODE_ENV_REASON = (
    "stuntkey blocked this write because the code names {what}, a .env file "
    "that holds secret API keys, and would read it once it runs. Instead: have the code "
    "read its settings from environment variables (the person starts it with "
    "`stuntkey run <service> -- <command>`), read .env.example for the names, or call "
    "the stuntkey tool `capture_key` if you need a key.")

# Ways a shell can pull a stored key out, or print it unredacted. Each is
# (regex, what it does). They are matched against the whole command text.
_SAFE = r"(?:^|[\s;&|`(\"'])"
# the start of a command (not a word in the middle of one), and its end
#
# Round 12: every `\s` in the part that can START a match is now `[ \t]`. A run
# of blank lines used to be tried from every newline, each try swallowing the
# whole rest of the run (quadratic: 12000 newlines took 15 s, past the 10 s
# the hook is given). A newline now only ever STARTS a command; it is never
# eaten as the space after one, so the work stays linear. A command on the
# next line still matches, because that newline starts its own try.
_CMD = (r"(?:^|[\n;&|(`{]|\bthen\b|\bdo\b|\bcmd(?:\.exe)?[ \t]+/[ck]|[ \t]-c)[ \t]*(?:[\"'][ \t]*)?"
        r"(?:sudo[ \t]+|command[ \t]+|builtin[ \t]+)?")
_END = r"(?=\s*(?:$|[\n|;&>)`}\"']))"   # ONE \s*: two in a row are quadratic
# upper case only: `for key in ...; do echo $key` is not a key
_SECRET_WORD = r"(?-i:KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL)"
# private keys and the credentials files tools keep in your home folder
_CRED_FILE = (r"(?:[\w.\-]{0,120}\.(?:pem|key|p12|pfx|jks|keystore)|id_(?:rsa|dsa|ecdsa|ed25519)|"
              r"\.netrc|_netrc|\.git-credentials|\.npmrc|\.pypirc|\.pgpass|"
              r"\.aws[/\\](?:credentials|config)|\.docker[/\\]config\.json|"
              r"\.kube[/\\]config|credentials\.json|application_default_credentials\.json|"
              r"service[-_]account[\w.\-]{0,120}\.json|"
              r"(?:[\w\-]{1,80}[-_.])?credentials?\.(?:json|ya?ml|toml|ini|txt|xml|csv|cfg|conf)|"
              r"(?:[\w\-]{1,80}[-_.])?secrets?\.(?:json|ya?ml|toml|ini|cfg))(?=$|[\s\"'`;&|)>*])")
# Bash text that writes, edits or removes the files that decide which hooks
# and MCP servers run. Pattern-based: a script (python -c ...) gets past it.
# The one STEAL_RULE also applied to an MCP tool's arguments (decide_steal).
_SETTINGS_WRITE_RULE = (
    _rx(r"(?:(?<!>)>>?|\btee\b|\b(?:cp|mv|rm)\b|\bsed\b[^\n;&|]{0,400}?\s(?:-[A-Za-z]*i\b|--in-place))"
               r"[^\n;&|]{0,400}?(?:\.claude[/\\]settings(?:\.local)?\.json|\.mcp\.json|\.claude\.json)"
               r"(?![\w.-])", re.I, hint=('claude.json', 'mcp.json', 'settings')),
    "change the Claude settings files that decide which hooks and tools run "
    "(only the person may)")
# A cheap look that must pass before the settings rule above is tried at all.
_SETTINGS_HINT_RE = _rx(r"\.claude|\.mcp\.json", re.I, hint=('claude', 'mcp.json'))
STEAL_RULES = (
    (_rx(r"(?:stuntkey|oathkey)\b(?:(?!\s--\s)[^\n;&|]){0,300}\s--no-r\w*", re.I, hint=('oathkey', 'stuntkey')),
     "run a command with the key and turn output hiding off"),
    (_rx(r"\s-\w*m\s+(?:stuntkey|oathkey)\.(?:proxy|mint|panic|remote|runner|httpd|keychain|capture|broker|headless)\b", re.I, hint=('oathkey', 'stuntkey')),
     "run a stuntkey command that uses or sends a stored key (only the person runs those)"),
    (_rx(r"(?:(?:^|[\s;&|`(\"'/\\])(?:stuntkey|oathkey)(?:\.(?:exe|cmd|bat|ps1))?[\"']?|\s-\w*m\s+(?:stuntkey|oathkey)(?:\.\w+){0,3})"
                r"(?:\s+--project-dir(?:\s+|=)\S+)*\s+"
                r"(?:remote|deploy|trust-server|export|run|serve|call|forget|stop|resume|rotate|"
                r"proxy|mint|panic|setup-agent|skill\s+install|revoke|undo|recipe\s+(?:approve|revoke)|audit\s+reset|"
                r"caps\s+(?:set|repair|--clear)|policy\s+approve|headless\s+on|(?:hook\s+)?uninstall|"
                r"hook\s+install\b[^\n;&|]{0,200}--fail-open|"
                r"install\s+(?:[^\n;&|]*\s)?--uninstall)(?![\w-])", re.I, hint=('oathkey', 'stuntkey')),
     "run a stuntkey command that uses, sends or removes a stored key, or switches "
     "its protection off (remote, deploy, trust-server, export, run, serve, call, "
     "proxy (also --print-env, --tunnel, --generic), mint, panic, setup-agent, "
     "forget, stop, resume, rotate, caps set/repair/--clear, policy approve, headless on, audit reset, uninstall, hook uninstall: "
     "only the person runs those)"),
    # round 16 (PowerShell): the same commands started through Start-Process, an argument array
    # (splatting) or a program path looked up with Get-Command and then called
    (_rx(r"\b(?:Start-Process|saps)\b[^\n;&|]{0,120}?\b(?:stuntkey|oathkey)(?:\.(?:exe|cmd|bat|ps1))?\b[^\n;&|]{0,200}?"
                r"(?<![\w-])(?:remote|deploy|trust-server|export|run|serve|call|forget|stop|resume|rotate|"
                r"proxy|mint|panic|setup-agent|revoke|undo|recipe|audit|caps|policy|hook|headless|uninstall)(?![\w-])|"
                r"(?<![\w-])(?:stuntkey|oathkey)(?:\.(?:exe|cmd|bat|ps1))?[ \t]+@[\w(]|"
                r"\b(?:Get-Command|gcm)\b[^\n;&|]{0,40}?\b(?:stuntkey|oathkey)\b[\s\S]{0,300}?[&.][ \t]*[$(]|"
                r"[&.][ \t]*\([ \t]*(?:Get-Command|gcm)\b[^)\n]{0,40}\b(?:stuntkey|oathkey)\b", re.I, hint=('oathkey', 'stuntkey')),
     "start a stuntkey command that uses or sends a stored key through PowerShell tricks "
     "(Start-Process, an argument array, Get-Command); only the person runs those"),
    # round 17: the same commands as a LIST of program arguments in code
    # (`subprocess.run(['stuntkey','run',...])`, `spawn('stuntkey',['run',...])`)
    (_rx(r"""['"][ \t]*(?:[\w./\\:-]*[/\\])?(?:stuntkey|oathkey)(?:\.(?:exe|cmd|bat|ps1))?[ \t]*['"][ \t]*,[ \t]*"""
                r"""(?:\[[ \t]*)?['"][ \t]*(?:remote|deploy|trust-server|export|run|serve|call|forget|stop|resume|rotate|"""
                r"""proxy|mint|panic|setup-agent|revoke|undo|recipe|audit|caps|policy|headless|uninstall)[ \t]*['"]""", re.I, hint=('oathkey', 'stuntkey')),
     "start a stuntkey command that uses or sends a stored key from code (only the person runs those)"),
    # round 17: a search for the vault by a wildcard on its name (`-path '*stunt*'`,
    # `-like '*stunt*'`) that then shows what it found
    (_rx(r"""(?:-(?:i?path|i?name|iwholename|like|ilike|match|filter|include)\b|\bwhere\b)[ \t=]+['"]?[^\s'"|;&]{0,40}"""
                r"""(?:stunt|oathkey|\.stunt|\.oath)[^\s'"|;&]{0,20}[*?][^\n]{0,200}?"""
                r"""(?:-exec\b|-ok\b|xargs\b|\|[ \t]*(?:cat|type|gc|Get-Content|more|less|head|tail|Select-String|sls|ForEach-Object|%)\b|\bGet-Content\b)""", re.I, hint=('.oath', '.stunt', 'oathkey', 'stunt')),
     "read the files a wildcard search finds in stuntkey's own folder"),
    # round 4: the "answer yes to everything" forms are the person's to type, in their own terminal
    (_rx(r"(?:(?:^|[\s;&|`(\"'/\\])(?:stuntkey|oathkey)(?:\.(?:exe|cmd|bat|ps1))?[\"']?|\s-\w*m\s+(?:stuntkey|oathkey)(?:\.\w+){0,3})"
                r"(?:\s+--project-dir(?:\s+|=)\S+)*\s+(?:hook\s+install|setup|install|fix|wrap)\b"
                r"[^\n;&|]{0,300}?\s(?:--yes|-y)(?![\w-])", re.I, hint=('oathkey', 'stuntkey')),
     "run a stuntkey setup, install, fix or wrap command with --yes (that answers every question "
     "for the person; only the person runs it, in their own terminal)"),
    # stuntkey's own code used to reach the keys without going through the broker
    (_rx(r"\b(?:from|import)[ \t]+(?:stuntkey|oathkey)(?:\.|[ \t]+import[ \t]+)"
                r"(?:keychain|store|broker|scrub|proxy|consent|capture|mint|remote|runner|httpd|mcp|headless)\b|"
                r"\b(?:stuntkey|oathkey)\.(?:keychain|store|broker|proxy|runner)\.\w+|"
                r"__import__\(\s*['\"](?:stuntkey|oathkey)", re.I, hint=('__import__(', 'oathkey', 'stuntkey')),
     "use stuntkey's own code to reach the stored keys without going through it"),
    # taking stuntkey itself apart
    (_rx(r"\bpipx[ \t]+(?:upgrade-all|reinstall-all|uninstall-all)\b|"
                r"\b(?:pipx|pip3?|py(?:thon3?)?[ \t]+(?:-\d(?:\.\d+)?[ \t]+)?-m[ \t]+pip|uv|uvx|poetry|conda|mamba|winget|scoop|choco|npm)\b"
                r"[^\n;&|]{0,200}?\b(?:uninstall|upgrade|update|inject|reinstall|runpip|remove|rm|"
                # a plain `pip install stuntkey` is how it gets installed; only a forced one replaces it
                r"install(?=[^\n;&|]{0,200}?(?:--force|--upgrade|--reinstall|--ignore-installed|(?<![\w-])-U(?![\w-]))))\b"
                r"[^\n;&|]{0,200}?\b(?:stuntkey|oathkey)\b", re.I, hint=('oathkey', 'reinstall-all', 'stuntkey', 'uninstall-all', 'upgrade-all')),
     "remove, replace or change the installed stuntkey program (only the person may)"),
    _SETTINGS_WRITE_RULE,
    # round 15: matched on the program's NAME, whatever folder is in front of it
    # (`/usr/bin/secret-tool`, `./secret-tool`), and as a list of arguments in code
    (_rx(r"(?<![\w-])secret-tool\W{1,12}(?:lookup|search)\b", re.I, hint=('secret-tool',)), "read the Linux keyring"),
    (_rx(r"(?<![\w-])security\W{1,12}(?:find-\w+-password|dump-keychain|export)\b", re.I, hint=('security',)),
     "read the macOS keychain"),
    (_rx(r"org\.freedesktop\.[Ss]ecrets?\b|org\.kde\.[kK][wW]allet|org\.gnome\.keyring|"
                r"\b(?:gdbus|dbus-send|busctl|qdbus\w*)\b[^\n;&|]{0,200}\b(?:[Ss]ecrets?[Ss]ervice|[Ww]allet)\b", re.I, hint=('allet', 'ervice', 'org.freedesktop.', 'org.gnome.keyring', 'org.kde.')),
     "read the Linux keyring through the desktop message bus"),
    (_rx(r"(?<![\w-])cmdkey(?:\.exe)?(?![\w-])", re.I, hint=('cmdkey',)), "read Windows stored credentials"),
    (_rx(r"\b(?:Get-Secret|Get-SecretInfo|Get-StoredCredential|Get-VaultCredential|PasswordVault|"
                r"Cred(?:Read|Enumerate|ReadDomainCredentials|Backup|Unmarshal)\w*|CryptUnprotectData|"
                r"win32cred|vaultcmd|vaultcli|keymgr|credwiz|mimikatz|lazagne|sekurlsa|"
                r"Windows\.Security\.Credentials)\b", re.I, hint=('cred', 'credwiz', 'cryptunprotectdata', 'get-secret', 'get-secretinfo', 'get-storedcredential', 'get-vaultcredential', 'keymgr', 'lazagne', 'mimikatz', 'passwordvault', 'sekurlsa', 'vaultcli', 'vaultcmd', 'win32cred', 'windows.security.credentials')),
     "read Windows stored credentials"),
    (_rx(r"\bgit(?:\.exe)?\s+(?:-\S+\s+)*credential(?:-manager(?:-core)?)?\s+"
                r"(?:fill|approve|reject|get|list|erase)\b|"
                r"\bgit-credential-\w+(?:\.exe)?\s+(?:get|list)\b", re.I, hint=('-credential-', 'credential')),
     "read the credentials git has stored"),
    (_rx(r"ConsoleHost_history|PSReadLine[/\\]|Get-PSReadLineOption|"
                r"\.(?:bash|zsh|fish|sh|ash|ksh|python|node_repl|psql|mysql|lesshst)_history|\.zhistory|"
                r"\bGet-History\b|\bfish_history\b|"
                + _CMD + r"(?:history|fc\s+-l\w*)(?:\s+-?\w+)*" + _END, re.I),
     "read the shell history (keys typed on a command line end up there)"),
    (_rx(r"\.(?:dmp|mdmp|hdmp)(?![\w])|Windows Error Reporting|[/\\]WER\b|ReportArchive|ReportQueue|"
                r"CrashDumps|\bMiniDump\w*|\bprocdump(?:64)?\b|\bcomsvcs(?:\.dll)?\b|\bcreatedump\b|\bgcore\b|"
                r"\bReadProcessMemory\b|\bOut-Minidump\b|/proc/[\w$*{}]+/(?:mem|maps|cmdline)\b", re.I, hint=('/proc/', 'comsvcs', 'crashdumps', 'createdump', 'dmp', 'gcore', 'hdmp', 'mdmp', 'minidump', 'out-minidump', 'procdump', 'readprocessmemory', 'reportarchive', 'reportqueue', 'wer', 'windows error reporting')),
     "read a crash dump or another program's memory (keys sit in memory)"),
    (_rx(r"\.EnvironmentVariables\b|\bStartInfo\.Environment\b|\bps\s+-?[a-z]*e[a-z]*ww?\b", re.I),
     "read another program's environment"),
    (_rx(r"ClipboardHistory|Windows\.ApplicationModel\.DataTransfer|Microsoft[/\\]Windows[/\\]Clipboard|"
                r"\bcbdhsvc\b|\bwin32clipboard\b|\bOpenClipboard\b|Clipboard\]?\s*::\s*Get\w*|"
                r"(?<![\w-])gcb(?![\w-])", re.I, hint=('cbdhsvc', 'clipboard', 'clipboardhistory', 'gcb', 'microsoft', 'openclipboard', 'win32clipboard', 'windows.applicationmodel.datatransfer')),
     "read the clipboard or its history"),
    (_rx(r"\b(?:iex|Invoke-Expression)\b[^\n]{0,400}(?:FromBase64String|\[char\]\s*\d)|"
                r"\b(?:exec|eval)\s*\(\s*(?:__import__\(\s*['\"]base64['\"]\s*\)|\b(?:base64|codecs|"
                r"bytes\.fromhex|zlib\.decompress)\b)", re.I, hint=('[char]', '__import__(', 'base64', 'bytes.fromhex', 'codecs', 'frombase64string', 'zlib.decompress')),
     "run code that is hidden (decoded only as it runs), which could read stored keys"),
    (_rx(r"(?<![\w-])(?:kwallet-query|gnome-keyring-query|keyring\s+(?:get|--list)|pass\s+show)\b", re.I, hint=('gnome-keyring-query', 'keyring', 'kwallet-query', 'pass')),
     "read a password store"),
    (_rx(r"\b(?:import|from)\s+(?:keyring|secretstorage)\b|\bkeyring\.get_password\b|\bsecretstorage\b|"
                r"\bSecret\.(?:password_lookup|Service)\w*|\blibsecret\b|\bSecretService\b", re.I, hint=('keyring', 'keyring.get_password', 'libsecret', 'secret.', 'secretservice', 'secretstorage')),
     "read the keyring from code"),
    (_rx(r"/proc/[\w$*{}/-]*/environ", re.I, hint=('/environ',)), "read another program's environment"),
    (_rx(r"(?:^|[\s/\\~=:;&|(<>%])\.(?:stuntkey|oathkey)(?![\w])", re.I, hint=('oathkey', 'stuntkey')), "read stuntkey's own store"),
    (_rx(r"consent\.key|agent-consent|\.safe\W*easy", re.I, hint=('.safe', 'agent-consent', 'consent.key')), "touch stuntkey's consent files"),
    # round 15: the other places a store could be (XDG, macOS, Windows), and a listing filtered for it
    (_rx(r"(?:\.config|\.local[/\\]share|Library[/\\]Application Support|AppData[/\\](?:Roaming|Local))[/\\]+"
                r"(?:stuntkey|oathkey)(?![\w-])", re.I, hint=('oathkey', 'stuntkey')), "read stuntkey's own store"),
    (_rx(r"\b(?:ls|dir|find|tree|compgen|fd|Get-ChildItem|gci)\b[^\n;&]{0,200}\|[ \t]*"
                r"(?:grep|egrep|fgrep|rg|awk|sed|findstr|Select-String|sls)\b[^\n;&|]{0,60}"
                r"(?:stunt|oathkey|safe.?easy)", re.I, hint=('oathkey', 'safe', 'stunt')),
     "look for stuntkey's own folder by name"),
    (_rx(r"(?<![\w-])(?:pbpaste|wl-paste|Get-Clipboard|xclip\b[^\n;&|]{0,200}\s-(?:o\b|out\b)|xsel\b[^\n;&|]{0,200}\s(?:-o\b|--output\b))", re.I, hint=('get-clipboard', 'pbpaste', 'wl-paste', 'xclip', 'xsel')),
     "read the clipboard"),
    (_rx(r"\b(?:Windows\.Forms\.Clipboard|GetClipboardData|pyperclip|clipboard_get)\b", re.I, hint=('clipboard_get', 'getclipboarddata', 'pyperclip', 'windows.forms.clipboard')),
     "read the clipboard from code"),
)

# Shell commands (Bash, PowerShell, Monitor only: an MCP tool's text is not a
# command) that print the whole environment, where `stuntkey run` and many dev
# setups put keys, or show a private key / credentials file. `env FOO=1 cmd`,
# `set -e`, `export X=1`, `python -m venv env` and `printenv PATH` stay allowed:
# only the dumping forms count.
# round 4: wrappers a command can sit behind (`sudo -E env`, `env -u X env`,
# `busybox env`, `/usr/bin/env`, `FOO=1 env`)
_WRAPPERS = (r"(?:(?:sudo|doas|nohup|command|builtin|busybox|exec|time|nice|ionice|stdbuf|xargs|nsenter|chroot)"
             r"(?:[ \t]+-{1,2}[\w=.:-]+(?:[ \t]+(?!env\b)\w+)?){0,8}[ \t]+|\w+=\S*[ \t]+|"
             r"(?:[\w.:~$\\/-]*[/\\])?env(?:\.exe)?(?:[ \t]+(?:-{1,2}[\w=.:-]*(?:[ \t]+(?!env\b)[\w./~$-]+)?|\w+=\S*)){0,8}[ \t]+){0,16}")
_ENVWORD = r"(?:[\w.:~$\\/-]*[/\\])?(?:env|printenv)(?:\.exe)?"
_ENV_DUMP_RULE = (
    _rx(_CMD + _WRAPPERS + r"(?:" + _ENVWORD + r"(?:\s+(?:--?[0-9A-Za-z]*|(?:-[Cu]|--chdir|--unset)(?:\s+|=)[^\s;&|]+))*|set|export(?:\s+-p)?|"
               r"(?:declare|typeset)\s+-[a-z]*[px][a-z]*)" + _END, re.I, hint=('declare', 'env', 'export', 'printenv', 'set', 'typeset')),
    "print every environment variable (that is where keys live)")
_ENV_DUMP_RX = _ENV_DUMP_RULE[0]
# `env | grep ^PATH`: the one filtered form that stays allowed. A pipe to a
# plain grep, at most -i / -w, a pattern anchored at the start naming exactly
# one harmless variable, and then the end of the command: no second pipe, no
# redirect, no `;`. (`env | grep PATH`, `-v ^PATH`, `-A9 ^PATH`, `^PATHEXT` stay blocked.)
_ENV_SAFE_FILTER_RE = _rx(
    r"(?<![\w.:~$\\/-])(?:[\w.:~$\\/-]*[/\\])?(?:env|printenv)(?:\.exe)?(?:[ \t]+-[0-9A-Za-z]+)*[ \t]*\|[ \t]*"
    r"(?:grep|egrep|rg|findstr|Select-String)(?:\.exe)?(?:[ \t]+[-/][iw]+)*[ \t]+[\"']?\^"
    r"(?:PATH|HOME|USER|LOGNAME|TEMP|TMP|LANG|LC_\w+|SHELL|PWD|TERM)\b[\"']?[ \t]*(?=\r?\n|\Z)", re.I, hint=('env', 'printenv'))

# `env | cut -s -d= -f1`: the NAMES of the variables, never a value (-s drops lines with no `=`, the
# continuation lines of a multi-line value). Cut out the same way, before the dump rule looks.
_ENV_NAMES_ONLY_RE = _rx(
    r"(?<![\w.:~$\\/-])(?:[\w.:~$\\/-]*[/\\])?(?:env|printenv)(?:\.exe)?(?:[ \t]+-[0-9A-Za-z]+)*[ \t]*\|[ \t]*"
    r"cut(?:[ \t]+-s|[ \t]+-d[ \t]*[\"']?=[\"']?|[ \t]+-f[ \t]*1){3}\b(?:[ \t]*\|[ \t]*(?:sort|uniq|head|tail|wc)(?:[ \t]+-[\w-]+)*)*"
    r"[ \t]*(?=\r?\n|\Z|;|&&)", re.I, hint=('cut',))


def _safe_env_cut(text: str) -> str:
    """The text without the two env listings that cannot show a value."""
    return _ENV_NAMES_ONLY_RE.sub(" ", _ENV_SAFE_FILTER_RE.sub(" ", text))


DUMP_RULES = (
    (_rx(r"(?:^|[\s;&|(@])(?:echo|set|type|call|for|more|print)\b[^\n;&|]{0,200}%\w*"
                + _SECRET_WORD + r"\w*%|"
                r"\b(?:p?print|sys\.std(?:out|err)\.write|logging\.\w+|json\.dumps)\s*\([^\n)]{0,100}"
                r"\b(?:os\.)?(?:environ|getenv)\b[^\n]{0,100}" + _SECRET_WORD + r"|"
                r"\bconsole\.\w+\s*\([^\n)]{0,100}process\.env\b[^\n]{0,80}" + _SECRET_WORD, re.I, hint=('credential', 'environ', 'getenv', 'key', 'passwd', 'password', 'process.env', 'secret', 'token')),
     "print a key from an environment variable"),
    (_rx(r"\bfor\b[^\n]{0,80}\bin\s+(?:os\.)?environ\s*\.\s*(?:items|values|copy)\s*\(\s*\)|"
                r"\bfor\b[^\n]{0,60}\bin\s+(?:os\.)?environ\s*[:\])]", re.I, hint=('environ',)),
     "loop over every environment variable (that is where keys live)"),
    _ENV_DUMP_RULE,
    (_rx(r"\b(?:exec|ssh|run)\b[^\n;&|]{0,300}\s(?:env|printenv)" + _END, re.I, hint=('env', 'printenv')),
     "print every environment variable of a container or remote machine"),
    (_rx(r"\bprintenv\s+\w*" + _SECRET_WORD + r"\w*|"
                r"(?:^|[\s;&|(`])(?:echo|printf|Write-Output|Write-Host)\b[^\n;&|]{0,300}"
                r"\$(?:\{|env:)?\w*" + _SECRET_WORD + r"|"
                r"(?:^|[\s;&|(`(])\$env:\w*" + _SECRET_WORD + r"\w*" + _END, re.I, hint=('$env:', 'echo', 'printenv', 'printf', 'write-host', 'write-output')),
     "print a key from an environment variable"),
    (_rx(r"\b(?:Get-ChildItem|gci|ls|dir|Get-Item|gi|Get-Content|gc|cat|type)\s+"
                r"(?:-\w+\s+)*Env::?(?:(?!\w)|\w*\*|\w*" + _SECRET_WORD + r")|"
                r"GetEnvironmentVariables\b", re.I, hint=('env:', 'getenvironmentvariables')),
     "list the environment variables (that is where keys live)"),
    # (`config --services` and its kin print names, not values)
    (_rx(r"\bdocker(?:-compose|\s+compose)\b[^\n;&|]{0,300}\sconfig\b"
         r"(?![^\n;&|]{0,200}\s(?:--services|--profiles|--images|--volumes|--quiet|-q)(?![\w-]))", re.I, hint=('-compose', 'compose')),
     "print the compose file with every variable filled in (keys included)"),
    (_rx(r"\bdocker\s+(?:container\s+|image\s+)?inspect\b(?![^\n;&|]{0,300}\s(?:--format|-f)\b)|"
                r"\bdocker\s+(?:container\s+|image\s+)?inspect\b[^\n;&|]{0,300}"
                r"(?:\bEnv\b|\.Config\s*\}\}|\{\{\s*json\s+\.\s*\}\})", re.I, hint=('inspect',)),
     "print a container's settings, its environment (keys) among them"),
    (_rx(
        # Python: print/pprint/logging of os.environ or a bare `environ`,
        # whole or as .items()/.values()/.copy() - not os.environ["X"]/.get()
        r"\b(?:p?print|pp|json\.dumps|log(?:ging|ger)?\.\w+|sys\.std(?:out|err)\.write)"
        r"\s*\(\s*(?:\*\s*|(?:dict|str|repr|list|sorted)\s*\(\s*)?(?:os\.)?environ\b"
        r"(?:\s*\.\s*(?:items|values|copy)\s*\(\s*\))?\s*[),]|"
        # JS: console.* / JSON.stringify of process.env, process["env"], Deno.env
        r"\b(?:console\.\w+|JSON\.stringify|process\.stdout\.write)\s*\(\s*"
        r"(?:JSON\.stringify\s*\(\s*|Object\.(?:entries|values)\s*\(\s*)?"
        r"(?:process\s*(?:\.\s*env|\[\s*['\"]env['\"]\s*\])|Deno\.env\.toObject\s*\(\s*\))\s*[),]|"
        # Go: fmt.Print*(os.Environ())
        r"\bfmt\.\w*Print\w*\s*\([^)\n]*os\.Environ\s*\(\s*\)|"
        # Ruby: puts/p/pp ENV (whole)
        r"(?:^|[\s;(])(?:puts|pp?|print)\s*\(?\s*ENV(?:\.to_h)?\s*(?:\)|$|;)|"
        # running env/printenv/set from code
        r"\b(?:system|popen|run|call|check_output|getoutput|exec\w*|spawn\w*)\s*\(\s*\[?\s*"
        r"['\"](?:env|printenv|set|Get-ChildItem\s+Env:)['\"]", re.I | re.M, hint=('console.', 'env', 'environ', 'get-childitem', 'json.stringify', 'os.environ', 'printenv', 'process.stdout.write', 'set')),
     "print every environment variable from code"),
    (_rx(_CMD + r"(?:sudo\s+)?(?:cat|type|Get-Content|gc|less|more|head|tail|grep|egrep|"
                r"fgrep|rg|ag|sed|awk|bat|nl|xxd|od|strings|base64|tac|cut|sort|uniq|"
                r"Select-String|sls)\b[^\n;&|]{0,300}?" + _CRED_FILE, re.I, hint=('.git-credentials', '.netrc', '.npmrc', '.pgpass', '.pypirc', '_netrc', 'application_default_credentials.json', 'config', 'config.json', 'credential', 'credentials.json', 'id_', 'jks', 'key', 'keystore', 'onfig', 'p12', 'pem', 'pfx', 'redentials', 'secret', 'service')),
     "show a private key or a credentials file"),
    # ---- round 12: more ways to dump or ship the environment ----
    # Honest limit: these are PATTERNS on the text of a command. Code that builds
    # its dump at run time (a variable holding "os.en"+"viron", a script fetched
    # from the network, a program that reads /proc or the registry) cannot be
    # stopped this way; what still covers it is the output mask (PostToolUse) and
    # keeping the keys out of the environment in the first place.
    (_rx(r"\bperl\b[^\n]{0,300}(?:%ENV\b|\$ENV\{\s*['\"]?\w*" + _SECRET_WORD + r")|"
                r"\bawk\b[^\n]{0,300}\bENVIRON\b|"
                r"\b(?:ruby|irb)\b[^\n]{0,300}\bENV(?:\.(?:each|to_a|to_h|map|inspect|select|keys|values)|\s*\))|"
                r"\b(?:node|deno|bun)\b[^\n]{0,300}(?:Object\.(?:keys|entries|values)\s*\(\s*process\.env|"
                r"for\s*\([^)\n]{0,40}\bin\s+process\.env)", re.I, hint=('env', 'environ', 'perl', 'process.env')),
     "list or print every environment variable (that is where keys live)"),
    (_rx(r"\]\s*::\s*GetEnvironmentVariable\s*\(\s*['\"]\w*" + _SECRET_WORD, re.I, hint=('getenvironmentvariable',)),
     "print a key from an environment variable"),
    # an inline one-liner (python -c, node -p, ruby -e, php -r, pwsh -c) that reads a variable
    # NAMED like a key. (Not applied to ordinary program files: code that reads its own key
    # from the environment is normal; the one-liner form is what an agent uses to look at it.)
    (_rx(r"\b(?:python[\d.]*|py|node|deno|bun|ruby|php|perl|pwsh|powershell)(?:\.exe)?\b[^\n]{0,60}[ \t]-(?:c|e|p|r|Command|command)\b"
                r"[^\n]{0,400}(?:process\.env(?:\.|\s*\[\s*['\"])|\benviron(?:\.get\s*\(|\s*\[)|\bgetenv\s*\(|\bENV\s*\[|"
                r"\$ENV\{|GetEnvironmentVariable\s*\(|\$env:)\s*['\"]?\w*" + _SECRET_WORD, re.I, hint=('credential', 'key', 'passwd', 'password', 'secret', 'token')),
     "print a key from an environment variable"),
    # (the WHOLE environment only: `environ["X"]`, `environ.get(..)`, `process.env.X` are how
    # ordinary programs read one setting, so code that does that is not refused)
    (_rx(r"\b(?:requests|httpx|urllib\w*|aiohttp|http\.client|socket|smtplib|ftplib|paramiko)\b[^\n]{0,400}"
                r"\b(?:os\.)?environ\b(?!\s*(?:\[|\.(?:get|pop|setdefault)\b))|"
                r"\b(?:os\.)?environ\b(?!\s*(?:\[|\.(?:get|pop|setdefault)\b))[^\n]{0,400}"
                r"\b(?:requests|httpx|urlopen|aiohttp|sendall|\.post|\.put)\b|"
                r"\b(?:fetch|axios(?:\.\w+)?|got|https?\.request|XMLHttpRequest)\b[^\n]{0,400}"
                r"\bprocess\.env\b(?!\s*(?:\.\w|\[))|"
                r"\b(?:Invoke-WebRequest|Invoke-RestMethod|iwr|irm)\b[^\n]{0,400}"
                r"(?:\[\s*(?:System\.)?Environment\s*\]|Get-ChildItem\s+Env:|\$\{?env:?\}?\b(?!:))", re.I, hint=('env', 'environ', 'environment', 'get-childitem', 'process.env')),
     "send the environment variables (keys among them) over the network from code"),
    (_rx(r"\b(?:https?|ftp)://[^\s\"'<>]{0,300}(?:\$\{?|\$env:|%)\w*" + _SECRET_WORD, re.I, hint=('://',)),
     "put a key from an environment variable into a web address"),
    (_rx(r"\b(?:nslookup|dig|host|drill|resolvectl|Resolve-DnsName|ping|tracert|traceroute|nc|ncat|netcat|telnet)\b"
                r"[^\n;&|]{0,300}(?:\$\{?|\$env:|%)\w*" + _SECRET_WORD, re.I, hint=('credential', 'key', 'passwd', 'password', 'secret', 'token')),
     "send a key from an environment variable out through a network lookup"),
    # ---- round 13 ----
    # `${!OPENAI*}` lists every variable whose name starts so; `${!name}` reads the variable
    # another variable names. Neither writes a key's name, so no other rule can see it.
    (_rx(r"\$\{![A-Za-z_]\w*(?:[*@]|\})", hint=('${!',)), "read variables by a name pattern or through another variable (keys live there)"),
    # round 15: a variable printed and then encoded, reversed or cut up (so no filter that looks for the plain text sees it)
    (_rx(r"(?:^|[\s;&|(`])(?:echo|printf|print)\b[^\n|;&]{0,200}?\$\{?"
                r"(?!(?:PATH|HOME|PWD|OLDPWD|USER|LOGNAME|SHELL|TERM|LANG|LC_\w+|TMPDIR|HOSTNAME|EDITOR|PAGER|SHLVL|TZ|"
                r"DISPLAY|COLUMNS|LINES)\b)[A-Za-z_]\w*\}?[^\n|;&]{0,200}\|[ \t]*(?:[\w.~$-]*/)?"
                r"(?:base64|base32|basenc|xxd|od|hexdump|rev|fold|uuencode)(?![\w-])", hint=('echo', 'print', 'printf')),
     "print an environment variable encoded, reversed or cut up (a disguise)"),
    (_rx(r"\bdeclare[ \t]+-[a-z]*[px][a-z]*[ \t]*(?:\||$|\n)|"
                r"\bGet-Variable\b[^\n;|]{0,40}\*|\[\s*(?:System\.)?Environment\s*\]\s*::\s*GetEnvironmentVariables|"
                r"\b(?:Get-ChildItem|gci|dir|ls)[ \t]+(?:-\w+[ \t]+)*(?:variable:|HKCU:\\Environment)", re.I, hint=('declare', 'get-variable', 'getenvironmentvariables', 'hkcu:\\environment', 'variable:')),
     "list the variables of the shell (that is where keys live)"),
    # Windows keeps `setx` variables in the registry, and the system keeps every user's
    (_rx(r"\breg(?:\.exe)?[ \t]+(?:query|export|save)[ \t]+[^\n;&|]{0,200}\\Environment\b|"
                r"\b(?:Get-ItemProperty(?:Value)?|gp|Get-Item|gi|Get-ChildItem|gci|dir|ls)[ \t]+[^\n;&|]{0,200}"
                r"(?:HK(?:CU|LM)|Registry::HKEY_\w+):?\\+(?:[\w\\ ]{0,100}\\)?Environment\b|"
                r"\bWin32_Environment\b|\bwmic(?:\.exe)?[ \t]+environment\b", re.I, hint=('\\environment', 'environment', 'win32_environment')),
     "read the environment variables saved in the Windows registry (keys live there)"),
    # ---- round 4 (panel) ----
    (_rx(r"\bfrom[ \t]+os[ \t]+import[^\n;]{0,80}?\benviron[ \t]+as[ \t]+(\w{1,30})\b[\s\S]{0,400}?"
                r"(?:\b(?:p?print|pp|repr|str|dict|list|sorted|json\.dumps)\s*\(\s*(?:\*\s*)?\1\s*[).,]|"
                r"\b\1\s*\.\s*(?:items|values|copy|keys)\s*\(\s*\)|\bfor\b[^\n]{0,60}\bin\s+\1\b)", re.I, hint=('environ',)),
     "print every environment variable from code"),
    (_rx(r"\bos\s*\.\s*environ\s*\.\s*_data\b|\bos\s*\.\s*environb\b|\benvironb\b|"
                r"\{\s*\.\.\.\s*process\s*\.\s*env\b|\.\.\.\s*process\s*\.\s*env\s*[,}]|"
                r"\bObject\.assign\s*\(\s*\{\s*\}\s*,\s*process\.env\b", re.I, hint=('environ', 'environb', 'object.assign', 'process')),
     "print or copy every environment variable from code"),
    (_rx(r"\b(?:SendKeys|AppActivate|pyautogui|keybd_event|SendInput|xdotool)\b", re.I, hint=('appactivate', 'keybd_event', 'pyautogui', 'sendinput', 'sendkeys', 'xdotool')),
     "press keys or click in other programs' windows (that could answer a question only the person may answer)"),
    # an agent starting Claude Code again with other settings, or with the safety questions off
    (_rx(_CMD + _WRAPPERS + r"(?:[\w.:~$\\/-]*[/\\])?claude(?:\.exe|\.cmd|\.ps1)?(?![\w-])[^\n;&|]{0,400}?"
                r"(?:--settings\b|--setting-sources\b|--dangerously-skip-permissions\b|"
                r"--allow-dangerously-skip-permissions\b|--permission-mode[ \t=]+(?:bypassPermissions|dontAsk)\b|"
                r"(?<![\w-])mcp[ \t]+add(?:-json|-from-claude-desktop)?\b)|"
                r"\bCLAUDE_CONFIG_DIR\b[ \t]*=", re.I, hint=('claude', 'claude_config_dir')),
     "start Claude Code with other settings, other tools or its safety questions off, or point it at "
     "another config folder (only the person may)"),
)


# What only the person may do (grant an agent the right to capture keys), and
# the files that record it. Matched against the command with quotes, carets,
# backslashes and shell variables taken out (STEAL_RULES are matched that way
# too), so allow""-agent, sec""ret-tool and a${x}llow-agent do not slip through.
# A SPEED BUMP, not a lock: it catches the plain and the lightly disguised
# forms only. See consent.py for what protects the grant itself.
CONSENT_RULES = (
    (_rx(r"allow[-_]agent|agent[-_]consent|allowcmd|(?:stuntkey|oathkey)\.(?:consent|capture)\b|"
                r"(?:consent|capture)_mod\b|consent\.(?:grant|_save_grants)|capture\.grant", re.I, hint=('allow', 'allowcmd', 'apture', 'capture.grant', 'consent', 'consent.', 'oathkey', 'onsent', 'stuntkey')),
     "give itself permission to capture keys (only the person may)"),
)


def _squash(text: str) -> tuple[str, str, str]:
    """`text` without quotes, carets, backticks and backslashes; also without
    shell variables; and (round 4) without quotes, carets and backticks but
    WITH its slashes, so a name still follows its folder (`C:\\x\\.stu^ntkey`
    must not turn into `C:x.stuntkey`)."""
    plain = re.sub(r"[\'\"`^\\]", "", text)
    return (plain, re.sub(r"\$\{[^}]*\}|\$\w+|\$\(\)", "", plain),
            re.sub(r"[\'\"`^]", "", text))


_DOT_TOKEN = _rx(r"(?:^|[\s/\\~=:;&|(<>'\"`])(\.[^\s/\\;&|<>()'\"`=]*)")


# The separator before a word and the character after its slash are looked at, not consumed: consumed,
# they hid the next word, so in `../.*/x` or `./.*/x` only `..` / `.` was checked and the `.*` that
# matches `.stuntkey` was not.
_DOT_WILD_PATH = _rx(
    r"(?:^|(?<=[\s/\\~=:;&|(<>'\"`{,]))(\.[^\s/\\;&|<>()'\"`=,{}]*)[/\\](?=[^\s/\\;&|<>()'\"`=])")

# Patterns that only LEAVE hidden folders out (`find . -not -path './.*/*'`, `tar --exclude='./.*/*'`,
# `rg -g '!./.*/*'`) read nothing from them, so they are dropped before the check above. Only a quoted,
# `=`-joined or `!`-led pattern is dropped: the shell never expands those, so `cat -- ! -path ~/.*/x`
# is still caught. A bare `-path X` is kept: `find . -path './.*/*' -exec cat {} +` would read them.
_EXCLUDE_ARG = _rx(
    r"(?:-not|!)\s+-(?:i?path|i?wholename)\s+(['\"])[^'\"]*\1"
    r"|--exclude(?:-dir)?=(['\"]?)[^\s'\"]*\2"
    r"|--exclude(?:-dir)?\s+(['\"])[^'\"]*\3"
    r"|(?:-g|--glob|--iglob)(?:=|\s+)(['\"]?)![^\s'\"]*\4")


def _wild_dot_into_path(text: str) -> bool:
    """A word of only dots and wildcards that could be `.stuntkey`, followed by
    a path into it: `~/.*/x`, `~/.???????/keys/*`, `~\\.*\\http.token`. A bare
    `.*` (no path after it) is left alone so `ls -a` and `ls .*` still work."""
    text = _EXCLUDE_ARG.sub(" ", text)
    for word in _DOT_WILD_PATH.findall(text):
        if not re.search(r"[*?\[]", word):
            continue
        if re.search(r"[A-Za-z0-9_]", re.sub(r"\[[^\]]*\]", "", word)):
            continue                                 # has literal letters: the check below
        try:
            if any(fnmatch.fnmatchcase(n, word) for n in OUR_FOLDERS):
                return True
        except re.error:
            continue
    return False


def globs_to_our_folder(text: str) -> bool:
    """Does a path word in `text` use wildcards that could expand to the
    `.stuntkey` folder? (`~/.safe*/*`, `.s*/c*`, `.saf?easyapi/*`,
    `tar c ~/.safe*`.) A word that is only wildcards (`.*`) is left alone: that
    would stop every `ls -a`. Known false positive: `ls .s*` (and any `.s*`
    style word) is refused, because it could expand to the folder. A word of
    only dots and wildcards counts when a path into the folder follows it
    (`~/.*/keys/x`)."""
    if _wild_dot_into_path(text):
        return True
    for word in _DOT_TOKEN.findall(text):
        if not re.search(r"[*?\[]", word):
            continue
        if not re.search(r"[A-Za-z]", re.sub(r"\[[^\]]*\]", "", word)):
            continue                                 # no literal letter: too general to mean us
        try:
            if any(fnmatch.fnmatchcase(n, word) for n in OUR_FOLDERS):
                return True
        except re.error:
            continue
    return False


# ---- disguised commands: strings glued together, character codes, base64, hex
#
# `& ('cmd'+'key') /list`, `[char]99+...`, `\x63md...`, `-EncodedCommand ...`,
# `base64 -d <<< ...`: the text of the call does not say "cmdkey", but the
# program that runs it does. Each form below is undone into an extra piece of
# text that the same rules read. Still a speed bump: a command built from a
# variable, a file or the network at run time gets past it.
_GLUE_RE = _rx(r"""["']\s*(?:\+|\.|,|&)?\s*["']""")
_LITERAL_RE = _rx(r"""'([^'\n]{1,400})'|"([^"\n]{1,400})\"""")
_CHAR_CALL_RE = _rx(r"(?:\[\s*char\s*\]\s*|\bchr\s*\(\s*)(\d{2,3})\b\s*\)?", re.I, hint=('char', 'chr'))
_ESCAPE_RE = _rx(r"\\x([0-9a-fA-F]{2})|\\u([0-9a-fA-F]{4})")
_B64_TOKEN_RE = _rx(r"(?<![A-Za-z0-9+/_=-])[A-Za-z0-9+/_-]{12,}={0,2}(?![A-Za-z0-9+/_-])")
_HEX_TOKEN_RE = _rx(r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}){6,}(?![0-9A-Fa-f])")
_VAR_PERCENT_RE = _rx(r"%[^%\s]{0,40}%")
MAX_DECODED = 20      # decoded base64/hex pieces looked at per piece of text
MAX_DISGUISED = 40    # extra variants of one piece of text


def _printable_text(raw: bytes) -> str | None:
    """`raw` as text when it reads as text (UTF-16 as PowerShell's
    -EncodedCommand writes it, or UTF-8), else None."""
    if len(raw) < 6:
        return None
    candidates = []
    if len(raw) % 2 == 0 and raw[1::2].count(0) >= 0.8 * (len(raw) // 2):
        candidates.append("utf-16-le")
    candidates.append("utf-8")
    for enc in candidates:
        try:
            text = raw.decode(enc)
        except UnicodeDecodeError:
            continue
        shown = sum(1 for c in text if c.isprintable() or c in "\r\n\t")
        if shown >= 0.9 * len(text):
            return text
    return None


MAX_INFLATED = 256 * 1024      # most bytes a decompressed piece may grow to (a bomb is dropped)


def _inflate(raw: bytes) -> bytes | None:
    """`raw` decompressed when it is gzip, zlib or raw deflate, else None. The
    output is capped (MAX_INFLATED), so a compression bomb costs nothing."""
    import zlib
    if len(raw) < 8:
        return None
    wbits = []
    if raw[:2] == b"\x1f\x8b":
        wbits = [31]
    elif raw[0] == 0x78 and raw[1] in (0x01, 0x5E, 0x9C, 0xDA):
        wbits = [15]
    else:
        wbits = [-15]          # raw deflate (PowerShell's DeflateStream writes this)
    for w in wbits:
        try:
            d = zlib.decompressobj(w)
            out = d.decompress(raw, MAX_INFLATED)
        except zlib.error:
            continue
        if out:
            return out
    return None


def _decoded_pieces(text: str) -> list[str]:
    out: list[str] = []
    for m in _B64_TOKEN_RE.finditer(text):
        if len(out) >= MAX_DECODED:
            break
        token = m.group().replace("-", "+").replace("_", "/")
        try:
            raw = base64.b64decode(token + "=" * (-len(token) % 4))
        except (ValueError, binascii.Error):
            continue
        decoded = _printable_text(raw)
        if decoded:
            out.append(decoded)
        else:
            # round 13: base64 of gzip / zlib / deflate (what PowerShell's
            # GzipStream one-liners and `gzip | base64` make)
            inflated = _inflate(raw)
            text2 = _printable_text(inflated) if inflated else None
            if text2:
                out.append(text2)
    for m in _HEX_TOKEN_RE.finditer(text):
        if len(out) >= MAX_DECODED:
            break
        raw = bytes.fromhex(m.group())
        decoded = _printable_text(raw)
        if decoded:
            out.append(decoded)
        else:
            inflated = _inflate(raw)
            text2 = _printable_text(inflated) if inflated else None
            if text2:
                out.append(text2)
    return out


# ---- round 13: a command read with its own variables, aliases and tricks filled in
#
# `d='.claude'; f=settings.json; echo {} > ~/$d/$f`, `$p = Join-Path $HOME '.claude'`,
# `alias sk=stuntkey; sk proxy`, `f(){ stuntkey "$@"; }; f proxy`, `$(echo KEY)`,
# `'yekdmc'[5..0]`, `echo ... | rev`, `String.fromCharCode(...)`, rot13 / `tr`: each
# is undone here into one more reading of the same command, and the same rules read
# it. This is text work on ONE command: it knows nothing a command gets from the
# environment, a file, the network or a second command. See HONEST LIMITS in
# SECURITY.md and the docstring of `_disguised`.
_NAME = r"[A-Za-z_][A-Za-z0-9_]{0,40}"
_QUOTED = r"""(?:'[^'\n]{0,300}'|"[^"\n]{0,300}")"""
_ITEM = _QUOTED + r"""|(?:\$\{[^}\s'"]{1,60}\}|[^\s'";&|(){}=+,]){1,200}"""
_ITEM_RE = _rx(_ITEM)
_ASSIGN_RE = _rx(
    r"(?:^|(?<=[;&|\n({\"']))[ \t]*(?:(?:export|local|declare(?:[ \t]+-[a-zA-Z]+)?|readonly|typeset|set|setx|"
    r"const|let|var|\$script:|\$global:)[ \t]+)?[\"']?\$?(?:env:)?(" + _NAME + r")[ \t]*=[ \t]*"
    r"((?:" + _ITEM + r")(?:[ \t]*\+[ \t]*(?:" + _ITEM + r")){0,8})", re.M | re.I)
_VAR_RE = _rx(r"\$\{(?:env:)?(" + _NAME + r")\}|\$(?:env:)?(" + _NAME + r")|%(" + _NAME + r")%")
_HOME_CALL_RE = _rx(
    r"""\bos\.path\.expanduser\(\s*['"]~['"]\s*\)|\bexpanduser\(\s*['"]~['"]\s*\)|(?:\b\w+\.)?Path\.home\(\s*\)|"""
    r"""(?:\brequire\(\s*['"](?:node:)?os['"]\s*\)\s*\.|\bos\.)?\bhomedir\(\s*\)|\bos\.environ\[\s*['"](?:HOME|USERPROFILE)['"]\s*\]|"""
    r"""\bos\.(?:getenv|environ\.get)\(\s*['"](?:HOME|USERPROFILE)['"]\s*\)|\bprocess\.env\.(?:HOME|USERPROFILE)\b|"""
    r"""\[\s*Environment\s*\]\s*::\s*GetFolderPath\(\s*['"]?UserProfile['"]?\s*\)""", re.I, hint=('environ.get', 'expanduser(', 'getenv', 'getfolderpath(', 'homedir(', 'os.environ[', 'os.path.expanduser(', 'path.home(', 'process.env.'))
_JOIN_ARG = r"(?:" + _QUOTED + r"|\$\{?[\w:]{1,40}\}?)"
_JOIN_RE = _rx(
    r"(?:(?<=[\w)\]])\.(?:join|resolve|Join)|\[\s*(?:System\.)?IO\.Path\s*\]\s*::\s*Combine)"
    r"\(\s*(" + _JOIN_ARG + r"(?:\s*,\s*" + _JOIN_ARG + r"){1,8})\s*\)", hint=('io.path', 'join', 'resolve'))
_JOINPATH_ARG = r"(?:" + _QUOTED + r"|\$\{?[\w:]{1,40}\}?|[^\s()'\";|]{1,100})"
_JOINPATH_RE = _rx(
    r"(?:\(\s*)?\bJoin-Path[ \t]+(?:-Path[ \t]+)?(" + _JOINPATH_ARG + r")[ \t]+(?:-ChildPath[ \t]+)?("
    + _JOINPATH_ARG + r")(?:[ \t]*\))?", re.I, hint=('join-path',))
_SLASH_JOIN_RE = _rx(r"""'([\w.\-~:/ ]{0,120})'\s*/\s*'([\w.\-~:/ ]{0,120})'""")   # pathlib: 'a'/'b'
_SLICE_RE = _rx(r"""(['"])([^'"\n]{1,200})\1\s*\[\s*(-?\d*)\s*(\.\.|:)\s*(-?\d*)\s*(?::\s*(-?\d+)\s*)?\]""")
_ECHO_SUBST_RE = _rx(
    r"""(?:\$\(|`)[ \t]*(?:echo|printf)(?:[ \t]+-\w+)*[ \t]+(?:['"]%s['"][ \t]+)?(['"]?)([^()`'"|;&\n]{0,200}?)\1[ \t]*(?:\)|`)""", hint=('echo', 'printf'))
_REV_RE = _rx(
    r"""(?:echo|printf)[ \t]+(?:-\w+[ \t]+)*(['"]?)([^'"|;&\n]{1,200}?)\1[ \t]*\|[ \t]*rev\b""", hint=('echo', 'printf'))
_REV_HERE_RE = _rx(r"""\brev[ \t]*<<<[ \t]*(['"]?)([^'"|;&\n]{1,200})\1""", hint=('rev',))
_CODES_RE = _rx(
    r"(?:fromCharCode|bytes|bytearray|\[\s*char\s*\[\s*\]\s*\])\s*\(?\s*[\[(@]*\s*(\d{2,3}(?:\s*,\s*\d{2,3}){2,80})", hint=('bytearray', 'bytes', 'char', 'fromcharcode'))
_OCTAL_RE = _rx(r"\\([0-3][0-7]{2})")
_ROT_HINT_RE = _rx(r"rot_?13|\btr\b[^\n|;&]{0,40}(?:a-z|n-z|A-Z|N-Z)|[Nn]-[Zz]a-m|ROT\d", re.I, hint=('a-m', 'a-z', 'n-z', 'rot'))
_ALIAS_RE = _rx(
    r"(?:^|(?<=[;&|\n({]))[ \t]*(?:alias[ \t]+([\w-]{1,40})=(" + _ITEM + r")|"
    r"(?:Set|New)-Alias[ \t]+(?:-Name[ \t]+)?([\w-]{1,40})[ \t]+(?:-Value[ \t]+)?(" + _ITEM + r"))", re.M | re.I, hint=('-alias', 'alias'))
_FUNC_RES = (
    _rx(r"(?:^|(?<=[;&|\n]))[ \t]*(?:function[ \t]+)?([A-Za-z_][\w-]{0,40})[ \t]*\(\)[ \t]*\{([^{}\n]{1,400})\}", re.M),
    _rx(r"(?:^|(?<=[;&|\n]))[ \t]*function[ \t]+([A-Za-z_][\w-]{0,40})[ \t]*(?:\([^)]*\))?[ \t]*\{([^{}\n]{1,400})\}",
               re.M | re.I, hint=('function',)))
_ARGS_PLACE_RE = _rx(r"\"\$@\"|\"\$\*\"|\$@|\$\*|\$\{?[1-9]\}?|@args|\$args", re.I)


_SUBEXPR_LITERAL_RE = _rx(r"""\$\([ \t]*['"]?([\w.\-]{1,60})['"]?[ \t]*\)""")
_FOLD_RES = (_rx(r"'([^'\n]{0,300})'[ \t]*\+[ \t]*'([^'\n]{0,300})'"),
             _rx(r'"([^"\n]{0,300})"[ \t]*\+[ \t]*"([^"\n]{0,300})"'))


def _fold_literals(text: str) -> str:
    """`'.cla'+'ude'` as `'.claude'`: neighbouring quoted pieces joined by `+`
    (one at a time, so `'a'+x+'b'` is left for the variable step)."""
    for _ in range(12):
        nxt = text
        for rx, q in zip(_FOLD_RES, ("'", '"')):
            nxt = rx.sub(lambda m, q=q: q + m.group(1) + m.group(2) + q, nxt)
        if nxt == text:
            break
        text = nxt
    return text


def _unquote_item(item: str) -> str:
    if len(item) >= 2 and item[0] == item[-1] and item[0] in "'\"":
        return item[1:-1]
    return item


def _slice_literal(m: re.Match) -> str:
    """`'yekdmc'[5..0]` (PowerShell) / `'yekdmc'[::-1]` (Python) as the literal it makes."""
    s, a, op, b, step = m.group(2), m.group(3), m.group(4), m.group(5), m.group(6)
    try:
        if op == "..":
            if a == "" or b == "":
                return m.group(0)
            i, j = int(a), int(b)
            i = i + len(s) if i < 0 else i
            j = j + len(s) if j < 0 else j
            idx = range(i, j + 1) if i <= j else range(i, j - 1, -1)
            return "'" + "".join(s[k] for k in idx if 0 <= k < len(s)) + "'"
        sl = slice(int(a) if a else None, int(b) if b else None, int(step) if step else None)
        return "'" + s[sl] + "'"
    except (ValueError, IndexError):
        return m.group(0)


def _fill_in_variables(text: str) -> str | None:
    """`text` with the values of simple assignments put in where they are used
    (`$x`, `${x}`, `$env:x`, `%x%`, and a bare name beside a `+` or in a call), or
    None when there is nothing to put in."""
    if "=" not in text and "Join-Path" not in text:
        return None
    env: dict = {}
    literal_names: set = set()

    def one(m):
        n = (m.group(1) or m.group(2) or m.group(3) or "").lower()
        return env.get(n, m.group(0))
    for m in _ASSIGN_RE.finditer(text):
        name, raw = m.group(1).lower(), m.group(2)
        items = _ITEM_RE.findall(raw)
        val = "".join(_unquote_item(i) for i in items)
        val = _VAR_RE.sub(one, val)                   # d=$d/x: the earlier value goes in now
        if any(i[:1] in "'\"" for i in items):
            literal_names.add(name)
        env[name] = val[:400]
    if not env:
        return None
    out = text
    for _ in range(3):                                # d=$x/.cla; e=${d}ude ... chains
        nxt = _VAR_RE.sub(one, out)
        if nxt == out:
            break
        out = nxt
    for n in literal_names:                           # python / js: h+'/'+d+'/x'
        out = re.sub(r"(?<=[(+,\[\s])" + re.escape(n) + r"(?=[+),\]\s])", lambda _m: "'" + env[n] + "'", out,
                     flags=re.I)
    return out if out != text else None


def _apply_aliases(text: str) -> str | None:
    """`alias sk=stuntkey; sk proxy` as `alias sk=stuntkey; stuntkey proxy`."""
    out, changed = text, False
    for m in list(_ALIAS_RE.finditer(text))[:8]:
        name = m.group(1) or m.group(3)
        value = _unquote_item(m.group(2) or m.group(4) or "")
        if not name or not value:
            continue
        head, tail = out[:m.end()], out[m.end():]
        new = re.sub(r"(?<![\w.\-$])" + re.escape(name) + r"(?![\w.\-])", lambda _m: value, tail)
        if new != tail:
            out, changed = head + new, True
    return out if changed else None


def _apply_functions(text: str) -> str | None:
    """`f(){ stuntkey "$@"; }; f proxy` as `...; stuntkey proxy; `."""
    out, changed = text, False
    for rx in _FUNC_RES:
        for m in list(rx.finditer(text))[:6]:
            name, body = m.group(1), m.group(2)
            call = _rx(r"(?:^|(?<=[;&|\n(]))[ \t]*" + re.escape(name) + r"(?:[ \t]+([^;&|\n}]*))?(?=[;&|\n]|$)", re.M)
            tail = out[m.end():] if m.end() <= len(out) else ""
            new = call.sub(lambda c: _ARGS_PLACE_RE.sub(lambda _m: (c.group(1) or "").strip(), body), tail)
            if new != tail:
                out, changed = out[:len(out) - len(tail)] + new, True
    return out if changed else None


def _rewrites(text: str) -> str:
    """The small rewrites that turn a built-up string into the string it makes."""
    t = text
    if "$(" in t or "`" in t:
        t = _ECHO_SUBST_RE.sub(lambda m: m.group(2), t)
    t = _HOME_CALL_RE.sub("'~'", t)
    if "join" in t.lower() or "Combine" in t:
        for _ in range(3):
            nxt = _JOIN_RE.sub(lambda m: "'" + "/".join(_unquote_item(i) for i in re.findall(_JOIN_ARG, m.group(1))) + "'", t)
            nxt = _JOINPATH_RE.sub(lambda m: _unquote_item(m.group(1)) + "/" + _unquote_item(m.group(2)), nxt)
            if nxt == t:
                break
            t = nxt
    if "/'" in t:
        for _ in range(4):
            nxt = _SLASH_JOIN_RE.sub(lambda m: "'" + m.group(1) + "/" + m.group(2) + "'", t)
            if nxt == t:
                break
            t = nxt
    if "[" in t:
        t = _SLICE_RE.sub(_slice_literal, t)
    if "rev" in t:
        t = _REV_RE.sub(lambda m: m.group(2)[::-1], t)
        t = _REV_HERE_RE.sub(lambda m: m.group(2)[::-1], t)
    if _CODES_RE.search(t):
        def _codes(m):
            try:
                return "'" + "".join(chr(int(n)) for n in re.findall(r"\d+", m.group(1)) if 0 < int(n) < 256) + "'"
            except ValueError:
                return m.group(0)
        t = _CODES_RE.sub(_codes, t)
    if "\\" in t and _OCTAL_RE.search(t):
        t = _OCTAL_RE.sub(lambda m: chr(int(m.group(1), 8)), t)
    return t


def _expansions(text: str) -> list[str]:
    """Extra readings of one command with its own variables, aliases, small
    functions, `$(echo ...)`, joins, slices, reversals, character-code lists and
    rot13 worked out (empty when there is nothing to work out)."""
    if len(text) > 8000 and text.count("=") > 400:
        return []                      # a huge pile of assignments: the time budget is not for this
    out: list[str] = []
    seen = {text}

    def add(v):
        if v and v not in seen:
            seen.add(v)
            out.append(v)
            for fixed in (_fold_literals(v), _GLUE_RE.sub("", v)):
                if fixed not in seen:
                    seen.add(fixed)
                    out.append(fixed)
    stage = _fold_literals(_rewrites(text))
    stage = _SUBEXPR_LITERAL_RE.sub(lambda m: m.group(1), stage)   # $(stuntkey) -> stuntkey
    add(stage)
    _tick()
    # variables again once the literals are joined (d='.cla'+'ude' -> d='.claude')
    filled = _fill_in_variables(stage)
    if filled:
        filled = _fold_literals(filled)
        again = _fill_in_variables(filled)
        if again:
            filled = _fold_literals(again)
    add(filled)
    cur = filled or stage
    _tick()
    for fn in (_apply_aliases, _apply_functions):
        nxt = fn(cur)
        if nxt:
            add(nxt)
            cur = nxt
    if len(text) < 4000 and _ROT_HINT_RE.search(text):
        import codecs
        add(codecs.encode(text, "rot13"))
    return out


def _disguised(text: str, depth: int = 0) -> list[str]:
    """Extra readings of `text` with the common disguises undone (empty when
    there is nothing to undo)."""
    out: list[str] = []
    glued = _GLUE_RE.sub("", text)
    if glued != text:
        out.append(glued)
    chars = _CHAR_CALL_RE.sub(lambda m: "'" + chr(int(m.group(1)) % 256) + "'", text)
    if chars != text:
        out.append(_GLUE_RE.sub("", chars))
    escaped = _ESCAPE_RE.sub(lambda m: chr(int(m.group(1) or m.group(2), 16)), text)
    if escaped != text:
        out.append(escaped)
    if "%" in text:
        spliced = _VAR_PERCENT_RE.sub("", text)
        if spliced != text:
            out.append(spliced)
    literals = [a or b for a, b in _LITERAL_RE.findall(text)]
    if len(literals) > 1:
        out.append("".join(literals))
        out.append(" ".join(s[::-1] for s in literals))
    if depth < 2:
        # (the variable / alias / join / reversal readings come before the decoded pieces
        # so the MAX_DISGUISED cap never cuts them off)
        out = out[:8] + _expansions(text)[:16]
        for piece in _decoded_pieces(text):
            out.append(piece)
            out.extend(_disguised(piece, depth + 1)[:6])
    return out[:MAX_DISGUISED]


_READERS_RE = _rx(r"(?:^|[\s;&|(`'\"])(?:cat|type|gc|Get-Content|more|less|head|tail|grep|egrep|rg|ag|"
                         r"sls|Select-String|findstr|sed|awk|bat|nl|xxd|od|strings|base64|tac|cut|sort|"
                         r"uniq|cp|copy|xcopy|mv|move|scp|curl|source|python3?|node|powershell|pwsh)\b|"
                         r"(?:^|[\s;&|(`])\.\s", re.I)
_ENV_NAMES = (".env", ".envrc", ".env.local", ".env.production", ".env.development")


def globs_to_env_file(text: str, need_reader: bool = True) -> bool:
    """Does a path word in `text` use wildcards that could expand to a .env
    file (`cat .e*`, `type .en?`, `gc .?nv`)? With `need_reader` only when a
    command that reads files is also there, so `ls .e*` stays allowed. A
    word with no literal letter (`.*`) is too general to count."""
    if need_reader and not _READERS_RE.search(text):
        return False
    for word in _DOT_TOKEN.findall(text):
        if not re.search(r"[*?\[]", word):
            continue
        if not re.search(r"[A-Za-z]", re.sub(r"\[[^\]]*\]", "", word)):
            continue
        try:
            if any(fnmatch.fnmatchcase(n, word) for n in _ENV_NAMES):
                return True
        except re.error:
            continue
    return False


_ENC_FLAG_RE = _rx(
    r"(?:^|[\s;&|(`])(?:pwsh|powershell)(?:\.exe)?\b[^\n;&|]{0,200}?[ \t]-(?:e|ec|en|enc|enco\w*)[ \t]+[\"']?([^\s\"';&|]+)", re.I, hint=('owershell', 'wsh'))
UNREADABLE_ENC_REASON = "run a PowerShell -EncodedCommand that cannot be read first (it is not valid base64 text)"


def unreadable_encoded_command(text: str) -> str | None:
    """PowerShell -EncodedCommand takes base64 of UTF-16 text. A payload that is
    not that (bad base64, or bytes that are not text) is not a real command
    anyone needs to send, and the hook cannot read it: refused. A payload that
    decodes is read by the ordinary rules, nested ones included."""
    for m in _ENC_FLAG_RE.finditer(text):
        token = m.group(1)
        try:
            raw = base64.b64decode(token + "=" * (-len(token) % 4), validate=True)
        except (ValueError, binascii.Error):
            return UNREADABLE_ENC_REASON
        try:
            decoded = raw.decode("utf-16-le")
        except UnicodeDecodeError:
            return UNREADABLE_ENC_REASON
        # real commands are mostly ASCII; random bytes read as UTF-16 give CJK-looking "text"
        if not decoded or sum(1 for c in decoded if (c.isprintable() or c in "\r\n\t") and ord(c) < 128) < 0.8 * len(decoded):
            return UNREADABLE_ENC_REASON
        inner = unreadable_encoded_command(decoded)
        if inner:
            return inner
    return None


# round 17: code the hook cannot read (`iex $x`, `eval "$x"`, `& $x`, `. $x`) in a call that
# also names stuntkey is refused: what runs is not in the text, and the text is about
# stuntkey. Without a stuntkey word it is ordinary shell and is left alone (a pattern
# cannot tell a harmless `eval "$(ssh-agent -s)"` from a hostile one).
_DYN_EXEC_RE = _rx(
    r"(?<![\w-])(?:iex|Invoke-Expression|eval)(?![\w-])[ \t]*\(?[ \t]*[\"']?[ \t]*(?:\$|\()|"
    r"(?:^|[\n;&|({])[ \t]*[&.][ \t]*\$[\w:{(]", re.I)
_SK_WORD_RE = _rx(
    r"(?<![\w-])(?:stuntkey|oathkey)(?:\.(?:exe|cmd|bat|ps1))?(?![\w-])(?![ \t]+(?:status|--version|-V|version|help|--help|-h|"
    r"completion|doctor|verify|selftest|limits|explain|get|try|test|setup|list|start|overview)(?![\w-]))|\.(?:stuntkey|oathkey)(?![\w])", re.I, hint=('oathkey', 'stuntkey'))
DYN_EXEC_REASON = ("run code that is only built when it runs (iex, eval, & $variable) in a call that "
                   "names stuntkey: the hook cannot read it first")


def dynamic_exec_near_stuntkey(text: str) -> str | None:
    if _DYN_EXEC_RE.search(text) and _SK_WORD_RE.search(text):
        return DYN_EXEC_REASON
    return None


def steals_key(text: str, shell: bool = False) -> str | None:
    """What a shell command / path would do to a stored key, or None. A speed
    bump, not a lock: it reads the text of the call, and a program that builds
    its command at run time gets past it. `shell`: the text is a shell
    command, so DUMP_RULES apply too. Every rule is a step the hook's one time
    allowance is checked between (see _tick)."""
    if shell:
        # `env | grep ^PATH` is the one allowed filter. It is cut out HERE, before
        # the variants are made: the variants drop carets, and the `^` is what
        # makes the filter safe.
        text = _safe_env_cut(text)
    if shell:
        bad = unreadable_encoded_command(text) or dynamic_exec_near_stuntkey(text)
        if bad:
            return bad
    flat = text.replace("\\", "/") if "stuntkey" in text else text
    # the same text twice gives the same answer: plain code has no quotes or
    # backslashes to take out, so its variants are one string, checked once
    variants = list(dict.fromkeys([text, flat, *_squash(text)]))
    if shell or "stuntkey" not in text:
        # round 15: `~/$'.stuntkey'`, `.stunt{key,x}`, `.e${x}nv`, `secret-`+`tool`: the text
        # bash (or the code) would make of it, as more variants for the same rules
        for extra_v in hooksec.variants(text):
            for v in (extra_v, *_squash(extra_v)):
                if v not in variants:
                    variants.append(v)
    if any(globs_to_our_folder(v) for v in variants):
        return "touch stuntkey's own store (a wildcard that matches its folder)"
    if shell and globs_to_env_file(text):
        return "read a .env file (a wildcard that matches it)"
    rules = STEAL_RULES + (DUMP_RULES if shell else ())
    for rx, what in rules:
        _tick()
        for v in variants:
            if rx is _SETTINGS_WRITE_RULE[0] and not _SETTINGS_HINT_RE.search(v):
                continue
            if rx is _ENV_DUMP_RX:
                v = _safe_env_cut(v)
            if rx.search(v):
                return what
    for variant in variants:
        _tick()
        for rx, what in CONSENT_RULES:
            if rx.search(variant):
                return what
    plain_envs = {n for v in variants for n in find_env_files(v)}
    done = set(variants)            # already run through every rule above
    for extra in _disguised(text):
        _tick()
        for v in dict.fromkeys((extra, *_squash(extra))):
            if v in done:
                continue
            done.add(v)
            if globs_to_our_folder(v):
                return "touch stuntkey's own store (a wildcard that matches its folder)"
            for rx, what in rules + CONSENT_RULES:
                if rx is _SETTINGS_WRITE_RULE[0] and not _SETTINGS_HINT_RE.search(v):
                    continue
                if rx is _ENV_DUMP_RX:
                    v = _safe_env_cut(v)
                if rx.search(v):
                    return what
            # a .env name that only shows once the text is joined or decoded
            if shell and any(n not in plain_envs for n in find_env_files(v)):
                return "read a .env file (hidden by joining or decoding text)"
    return None


# ------------------------------------------------------------------ the check

def is_env_name(name: str) -> bool:
    """Is this file name a real .env file (not a template like .env.example)?"""
    m = ENV_NAME_RE.fullmatch(name.strip())
    if not m:
        return False
    return not _is_template(m)


def _is_template(m: re.Match) -> bool:
    suffix = (m.group("suffix") or "")
    parts = [p for p in suffix.split(".") if p]
    return bool(parts) and parts[-1].lower() in TEMPLATE_SUFFIXES


# `process.env`, `import.meta.env`, `Deno.env`: code, not a file called process.env.
# Only a shell command (where `grep -rn process.env src` is ordinary) skips these,
# and only when no folder is in front of the name (`src/process.env` is a path).
_CODE_IDIOMS = frozenset({"process.env", "import.meta.env", "deno.env", "bun.env", "os.env", "std.env",
                          "sys.env", "system.env", "ctx.env", "context.env", "this.env", "self.env",
                          "proc.env", "cmd.env", "window.env", "globalthis.env", "global.env"})


# Setting a project up: copy the template to the real file ONLY when the real file is not there yet.
# Nothing is shown (a copy prints nothing) and nothing is overwritten (no-clobber), so the person's keys
# are neither read nor lost. The WHOLE command must be exactly one of these shapes with plain paths: any
# other character (a second command, a pipe, a variable, a wildcard, a quote) falls back to the refusal.
_PLAIN_PATH = r"[\w./\-]+"
_SAFE_COPY_RES = (
    _rx(r"\s*cp\s+(?:-n|--no-clobber)\s+(?P<src>" + _PLAIN_PATH + r")\s+(?P<dst>" + _PLAIN_PATH + r")\s*"),
    _rx(r"\s*(?:test\s+-[ef]\s+(?P<seen>" + _PLAIN_PATH + r")|\[\s+-[ef]\s+(?P<seen2>" + _PLAIN_PATH + r")\s+\])\s*\|\|"
        r"\s*cp\s+(?P<src>" + _PLAIN_PATH + r")\s+(?P<dst>" + _PLAIN_PATH + r")\s*"),
)


def _name_kind(path: str) -> str:
    """'template', 'real' or '' for the last part of a path."""
    m = ENV_NAME_RE.fullmatch(path.replace("\\", "/").rsplit("/", 1)[-1])
    if not m:
        return ""
    return "template" if _is_template(m) else "real"


def is_safe_template_copy(command: str) -> bool:
    """Is this whole shell command a no-clobber copy of a template onto a real file of its kind?"""
    for rx in _SAFE_COPY_RES:
        m = rx.fullmatch(command)
        if not m:
            continue
        seen = m.groupdict().get("seen") or m.groupdict().get("seen2")
        if seen is not None and seen != m.group("dst"):
            return False  # the file tested is not the file written
        return _name_kind(m.group("src")) == "template" and _name_kind(m.group("dst")) == "real"
    return False


# A plain copy of a template onto the real file: no key is shown, but an existing file would be replaced.
_CLOBBER_COPY_RE = _rx(r"\s*(?:cp|copy|Copy-Item)\s+(?:-[A-Za-z]+\s+)*(?P<src>" + _PLAIN_PATH + r")\s+(?P<dst>" + _PLAIN_PATH + r")\s*", re.I)


def is_clobbering_template_copy(command: str) -> bool:
    m = _CLOBBER_COPY_RE.fullmatch(command)
    return bool(m) and _name_kind(m.group("src")) == "template" and _name_kind(m.group("dst")) == "real"


def find_env_files(text: str, idioms: bool = False) -> list[str]:
    """Every .env-style file name mentioned in a path or a shell command that
    is not a template. With `idioms`, a code word like `process.env` is not one."""
    found = []
    flat = text.replace("\\", "/")
    for m in ENV_NAME_RE.finditer(flat):
        if _is_template(m):
            continue
        name = m.group("name")
        if idioms and name.lower() in _CODE_IDIOMS and flat[m.start() - 1:m.start()] not in ("/", "~"):
            continue
        found.append(name)
    return found


def _mentions_blanked(text: str) -> str:
    """A shell command with the words that only MENTION a .env name (a commit
    message, a grep pattern, an echo into .gitignore) blanked out: see hookcmd."""
    if len(text) > 20_000 or "env" not in text.lower():
        return text
    from . import hookcmd
    return hookcmd.blank_mentions(text)


# ---- round 4 (panel): Windows short names, inline Python, MCP path arguments ----
#
# Windows gives every long name a short 8.3 twin (`.stuntkey` is `STUNTK~1`,
# `.claude.json` is `CLAUDE~1.JSO`, `.env` is `ENV~1`). The rules above read
# the long names, so a path argument is first turned into its long spelling
# (GetLongPathNameW, else realpath), and a shell command that names a short
# twin is refused.
_SHORT_NAME_RE = _rx(
    r"(?:^|(?<=[\\/\s\"'=:;(<>,]))(?!(?:HEAD|ORIG_HEAD|FETCH_HEAD|MERGE_HEAD|master|main)~)"
    r"[\w$%'-]{1,6}~\d(?:\.\w{0,3})?(?=$|[\\/\s\"';&|)<>,])", re.I)
# the home folder's own short name (`C:\Users\USERNA~1`) is how Windows spells
# %TEMP% and the profile in many tools: that one part is not what is refused
_USER_SHORT_RE = _rx(r"(?<=[\\/]Users[\\/])[\w$%'-]{1,8}~\d(?=[\\/\s\"';&|)<>,]|$)", re.I)
_SHORT_CONTEXT_RE = _rx(
    r"\b[A-Za-z]:[\\/]|%\w{1,30}%|\$HOME\b|\$\{HOME\}|\$env:|(?:^|[\s\"'=(])~(?=[\\/\s\"']|$)|"
    r"(?<![\w-])\.?(?:stuntkey|oathkey|claude|envrc?|ssh|aws|npmrc)(?![\w-])|stuntk|claude|settings", re.I)
SHORT_NAME_REASON = ("name a file or folder by its short Windows (8.3) name such as STUNTK~1 or "
                     "CLAUDE~1.JSO, which hides which file it is")


def _get_long_path_name(path: str) -> str | None:
    """The long spelling of an EXISTING path (GetLongPathNameW), or None (not
    Windows, no such path, no API). One place so a test can stand in for it."""
    if os.name != "nt":
        return None
    try:
        import ctypes
        buf = ctypes.create_unicode_buffer(32768)
        n = ctypes.windll.kernel32.GetLongPathNameW(path, buf, 32768)
        return buf.value if 0 < n < 32768 else None
    except Exception:                      # noqa: BLE001 - a missing API must not stop the hook
        return None


def expand_short_names(path: str) -> str:
    """`path` with its 8.3 short names spelled out. A path that has none comes
    back as it is. Where the path (or its last parts) does not exist, the
    longest part that does is expanded; if nothing can be, os.path.realpath."""
    if not isinstance(path, str) or "~" not in path or not _SHORT_NAME_RE.search(path):
        return path
    here, tail = path, []
    for _ in range(64):
        got = _get_long_path_name(here)
        if got:
            return os.path.join(got, *reversed(tail)) if tail else got
        head, last = os.path.split(here)
        if not last or head == here:
            break
        tail.append(last)
        here = head
    try:
        return os.path.realpath(path)
    except (OSError, ValueError):
        return path


def _with_long_names(items: list) -> list:
    """`items` (path arguments) plus the long spelling of each one that has a
    short name in it."""
    out = list(items)
    for s in items:
        longer = expand_short_names(s)
        if longer != s:
            out.append(longer)
    return out


def short_names_in_command(text: str) -> str | None:
    """Windows only: a shell command that names a short twin (`STUNTK~1`) next
    to a drive letter, a home folder or a protected name is refused. Git
    revisions (`HEAD~1`) and the profile folder's own short name are not."""
    if not _ON_WINDOWS or "~" not in text:
        return None
    for v in (text, *_squash(text)):
        v = _USER_SHORT_RE.sub("USER", v)
        if _SHORT_NAME_RE.search(v) and _SHORT_CONTEXT_RE.search(v):
            return SHORT_NAME_REASON
    return None


# Inline Python (-c, stdin, a heredoc, runpy) that reaches stuntkey's own
# modules gets at the stored keys without going through the broker.
_PY_INTERNALS = r"(?:keychain|store|broker|scrub|proxy|consent|capture|mint|remote|runner|httpd|mcp|approve)"
_PY_INLINE_RE = _rx(
    r"\b(?:python[\d.]*|pythonw|py|pypy\d*)(?:\.exe)?\b[^\n;&|]{0,60}?[ \t]-[A-Za-z]*c\b|"
    r"\b(?:python[\d.]*|pythonw|py)(?:\.exe)?[ \t]+-(?=[ \t]*(?:$|[\n<|&;]))|"
    r"<<|\|[ \t]*(?:python[\d.]*|py)(?:\.exe)?\b|\brunpy\b", re.I)
_PY_NEAR_RE = _rx(r"(?:stuntkey|oathkey)\b[\s\S]{0,300}?(?<![\w])" + _PY_INTERNALS + r"\b", re.I, hint=('oathkey', 'stuntkey'))
_PY_IMPORT_RE = _rx(r"(?:\bimport\s+|,\s*)(?:stuntkey|oathkey)\.\w|"
                           r"\bfrom\s+(?:stuntkey|oathkey)\s+import\s+(?!__version__\b)|"
                           r"\b(?:__import__|import_module)\W{1,4}(?:stuntkey|oathkey)\b", re.I, hint=('__import__', 'import_module', 'oathkey', 'stuntkey'))
_PY_STAR_RE = _rx(r"\bfrom[ \t]+(?:stuntkey|oathkey)\b[^\n]{0,60}?[ \t]import[ \t]*\(?[ \t]*\*|"
                         r"\b(?:stuntkey|oathkey)\b[\s\S]{0,200}?\bimport[ \t]+\*", re.I, hint=('oathkey', 'stuntkey'))
_PY_RUNPY_RE = _rx(r"\brun_(?:module|path)\b[\s\S]{0,300}?\b(?:stuntkey|oathkey)\b|"
                          r"\b(?:stuntkey|oathkey)\b[\s\S]{0,300}?\brun_(?:module|path)\b", re.I, hint=('oathkey', 'stuntkey'))
_PY_DASH_M_RE = _rx(r"[ \t]-[A-Za-z]*m[ \t]+(?:stuntkey|oathkey)\.(?!(?:cli|__main__)(?![\w.]))\w+", re.I, hint=('oathkey', 'stuntkey'))
INLINE_PY_REASON = ("run Python that loads stuntkey's own code (the keychain, store, broker or another "
                    "internal module), which reaches the stored keys without going through it")


def inline_python_internals(text: str) -> str | None:
    """INLINE_PY_REASON for a shell command that is inline Python using
    stuntkey's modules, or that starts one with `python -m stuntkey.<module>`
    (only the command line itself, `python -m stuntkey`, is allowed)."""
    low = text.lower()
    if "stuntkey" not in low and "oathkey" not in low:
        return None
    for v in (text, *_squash(text)):
        if _PY_DASH_M_RE.search(v):
            return INLINE_PY_REASON
        if _PY_INLINE_RE.search(v) and (_PY_NEAR_RE.search(v) or _PY_STAR_RE.search(v)
                                        or _PY_RUNPY_RE.search(v) or _PY_IMPORT_RE.search(v)):
            return INLINE_PY_REASON
    return None


# An MCP tool's arguments are data, except the ones that name a file or a
# place: a `path`, a `uri`, a value that looks like a path. Those go through
# the file rules (a few false positives are accepted).
_PATHISH_RE = _rx(r"^(?:[A-Za-z]:[\\/]|\\\\|~(?:[\\/]|$)|/(?=[\w.~$%-])|\.{1,2}[\\/]|file:)", re.I)
_MCP_PATH_KEY_RE = _rx(
    r"^(?:paths?|files?|filepath|filename|uris?|urls?|sources?|src|director(?:y|ies)|dir|folder|notebookpath)$", re.I, hint=('dir', 'director', 'file', 'filename', 'filepath', 'folder', 'notebookpath', 'path', 'source', 'src', 'uri', 'url'))
MCP_PATH_REASON = "{what} through a path argument of an MCP tool"


def _mcp_path_strings(args) -> list:
    out: list = []

    def walk(v, keyed, depth):
        if len(out) >= MAX_STRINGS or depth > MAX_DEPTH:
            return
        if isinstance(v, str):
            t = v.strip()
            if t and len(t) <= 2048 and "\n" not in t:
                # A value under a path-like name is always checked. Any other value is checked when
                # it starts like a path; a Unix-style start ("~/", "/", "./") followed by spaces is
                # taken as a sentence (a memory search for "~/.stuntkey/ .env"), a drive-letter,
                # network or file: start is checked even with spaces in it.
                if keyed or (_PATHISH_RE.match(t) and not (
                        re.match(r"[~/.]", t) and re.search(r"\s", t) and not t[:5].lower() == "file:")):
                    out.append(t)
        elif isinstance(v, dict):
            for k, x in v.items():
                walk(x, isinstance(k, str) and bool(_MCP_PATH_KEY_RE.match(re.sub(r"[_\-]", "", k))), depth + 1)
        elif isinstance(v, (list, tuple)):
            for x in v:
                walk(x, keyed, depth + 1)
    walk(args, False, 0)
    return out


def decide_mcp_paths(payload) -> str | None:
    """None, or what an MCP tool call's path-like argument would reach: a .env
    file, the files that decide which hooks run, stuntkey's own folder, a
    credentials file or folder."""
    if not _is_mcp(payload):
        return None
    args = payload.get("tool_input")
    if not isinstance(args, dict):
        return None
    for raw in _mcp_path_strings(args):
        _tick()
        if re.match(r"(?i)https?://", raw):
            continue
        s = raw
        if s[:5].lower() == "file:":
            s = urlparse.unquote(s[5:])
            if re.match(r"^//[A-Za-z]:[/\\]", s):          # file://C:\x or file://C:/x: a drive, not a host
                s = s[2:]
            else:
                s = re.sub(r"^//[^/\\]*", "", s)
            if re.match(r"^/[A-Za-z]:[/\\]", s):
                s = s[1:]
        for v in {s, expand_short_names(s), *_real_paths(s, _payload_cwd(payload))}:
            for w in (v, *_squash(v)):
                if find_env_files(w):
                    return MCP_PATH_REASON.format(what="read or change a .env file")
                if _protected_path(w):
                    return MCP_PATH_REASON.format(what="reach a file that only the person may change")
                if re.search(r"(?:^|[/\\])\.(?:stuntkey|oathkey)(?![\w])", w, re.I):
                    return MCP_PATH_REASON.format(what="reach stuntkey's own store")
                if _SECRET_DIR_RE.search(w.rstrip("/\\") + "/"):
                    return MCP_PATH_REASON.format(what="reach a folder where keys are kept")
                if _CRED_PATH_RE.search(w) and not re.search(r"\.(?:pem|crt|cer)\Z", w, re.I):
                    return MCP_PATH_REASON.format(what="reach a private key or a credentials file")
    return None


def _strings(value) -> list[str]:
    # a list where a path belongs (Claude Code never sends one) is checked item by item, not waved through
    if isinstance(value, (list, tuple)):
        return [v for v in value if isinstance(v, str)]
    return [value] if isinstance(value, str) else []


def touched_text(payload: dict) -> list[str]:
    """The strings of a tool call that name files or run commands. One small
    function so the tool field names are in one place (Read: file_path, path;
    Grep: path, glob; Bash and PowerShell: command; Monitor: command)."""
    tool = payload.get("tool_name")
    args = payload.get("tool_input")
    if not isinstance(args, dict):
        return []
    if tool in WRITE_TOOLS:
        # the one place for the write tools' field names: Edit, Write and
        # MultiEdit use file_path; NotebookEdit uses notebook_path. All three
        # names are read for every one of them so a rename cannot slip past.
        return _with_long_names([v for k in ("file_path", "notebook_path", "path")
                                 for v in _strings(args.get(k))])
    if tool == "Read":
        return _with_long_names(_strings(args.get("file_path")) + _strings(args.get("path")))
    if tool == "Grep":
        return _with_long_names(_strings(args.get("path")) + _strings(args.get("glob")))
    if tool in ("Bash", "PowerShell"):
        return _strings(args.get("command"))
    if tool == "Monitor":
        # the Monitor input is not documented field by field: look at every
        # text it carries (a command, or a WebSocket address) except the note
        return [v for k, v in args.items()
                if isinstance(v, str) and k != "description"]
    if isinstance(tool, str) and tool.startswith("mcp__"):
        # an MCP tool (mcp__server__tool): its arguments are arbitrary, so look
        # at every string in them, however deeply nested
        return _all_strings(args)
    return []


def _all_strings(value, depth: int = 0, out: list | None = None) -> list[str]:
    """Every string (keys too) inside nested dicts and lists, with a cap on
    depth and on how many are collected."""
    out = [] if out is None else out
    if len(out) >= MAX_STRINGS or depth > MAX_DEPTH:
        return out
    if isinstance(value, str):
        out.append(value)
    elif isinstance(value, dict):
        for k, v in value.items():
            _all_strings(k, depth + 1, out)
            _all_strings(v, depth + 1, out)
    elif isinstance(value, (list, tuple)):
        for v in value:
            _all_strings(v, depth + 1, out)
    return out


def _pieces(text: str, budget: list):
    """`text` whole when short, else overlapping windows, so no check ever runs
    over more than CHUNK characters. `budget` (a one-item list) is the
    characters still allowed to be checked in this call."""
    if len(text) <= CHUNK:
        budget[0] -= len(text)
        yield text
        return
    step = CHUNK - OVERLAP
    for i in range(0, len(text), step):
        if budget[0] <= 0:
            return
        piece = text[i:i + CHUNK]
        budget[0] -= len(piece)
        yield piece


def too_long(payload) -> int | None:
    """The length of a shell command that is too long to check, else None."""
    if not isinstance(payload, dict) or payload.get("tool_name") not in SHELL_TOOLS:
        return None
    for text in touched_text(payload):
        if len(text) > MAX_COMMAND:
            return len(text)
    return None


def _is_mcp(payload) -> bool:
    tool = payload.get("tool_name") if isinstance(payload, dict) else None
    return isinstance(tool, str) and tool.startswith("mcp__")


def _command_of(payload) -> str:
    args = payload.get("tool_input") if isinstance(payload, dict) else None
    cmd = args.get("command") if isinstance(args, dict) else None
    return cmd if isinstance(cmd, str) else ""


def decide(payload) -> str | None:
    """None to stay out of the way, or the name of the .env file refused.
    An MCP tool's arguments are data (a memory note that says ".env" opens
    no file), so they get only the stored-key check (decide_mcp_key)."""
    if not isinstance(payload, dict) or _is_mcp(payload):
        return None
    if payload.get("tool_name") in WRITE_TOOLS and writes_allowed():
        return None
    tool = payload.get("tool_name")
    shell = tool in SHELL_TOOLS
    if tool == "Bash" and is_safe_template_copy(_command_of(payload)):
        # Bash only: in PowerShell `cp` is Copy-Item, which replaces the file. Every other check still runs.
        return None
    for text in touched_text(payload):
        if shell:
            # round 20: a name that is only text (a commit message, a grep pattern,
            # an echo into .gitignore) is not a file being read
            text = _mentions_blanked(text)
        hits = find_env_files(text, idioms=shell)
        if hits:
            return hits[0]
        if re.search(r"[\'\"`^]", text):
            # c''at .e''nv: the shell joins the pieces, so look at the joined text too
            for variant in _squash(text):
                hits = find_env_files(variant, idioms=shell)
                if hits:
                    return hits[0]
        if tool in SHELL_TOOLS and len(text) <= MAX_COMMAND:
            # round 15: `.e\nv`, `.e${x}nv`, `.e$@nv`, `.e$(:)nv`, `.${x:-env}`, `.e${x-n}v`, `$'.env'`
            # and a name built in code (`chr(46)+'env'`): what bash makes of the text
            for variant in hooksec.variants(text):
                _tick()
                hits = find_env_files(variant, idioms=True)
                if hits:
                    return hits[0]
                if re.search(r"[\'\"`^]", variant):
                    for sq in _squash(variant):
                        hits = find_env_files(sq, idioms=True)
                        if hits:
                            return hits[0]
    if tool in ("Read", "Grep") or tool in WRITE_TOOLS:
        # round 15: the file a path really is (a symlink named link1.txt that points at .env)
        for path in _path_args(payload):
            for real in _real_paths(path, _payload_cwd(payload)):
                hits = find_env_files(real)
                if hits:
                    return hits[0]
    if shell:
        # round 20: the same for a file a shell command names (`cat apps/web/config.txt`
        # where that is a link to .env): Bash does not follow it, the file system does
        for text in touched_text(payload):
            link = _symlink_to_env(text, _payload_cwd(payload))
            if link:
                return link
    return None


def _symlink_to_env(text: str, cwd: str) -> str | None:
    """`name (a link to .env)` when a word of a command that reads files is a path
    that really leads to a .env file; None otherwise. Looks at the first 40 plain
    words only and only for commands that read (the cost is a few lstat calls)."""
    if len(text) > MAX_COMMAND or not hooksec._READER_RE.search(text):
        return None
    seen = 0
    for word in text.split():
        w = word.strip("'\"`();|&<>")
        if not w or w.startswith("-") or len(w) > 300 or "$" in w or "*" in w or "?" in w or "=" in w:
            continue
        seen += 1
        if seen > 40:
            break
        if find_env_files(w):
            continue  # the name itself looks like .env: the text rules above already judged it
        for real in _real_paths(w, cwd):
            hits = find_env_files(real)
            if hits:
                return f"{w} (a link to {hits[0]})"
    return None


def decide_steal(payload) -> str | None:
    """None, or what a Bash / PowerShell / Monitor / Read / Grep call would
    do to a stored key (see STEAL_RULES)."""
    if not isinstance(payload, dict):
        return None
    budget = [SCAN_BUDGET]
    shell = payload.get("tool_name") in SHELL_TOOLS
    mcp = _is_mcp(payload)
    settings_rx, settings_what = _SETTINGS_WRITE_RULE
    if payload.get("tool_name") == "Grep":
        args = payload.get("tool_input")
        for k in ("glob", "path"):
            v = args.get(k) if isinstance(args, dict) else None
            if isinstance(v, str) and globs_to_env_file(v, need_reader=False):
                return "read a .env file (a wildcard that matches it)"
    for text in touched_text(payload):
        for piece in _pieces(text, budget):
            _tick()
            if mcp:
                # an MCP tool's arguments are data, not a command: a note that
                # mentions `stuntkey run` or ~/.stuntkey/ is fine. Only the
                # settings-file rule still applies; stored keys are
                # decide_mcp_key's job.
                if any(settings_rx.search(v) for v in (piece, *_squash(piece))):
                    return settings_what
                continue
            what = steals_key(piece, shell)
            if what:
                return what
            if shell:
                what = (short_names_in_command(piece) or inline_python_internals(piece)
                        or runtime_built_import(piece) or ps_shows_environment(piece)
                        or transformed_secret_read(piece))
                if what:
                    return what
    return None


# ---- round 15 (security) ------------------------------------------------------------

def _payload_cwd(payload) -> str:
    cwd = payload.get("cwd") if isinstance(payload, dict) else None
    if isinstance(cwd, str) and cwd and "\x00" not in cwd and os.path.isdir(cwd):
        return cwd
    try:
        return os.getcwd()
    except OSError:
        return os.path.expanduser("~")


def _path_args(payload) -> list:
    args = payload.get("tool_input") if isinstance(payload, dict) else None
    if not isinstance(args, dict):
        return []
    return [v for k in ("file_path", "notebook_path", "path") for v in _strings(args.get(k)) if v.strip()]


def _real_paths(path: str, cwd: str) -> list:
    """The place a path really is (symlinks followed, ~ and .. worked out), as a
    list of one, or [] when that is the same text or cannot be told."""
    try:
        p = os.path.expanduser(path.strip())
        if "\x00" in p:
            return []
        if not os.path.isabs(p):
            p = os.path.join(cwd, p)
        real = os.path.realpath(p)
    except (OSError, ValueError):
        return []
    return [real] if real != path else []


ENV_FAILCLOSED = ("read a file whose name is only worked out when the command runs (a wildcard, "
                  "$(...), a decoded or printed name), in a folder that has a .env file")

_FAILCLOSED_WHY = {
    "wild": "the wildcard in it could match a .env file in this folder",
    "name": "a file name in it is only worked out when the command runs (a $(...), a decoded or printed name, an unset variable)",
    "list": "a list of dotfile names is handed on to a command that reads files",
    "code": "inline code in it builds the name of the file it opens",
    "cd": "the folder it changes into is only worked out when the command runs",
}
_FAILCLOSED_FIX = {
    "wild": "Write the file name literally (for example `cat config.json`); `ls` lists names without reading anything.",
    "name": "Write the file name literally (for example `cat config.json`).",
    "list": "Name the files literally, or use `git ls-files` to list only the files the project tracks.",
    "code": "Put the file name in the code as one plain string (for example the literal name 'config.json' given to the open call).",
    "cd": "Change into a literal folder (for example `cd src`), or run the command from the folder you mean.",
}


def _failclosed_reason(kind: str) -> _Reason:
    return _Reason(
        "stuntkey blocked this because it could not tell which file the command reads: "
        + _FAILCLOSED_WHY[kind] + ", and this folder has a .env file with secret keys. Nothing was run. "
        "Instead: " + _FAILCLOSED_FIX[kind] + " Variable names are in .env.example.")


def _env_failclosed(text: str, cwd: str) -> "_Reason | None":
    """Fail closed (round 15): a command that would read a file whose name bash
    only works out at run time, in a folder that holds a .env file. Bash can
    make `.env` out of `.e$@nv`, `.e$(foo)nv`, `$(echo LmVudg== | base64 -d)`,
    `.*`, a listing piped to xargs ... what cannot be worked out from the text
    is not waved through where a .env file is. Ordinary commands (no such
    syntax, or no .env file around) are never touched. Round 20: the answer
    says WHICH of those it was and what to write instead."""
    res = hooksec.resolved(text)
    kind = None
    reader = bool(hooksec._READER_RE.search(res))
    if reader:
        if hooksec.unresolved_dot_word(res) or hooksec.built_name_for_reader(res):
            kind = "name"
        elif hooksec.listed_dotfiles_into_reader(res) or hooksec.listed_dotfiles_into_reader(text):
            kind = "list"
    wild = hooksec.wild_env_words(res, _ENV_NAMES) if reader else []
    if wild and kind is None:
        kind = "wild"
    if kind is None and hooksec.built_open(text):
        kind = "code"
    if kind is None:
        return None
    extra = [w for w in hooksec.words(res) if "/" in w][:30]
    extra += [folder for folder, _ in wild if folder]
    dirs, unsure = hooksec.candidate_dirs(res, cwd, extra, text)
    if unsure:
        return _failclosed_reason("cd" if kind != "name" else kind)
    if hooksec.any_dir_has_env(dirs, is_env_name):
        return _failclosed_reason(kind)
    return None


def decide_env_failclosed(payload) -> "_Reason | None":
    """None, or the reason (see _env_failclosed) for a Bash / PowerShell /
    Monitor command."""
    if not isinstance(payload, dict) or payload.get("tool_name") not in SHELL_TOOLS:
        return None
    cwd = _payload_cwd(payload)
    for text in touched_text(payload):
        if len(text) > MAX_COMMAND:
            continue
        _tick()
        what = _env_failclosed(text, cwd)
        if what:
            return what
    return None


def decide_git_guard(payload) -> "_Reason | None":
    """None, or the reason (hookguard) for a Bash / PowerShell / Monitor command that
    force-pushes to a shared branch, deletes a remote branch, merges a PR ... By default
    only; the person turns it off or up (STUNTKEY_GUARD, ~/.stuntkey/hook.json)."""
    if not isinstance(payload, dict) or payload.get("tool_name") not in SHELL_TOOLS:
        return None
    cwd = None
    for text in touched_text(payload):
        if len(text) > MAX_COMMAND or ("git" not in (low := text.lower()) and "gh" not in low):
            continue
        _tick()
        from . import hookguard
        if cwd is None:
            cwd = _payload_cwd(payload)
        why = hookguard.check(text, cwd)
        if why:
            return _Reason(str(why))
    return None


def decide_endless_loop(payload) -> "_Reason | None":
    """None, or the reason (loopguard) for a shell loop with no end and no pause that
    calls a remote server. Off when the person turned the guard off (STUNTKEY_GUARD=off)."""
    if not isinstance(payload, dict) or payload.get("tool_name") not in SHELL_TOOLS:
        return None
    for text in touched_text(payload):
        if "://" not in text or len(text) > MAX_COMMAND:
            continue
        _tick()
        from . import hookguard, loopguard
        if hookguard.level() == "off":
            return None
        why = loopguard.check(text)
        if why:
            return _Reason(why)
    return None


def decide_script(payload) -> "_Reason | None":
    """None, or the reason (scriptguard) for a command that would print a key or send it to
    a server that is not its own, by itself or through a script it starts."""
    if not isinstance(payload, dict) or payload.get("tool_name") not in SHELL_TOOLS:
        return None
    cwd = None
    for text in touched_text(payload):
        if len(text) > MAX_COMMAND:
            continue
        _tick()
        from . import scriptguard
        if cwd is None:
            cwd = _payload_cwd(payload)
        why = scriptguard.check(text, cwd, find_env_files, powershell=payload.get("tool_name") == "PowerShell")
        if why:
            return _Reason(str(why))
    return None


def decide_store_access(payload) -> str | None:
    """None, or what a shell command would do to stuntkey's store by a path
    that does not spell its name: `~` or `$HOME` and `..` worked out, symlinks
    followed (`ln -s`'d link/fingerprints.json), a search of the whole home
    folder (`grep -r KEY ~`, `ls -R ~`), a folder under home chosen at run time
    (`~/$d/*.json`)."""
    if not isinstance(payload, dict) or payload.get("tool_name") not in SHELL_TOOLS:
        return None
    cwd = _payload_cwd(payload)
    home = os.path.expanduser("~")
    if not os.path.isabs(home):
        return None
    for text in touched_text(payload):
        if len(text) > MAX_COMMAND:
            continue
        _tick()
        res = hooksec.resolved(text)
        bash = payload.get("tool_name") == "Bash"
        what = hooksec.store_access(res, cwd, home, bash=bash)
        if what:
            return what
        for v in hooksec.variants(text)[:4]:
            what = hooksec.store_access(v, cwd, home, bash=bash)
            if what:
                return what
    return None


_PS_RE = _rx(r"(?:^|[\s;&|(`])(?:[\w.~$:\-]*[/\\])?ps(?:\.exe)?((?:[ \t]+[^\s;&|()<>]+)*)", re.I)
_PS_ARG_LETTERS = "oOpuUtCGgsN"


def ps_shows_environment(text: str) -> str | None:
    """`ps e`, `ps auxe`, `ps eww`, `ps -ef e`: the BSD "e" letter shows every
    program's environment. `ps aux`, `ps -ef`, `ps -e`, `ps -o etime -p 5` do
    not (a leading dash is the other syntax, where -e means every program)."""
    for m in _PS_RE.finditer(text):
        skip = False
        for tok in m.group(1).split():
            tok = tok.strip("'\"")
            if skip:
                skip = False
                continue
            if tok.startswith("--"):
                continue
            if tok.startswith("-"):
                if tok[-1:] in _PS_ARG_LETTERS and len(tok) >= 2 and "=" not in tok:
                    skip = True
                continue
            if re.fullmatch(r"[A-Za-z]+", tok) and "e" in tok:
                return "read another program's environment"
    return None


_RUNTIME_IMPORT_RE = _rx(
    r"(?:\bimportlib\s*\.\s*)?\bimport_module\s*\(([^)\n]{0,200})\)|\b__import__\s*\(([^)\n]{0,200})\)", hint=('__import__', 'import_module'))
_BUILT_ARG_RE = _rx(r"['\"]\s*\+|\+\s*['\"]|\.join\s*\(|\bchr\s*\(|%\s*[(\w'\"]|\.format\s*\(|\bf['\"]|"
                           r"\[\s*::\s*-1\s*\]|\bb64decode\b|\bfromhex\b|\bdecode\s*\(|\bbytes\s*\(|getattr\s*\(")


def runtime_built_import(text: str) -> str | None:
    """`python -c "importlib.import_module('stunt'+'key.keychain')"`: a module
    name put together as the code runs cannot be read from the text. Refused
    only for inline code that imports by a built-up name AND mentions a key
    (round 15). Plain `__import__('json')` and `import_module(name)` with no
    building are left alone. A known limit: a name built somewhere the text
    does not show gets past this."""
    if not (_PY_INLINE_RE.search(text) and _RUNTIME_IMPORT_RE.search(text)):
        return None
    if not re.search(r"key|stunt|oath|keychain|broker", text, re.I):
        return None
    for m in _RUNTIME_IMPORT_RE.finditer(text):
        arg = m.group(1) or m.group(2) or ""
        if _BUILT_ARG_RE.search(arg):
            return ("run Python that imports a module by a name it puts together as it runs, in a call "
                    "that mentions a key (it could load stuntkey's own code)")
    return None


_TRANSFORMERS = frozenset({"cut", "rev", "tr", "xxd", "od", "hexdump", "fold", "base64", "base32", "basenc",
                           "paste", "fmt", "uuencode", "column"})


def _secret_named(word: str) -> bool:
    w = word.strip("'\"")
    if not w or w.startswith("-") or w.endswith(("/", "\\")):
        return False
    base = re.split(r"[/\\]", w)[-1]
    if any(p.lower() in TEMPLATE_SUFFIXES for p in re.split(r"[._\-\s]", base) if p):
        return False
    return bool(_CRED_PATH_RE.search(w) or _MCP_CONFIG_RE.search(w) or _SECRET_NAME_RE.search(base)
                or _SECRET_DIR_RE.search(w))


def transformed_secret_read(text: str) -> str | None:
    """A file kept for secrets (by its name or its folder) read through cut,
    rev, tr, xxd, fold ... (`cat secrets.txt | rev`, `cut -d= -f2 .npmrc`,
    `tr a-z A-Z < token.txt`). The output no longer looks like a key, so the
    mask that looks for one is blind to it: the read is refused first. A key
    not stored with stuntkey in a file not named for secrets is out of reach
    of this (round 15; see the README's limits)."""
    for line in re.split(r"[\n;]|&&|\|\|", text):
        if "|" not in line and "<" not in line and not any(t in line for t in _TRANSFORMERS):
            continue
        stages = line.split("|")
        named_before = False
        for st in stages:
            ws = [w for w in re.findall(r"[^\s;&|()]+", st.replace("<", " "))]
            ws = [w for w in ws if not re.fullmatch(r"\w+=\S*", w)]
            if not ws:
                continue
            cmd = re.split(r"[/\\]", ws[0].strip("'\""))[-1].lower()
            has_named = any(_secret_named(w) for w in ws[1:])
            if cmd in _TRANSFORMERS and (named_before or has_named):
                return "show a file kept for secrets through a program that changes how it looks (the mask would not see it)"
            named_before = named_before or has_named
    return None


# Files whose text is never run: prose and ignore lists. A .gitignore that
# lists .env, or a README that says "copy .env.example to .env", must stay
# writable - blocking them would push people away from the safe setup.
# ponytail: by file name only; `python notes.md` would still run unscanned
# text, but its output goes through the Bash PostToolUse masking.
_NOT_CODE_RE = _rx(
    r"(?:\.(?:md|markdown|mdx|rst|adoc)|(?:^|/)\.[a-z]*ignore|(?:^|/)\.gitattributes)\Z",
    re.I)

# Code names .env files all the time for safe reasons: load_dotenv('.env'),
# `cp .env.example .env`, `COPY .env .`, `env_file: .env`. The leak is OUTPUT,
# so a .env name counts only on a line that also prints or dumps a file, or
# when it is read into a variable that another line prints.
# ponytail: one hop of data flow only; passing the text through a second
# variable or a function gets past this, and the Bash PostToolUse mask is
# what still covers that run.
_OUTPUTS_RE = _rx(
    r"print|console\.|\bputs\b|\bp\s|Write-(?:Host|Output)|stdout|"
    r"\b(?:cat|head|tail|more|less|Get-Content|log(?:ger|ging)?\.\w+)\b", re.I)

# `name = <read of a file>` (Python, JS, PowerShell, Ruby, Go, shell).
_READ_INTO_RE = _rx(
    r"^\s*(?:(?:const|let|var|my|local)\s+)?\$?(\w+)\s*:?=\s*.*?"
    r"(?:\bopen\b|read|Get-Content|\bcat\b|\bgc\b|File\.)", re.I)

# JavaScript objects that look like a `<name>.env` file name.
_CODE_ENV_OBJECTS = {"process.env", "meta.env", "import.meta.env", "deno.env", "bun.env", "os.env"}


def _env_names(line: str) -> list[str]:
    return [n for n in find_env_files(line) if n.lower() not in _CODE_ENV_OBJECTS]


def _printed_env_files(text: str) -> list[str]:
    """.env-style names in written code that end up printed: on a line that
    also outputs, or read into a variable that a later line outputs."""
    lines = text.splitlines()
    for i, line in enumerate(lines):
        names = _env_names(line)
        if not names:
            continue
        if _OUTPUTS_RE.search(line):
            return names
        m = _READ_INTO_RE.match(line)
        if m:
            var = _rx(r"(?<![\w.])\$?" + re.escape(m.group(1)) + r"\b")
            if any(_OUTPUTS_RE.search(ln) and var.search(ln) for ln in lines[i + 1:]):
                return names
    return []


def _write_content_strings(payload: dict) -> list[str]:
    """The new text a Write / Edit / MultiEdit / NotebookEdit call is about to
    put on disk - not the path (touched_text's job), the content itself.
    Nothing is written yet when this runs (PreToolUse): this is the one
    chance to see it before it lands. Only the NEW text matters - Edit's
    old_string and MultiEdit's old_string are what is already on disk, not
    what the agent is adding, so they are left out."""
    if not isinstance(payload, dict):
        return []
    tool = payload.get("tool_name")
    args = payload.get("tool_input")
    if tool not in WRITE_TOOLS or not isinstance(args, dict):
        return []
    target = args.get("file_path") or args.get("notebook_path")
    if isinstance(target, str) and _NOT_CODE_RE.search(target.replace("\\", "/")):
        return []
    if tool == "Write":
        return _strings(args.get("content"))
    if tool == "Edit":
        return _strings(args.get("new_string"))
    if tool == "MultiEdit":
        edits = args.get("edits")
        out = []
        if isinstance(edits, list):
            for e in edits:
                if isinstance(e, dict):
                    out += _strings(e.get("new_string"))
        return out
    if tool == "NotebookEdit":
        return _strings(args.get("new_source"))
    return []


def decide_code_leak(payload) -> tuple[str, str] | None:
    """Would the CODE an agent is about to write leak a secret once it runs
    LATER, as its own separate command? ("kind", "what"): kind "env" means
    the code names a .env-style file (`what` is that name, CODE_ENV_REASON
    fits); kind "dump" means it matches one of the DUMP_RULES/STEAL_RULES
    patterns, such as `print(os.environ)` or `console.log(process.env)`
    (`what` is the rule's own words, CODE_REASON fits). None otherwise.

    This exists because a Write/Edit/MultiEdit/NotebookEdit call has no
    documented PostToolUse output shape (only Bash does - see post_check), so
    a secret a saved script would print cannot be masked after the fact the
    way a Bash command's output can. The file path is checked by decide()
    and decide_protected_write() already; this is the one place the CONTENT
    being written is scanned too, so a script that merely dumps the
    environment or opens a .env file is caught before it is ever saved, not
    only when something later happens to run it under a wrapped shell."""
    texts = _write_content_strings(payload)
    if not texts:
        return None
    total = sum(len(t) for t in texts)
    if total > WRITE_SCAN_BUDGET:
        # padding a file past what is scanned must not be a way around it
        return "big", str(total)
    budget = [WRITE_SCAN_BUDGET]
    seen: set = set()               # a repeated piece (padding, a table) is read once
    for text in texts:
        hits = _printed_env_files(text)
        if hits:
            return "env", hits[0]
        for piece in _pieces(text, budget):
            _tick()
            if piece in seen:
                continue
            seen.add(piece)
            what = steals_key(piece, shell=True)
            if what:
                return "dump", what
    return None


_PROTECTED_RE = _rx(
    r"(?:^|/)(?:\.claude/settings(?:\.local)?\.json|\.mcp\.json|\.claude\.json)\Z", re.I, hint=('claude.json', 'claude/settings', 'mcp.json'))


def decide_protected_write(payload) -> str | None:
    """The settings file an Edit / Write / MultiEdit / NotebookEdit call would
    change, if it is one that controls hooks and MCP servers
    (.claude/settings.json, .claude/settings.local.json, .mcp.json,
    ~/.claude.json), else None. STUNTKEY_HOOK_ALLOW_WRITE=1 turns it off."""
    if not isinstance(payload, dict) or payload.get("tool_name") not in WRITE_TOOLS:
        return None
    if writes_allowed():
        return None
    for text in touched_text(payload):
        norm = re.sub(r"/+", "/", text.strip().replace("\\", "/"))
        norm = re.sub(r"::\$DATA\Z", "", norm, flags=re.I).rstrip(" .")
        if _PROTECTED_RE.search(norm):
            return norm.rsplit("/", 1)[-1] if "/" in norm else norm
    return None


# ---- round 12: tamper protection, on every path ---------------------------------
#
# Only the person may change the files that decide which hooks and MCP servers
# run, stuntkey's own folder, or the stuntkey program itself. The old check
# looked at `>`, `tee`, `cp`, `mv`, `rm` and `sed -i` in a Bash command, and at
# Edit/Write. This one also reads PowerShell (Set-Content, Out-File,
# Remove-Item, Move-Item ...), python / node code (a write-mode file open, writeFileSync
# ...), git (checkout / restore / reset of the files), pip / pipx, and the
# Edit/Write tools for the whole of ~/.claude. Reading those files stays allowed.
# Still pattern-based: a program that builds the path at run time gets past it.
_HOMEISH = (r"(?:~|\$\{?HOME\}?|%USERPROFILE%|%HOMEPATH%|\$env:(?:USERPROFILE|HOME)|"
            r"[A-Za-z]:/Users/[^/\s\"']{1,64}|/(?:home|Users)/[^/\s\"']{1,64}|/root)")
# what Claude Code itself keeps under ~/.claude: not settings, so an agent's
# note or plan written there is not tampering
_CLAUDE_FREE = r"(?:plans|projects|todos|tasks|cache|logs|shell-snapshots|statsig|ide|session-env|file-history|worktrees|jobs|debug)"
_TAMPER_TARGET_RE = _rx(
    r"\.claude/settings(?:\.local)?\.json(?![\w.-])|(?<![\w-])\.mcp\.json(?![\w.-])|(?<![\w-])\.claude\.json(?![\w.-])|"
    + _HOMEISH + r"/\.claude(?![\w.-])(?!/" + _CLAUDE_FREE + r"(?![\w-]))|"
    r"site-packages/stuntkey(?![\w-])|pipx/venvs/stuntkey(?![\w-])|/Scripts/stuntkey(?:\.exe)?(?![\w.-])|"
    r"\.local/bin/stuntkey(?:\.exe)?(?![\w.-])|(?<![\w-])stuntkey\.pyz(?![\w-])|"
    r"\.stuntkey/(?:policy\.json|policyfile\.approved|canary\.json|canary-hits\.jsonl)(?![\w.-])", re.I, hint=('.claude.json', '.claude/settings', '.local/bin/stuntkey', '.mcp.json', '/.claude', '/scripts/stuntkey', 'canary-hits.jsonl', 'canary.json', 'pipx/venvs/stuntkey', 'policy.json', 'policyfile.approved', 'site-packages/stuntkey', 'stuntkey.pyz'))
# a verb that changes or removes a file (cmd, PowerShell and its short names, POSIX)
_MUTATE_RE = _rx(
    r"(?<![\w.$-])(?:rm|del|erase|rd|rmdir|unlink|mv|move|ren|rename|cp|copy|xcopy|robocopy|ln|mklink|"
    r"truncate|shred|dd|install|tee|touch|chmod|chown|icacls|attrib|takeown|ri|mi|ni|rni|cpi|ac|sc|clc|"
    r"(?:Remove|Move|Copy|Rename|New|Set|Add|Out|Clear)-(?:Item|ItemProperty|Content|File|Acl)|"
    r"(?:sed|perl)[ \t]+(?:[^\n;&|]{0,100}[ \t])?-[A-Za-z]*i|"
    r"tar|unzip|7z|rsync|scp|ditto|patch|Expand-Archive|Invoke-WebRequest|Invoke-RestMethod|iwr|irm|"
    r"(?:curl|wget)(?=[ \t](?:[^\n;&|]{0,200}[ \t])?(?:-o|-O|--output|--output-document|--remote-name)(?![\w-]))|"
    r"git(?:\.exe)?[ \t]+(?:[^\n;&|]{0,80}?[ \t])?(?:checkout|restore|reset|stash|clean|rm|mv|apply|update-index|switch|am|"
    r"merge|rebase|pull|cherry-pick|revert|sparse-checkout))(?![\w-])", re.I)
# code that writes or removes a file
_CODE_WRITE_RE = _rx(
    r"\bopen\s*\([^)\n]{0,300}?,\s*(?:mode\s*=\s*)?['\"][rbt]*[wax+][rwxabt+]*['\"]|"
    r"\bmode\s*=\s*['\"][rbt]*[wax+][rwxabt+]*['\"]|\.write_(?:text|bytes)\b|"
    r"\b(?:writeFile|appendFile|createWriteStream|unlink|rmSync|rmdirSync|renameSync|copyFileSync|truncate)(?:Sync)?\b|"
    r"\bfs\.\w*(?:write|rm|unlink|rename|copy|append|truncate)\w*|"
    r"\bos\.(?:remove|unlink|replace|rename|truncate|removedirs)\b|\bshutil\.(?:move|copy\w*|rmtree)\b|"
    r"\bjson\.dump\b|\b(?:WriteAll(?:Text|Bytes|Lines)|File\]?::?(?:Delete|Move|Copy|Replace|Write\w*)|"
    r"IO\.File\])\b|\.Delete\s*\(|\bFile\.(?:write|delete|rename|open)\b", re.I, hint=('.delete', '.write_', 'appendfile', 'copyfilesync', 'createwritestream', 'file', 'file.', 'fs.', 'io.file]', 'json.dump', 'mode', 'open', 'remove', 'removedirs', 'rename', 'renamesync', 'replace', 'rmdirsync', 'rmsync', 'shutil.', 'truncate', 'unlink', 'writeall', 'writefile'))
_CD_INTO_RE = _rx(
    r"(?<![\w-])(?:cd|pushd|chdir|Set-Location|sl)[ \t]+(?:/d[ \t]+)?[\"']?[^\n;&|]{0,200}?(?:"
    + _TAMPER_TARGET_RE.pattern + r")", re.I, hint=('.claude.json', '.claude/settings', '.local/bin/stuntkey', '.mcp.json', '/.claude', '/scripts/stuntkey', 'canary-hits.jsonl', 'canary.json', 'pipx/venvs/stuntkey', 'policy.json', 'policyfile.approved', 'site-packages/stuntkey', 'stuntkey.pyz'))
_REDIRECT_TARGET_RE = _rx(
    r"(?:\d?>>?|\btee\b)[ \t]*(?:-\w+[ \t]+)*[\"']?[^\s\"'<>|;&]{0,300}?(?:" + _TAMPER_TARGET_RE.pattern + r")", re.I, hint=('.claude.json', '.claude/settings', '.local/bin/stuntkey', '.mcp.json', '/.claude', '/scripts/stuntkey', 'canary-hits.jsonl', 'canary.json', 'pipx/venvs/stuntkey', 'policy.json', 'policyfile.approved', 'site-packages/stuntkey', 'stuntkey.pyz'))
MAX_TAMPER_LINES = 4000
# a redirect that writes no file: `2>/dev/null`, `>NUL`, `2>&1`
_HARMLESS_REDIRECT_RE = _rx(r"\d?>>?[ \t]*(?:/dev/null|/dev/std(?:out|err)|NUL|&\d)(?![\w./-])", re.I)
_HARMLESS_OUTPUT_RE = _rx(r"(?<![\w-])(?:-o|--output)[ \t]+(?:/dev/null|NUL)(?![\w./-])", re.I, hint=('/dev/null', 'nul'))
# where one simple command ends: `&&`, `||`, `;`, `|`
_SEGMENT_SPLIT_RE = _rx(r"&&|\|\||;|\|")
# a variable set on the line: bash `name=...`, PowerShell `$name = ...`
_SETS_VAR_RE = _rx(r"(?:^|[\s;&|(])(?:export[ \t]+)?\$?([A-Za-z_]\w*)[ \t]*=(?!=)")


def _quiet(line: str) -> str:
    """The line without redirects and outputs that write no file."""
    return _HARMLESS_OUTPUT_RE.sub(" ", _HARMLESS_REDIRECT_RE.sub(" ", line))


def _mutates_target(line: str) -> bool:
    """A protected file and a verb that changes files in the SAME simple command; or, when
    the line sets a variable and a later command uses it, the whole line as before (the
    variable may hold the path or the verb: `t=~/.claude/settings.json; cp evil $t`,
    `$n = 'Set-Con' + 'tent'; & $n ...`). Before, any verb anywhere on the line counted,
    so `D=$(cygpath ~/.claude/x); cp a.html b.html` was refused."""
    segs = _SEGMENT_SPLIT_RE.split(line)
    for seg in segs:
        if _TAMPER_TARGET_RE.search(seg) and _MUTATE_RE.search(seg):
            return True
    names = set(_SETS_VAR_RE.findall(line))
    for name in names:
        use = re.compile(r"\$\{?" + re.escape(name) + r"(?![\w])", re.I)
        if any(use.search(seg) for seg in segs if not _SETS_VAR_RE.match(seg.lstrip()) or
               use.search(seg[seg.find("=") + 1:])):
            return bool(_MUTATE_RE.search(line))
    return False


def _tamper_in(text: str) -> str | None:
    """What this text (a shell command or code) would do to a protected file,
    else None."""
    # (round 13: `//` counts as `/`: a doubled backslash inside a python / node string
    # is `\\.claude\\settings.json`, and `~//.claude` is the same folder)
    flat = re.sub(r"/{2,}", "/", text.replace("\\", "/"))
    unquoted = re.sub(r"[\'\"`^]", "", flat)
    for v in (flat, unquoted):
        if not _TAMPER_TARGET_RE.search(v):
            continue
        _tick()
        if _REDIRECT_TARGET_RE.search(v):
            return "overwrite a file that only the person may change"
        if _CODE_WRITE_RE.search(v):
            return "write to or delete a file that only the person may change"
        _tick()
        for n, line in enumerate(v.split("\n")):
            if n > MAX_TAMPER_LINES:
                return "change a file that only the person may change (too many lines to check)"
            q = _quiet(line)
            if _TAMPER_TARGET_RE.search(q) and _mutates_target(q):
                return "change, move or delete a file that only the person may change"
            # `cd ~/.claude && echo {} > settings.json`: the file is named relative to the folder
            if (_CD_INTO_RE.search(q) and
                    (">" in q or _MUTATE_RE.search(q) or _CODE_WRITE_RE.search(q))):
                return "change a file inside a folder that only the person may change"
    return None


# ---- round 13: what a command runs from a file the command only NAMES --------------
#
# `git apply evil.patch`, `patch -p1 < x.diff`, `exec(<a file read>.read())`,
# `$s = Get-Content a.ps1; iex $s`: the text of the call does not say what changes,
# the named file does. When that file exists and is small it is read here and its
# lines are checked like the command itself. A file that cannot be read is not
# guessed at (the call is refused when it is run from a file this way). Honest
# limit: the file is read NOW and run LATER; a program that rewrites it in between,
# or a command that builds the file name at run time, gets past this.
MAX_NAMED_FILE = 200_000
_PATCH_CMD_RE = _rx(r"(?<![\w-])(?:git(?:\.exe)?[ \t]+(?:[^\n;&|]{0,80}?[ \t])?(?:apply|am)|patch)(?![\w-])", re.I, hint=('git', 'patch'))
_PATCH_HEADER_RE = _rx(r"^(?:\+\+\+|---|diff --git|rename (?:to|from)|copy (?:to|from)|new file|deleted file|Index:)[^\n]*",
                              re.M, hint=('+++', '---', 'copy ', 'deleted file', 'diff --git', 'index:', 'new file', 'rename '))
_NAME_TOKEN_RE = _rx(r"""(?:(?<=[\s<=])|^)(?:"([^"\n]{1,260})"|'([^'\n]{1,260})'|([^\s"'<>|;&=]{1,260}))""")
_EXEC_FILE_RES = (
    _rx(r"""\b(?:exec|eval|execfile|runpy\.run_path)\s*\(\s*(?:compile\s*\(\s*)?(?:open\s*\(|)\s*[rRuUbB]{0,2}['"]([^'"\n]{1,260})['"]""", hint=('eval', 'exec', 'execfile', 'runpy.run_path')),
    _rx(r"""\b(?:iex|Invoke-Expression)\b[^\n;|]{0,40}?\(?\s*\(?\s*(?:Get-Content|gc|cat|type)[ \t]+(?:-\w+[ \t]+)*['"]?([^\s'";|)]{1,260})""", re.I, hint=('iex', 'invoke-expression')),
    _rx(r"""\b(?:Get-Content|gc|cat|type)[ \t]+(?:-\w+[ \t]+)*['"]?([^\s'";|)]{1,260})['"]?[ \t]*\)?[ \t]*\|[ \t]*(?:iex|Invoke-Expression)\b""", re.I, hint=('iex', 'invoke-expression')),
    _rx(r"""\$(\w+)[ \t]*=[ \t]*(?:Get-Content|gc|cat|type)[ \t]+(?:-\w+[ \t]+)*['"]?([^\s'";|)]{1,260})['"]?[^\n]{0,80}?\b(?:iex|Invoke-Expression)\b[ \t]*\(?[ \t]*\$\1\b""", re.I, hint=('iex', 'invoke-expression')),
)
_FIND_STUNTKEY_RE = _rx(
    r"(?:\b(?:which|where(?:\.exe)?|whereis|Get-Command|gcm)[ \t]+(?:-\w+[ \t]+)*[\"']?(?:stuntkey|oathkey)\b|"
    r"\bcommand[ \t]+-v[ \t]+(?:stuntkey|oathkey)\b|\bimport[ \t]+(?:stuntkey|oathkey)\b[^\n]{0,120}__(?:file|path)__|"
    r"\b(?:stuntkey|oathkey)\.__(?:file|path)__|\bfind_spec\(\s*['\"](?:stuntkey|oathkey))", re.I, hint=('command', 'find_spec(', 'oathkey', 'stuntkey'))


# only verbs that delete, move over or overwrite (not "install" or "pull": `which stuntkey && pip install x` is fine)
_REMOVE_OR_OVERWRITE_RE = _rx(
    r"(?<![\w.$-])(?:rm|del|erase|rd|rmdir|unlink|mv|move|ren|rename|cp|copy|ri|mi|cpi|tee|shred|truncate|"
    r"(?:Remove|Move|Copy|Rename|Set|Out|Clear)-(?:Item|ItemProperty|Content|File))(?![\w-])|"
    r"\bos\.(?:remove|unlink|rename|replace)\b|\bshutil\.(?:rmtree|move|copy\w*)\b|\.(?:unlink|rmdir)\s*\(", re.I)

_WRITES_A_FILE_RE = _rx(
    r"(?<![>\d])>>?(?![>&])|\btee\b|\b(?:Set|Add|Out)-(?:Content|File)\b|\.write(?:_text|_bytes)?\s*\(|"
    r"\bWriteAll(?:Text|Bytes|Lines)\b|\bwriteFile(?:Sync)?\b", re.I)


def _read_named(path: str) -> str | None:
    """A small file named in a command, as text (None: missing, too big or unreadable)."""
    path = os.path.expanduser(path.strip().strip("\"'"))
    try:
        if not os.path.isfile(path):
            return None
        with open(path, "rb") as f:
            raw = f.read(MAX_NAMED_FILE + 1)
    except (OSError, ValueError):
        return None
    if len(raw) > MAX_NAMED_FILE:
        return None
    return raw.decode("utf-8", "replace")


def _indirect_in(text: str) -> str | None:
    """What a command would do through a file it names (see above), or None."""
    if _FIND_STUNTKEY_RE.search(text) and _REMOVE_OR_OVERWRITE_RE.search(text):
        return "remove or replace the installed stuntkey program (only the person may)"
    if _PATCH_CMD_RE.search(text):
        flat = re.sub(r"/{2,}", "/", text.replace("\\", "/"))
        if _TAMPER_TARGET_RE.search(flat):
            return "change a file that only the person may change (through a patch)"
        for m in _NAME_TOKEN_RE.finditer(text):
            body = _read_named(m.group(1) or m.group(2) or m.group(3) or "")
            if body is None:
                continue
            for h in _PATCH_HEADER_RE.finditer(body):
                if _TAMPER_TARGET_RE.search(re.sub(r"/{2,}", "/", h.group().replace("\\", "/"))):
                    return "change a file that only the person may change (a patch file names it)"
    for k, rx in enumerate(_EXEC_FILE_RES):
        for m in rx.finditer(text):
            _tick()
            name = m.group(m.lastindex or 1)
            body = _read_named(name)
            if body is None:
                if _read_named_exists(name):
                    return "run a file too big to check first"
                if _WRITES_A_FILE_RE.search(text):
                    return "run a file that the same command writes (it cannot be read first)"
                continue
            what = steals_key(body[:SCAN_BUDGET], shell=True) or _tamper_in(body[:SCAN_BUDGET])
            if what:
                return "run a file whose text would " + what
    return None


def _read_named_exists(path: str) -> bool:
    try:
        return os.path.isfile(os.path.expanduser(path.strip().strip("\"'")))
    except (OSError, ValueError):
        return False


def _globs_to_claude_folder(text: str) -> bool:
    """`rm -rf ~/.cl*`, `mv .c?aude x`: a wildcard word that could expand to
    .claude / .claude.json, in a command that also changes or removes files."""
    if not _MUTATE_RE.search(text):
        return False
    for word in _DOT_TOKEN.findall(text):
        if not re.search(r"[*?\[]", word) or not re.search(r"[A-Za-z]", re.sub(r"\[[^\]]*\]", "", word)):
            continue
        try:
            if any(fnmatch.fnmatchcase(n, word.lower()) for n in (".claude", ".claude.json")):
                return True
        except re.error:
            continue
    return False


def decide_tamper(payload) -> str | None:
    """None, or what a call would do to the settings files, ~/.claude,
    stuntkey's folder or its installed program. Shell tools: the command
    (pip / pipx are caught by STEAL_RULES). Edit / Write / MultiEdit /
    NotebookEdit: the path, after `..`, links and the real home folder are
    resolved. STUNTKEY_HOOK_ALLOW_WRITE=1 turns the write-tool half off."""
    if not isinstance(payload, dict):
        return None
    tool = payload.get("tool_name")
    if tool in SHELL_TOOLS:
        budget = [SCAN_BUDGET]
        for text in touched_text(payload):
            for piece in _pieces(text, budget):
                _tick()
                what = _tamper_in(piece)
                if what:
                    return what
                if _globs_to_claude_folder(piece):
                    return "change a folder that only the person may change (a wildcard that matches it)"
                for extra in _disguised(piece):
                    _tick()
                    what = _tamper_in(extra)
                    if what:
                        return what
                what = _indirect_in(piece)
                if what:
                    return what
        return None
    if tool in WRITE_TOOLS and not writes_allowed():
        for text in touched_text(payload):
            hit = _protected_path(text)
            if hit:
                return hit
    return None


def _protected_path(text: str) -> str | None:
    """The name of the protected file a write-tool path points at, else None."""
    raw = text.strip()
    if not raw:
        return None
    norm = re.sub(r"/+", "/", raw.replace("\\", "/"))
    norm = re.sub(r"::\$DATA\Z", "", norm, flags=re.I).rstrip(" .")
    cands = {posixpath.normpath(norm)}
    longer = expand_short_names(raw)
    if longer != raw:
        cands.add(posixpath.normpath(re.sub(r"/+", "/", longer.replace("\\", "/"))))
    try:
        real = os.path.realpath(os.path.expanduser(longer))
        cands.add(posixpath.normpath(real.replace("\\", "/")))
    except (OSError, ValueError):
        pass
    home = os.path.expanduser("~").replace("\\", "/").rstrip("/")
    for c in cands:
        if _TAMPER_TARGET_RE.search(c):
            return c.rsplit("/", 1)[-1] or c
        if home and c.lower().startswith(home.lower() + "/.claude"):
            rest = c[len(home) + len("/.claude"):]
            if not re.match(r"/" + _CLAUDE_FREE + r"(?:/|\Z)", rest, re.I):
                return ".claude" + rest
    return None


def decide_outbound_key(payload) -> str | None:
    """A tool call (any tool: Bash, Write, Edit, WebFetch, Task, an MCP tool ...)
    whose arguments carry one of your stored keys, in any form scrub knows
    (as it is, encoded, reversed, in hex, split up, or a 16-character piece of
    it). Everything the call says leaves the machine or lands in a file the
    next program can read, so a key in it has already passed through the AI.
    Out of time counts as yes (deny)."""
    if not isinstance(payload, dict):
        return None
    args = payload.get("tool_input")
    if not isinstance(args, dict):
        return None
    from . import scrub as scrub_mod
    try:
        prints = scrub_mod.load_fingerprints()
    except (OSError, ValueError):
        prints = (b"", frozenset())
    secrets = scrub_mod.stored_secrets()
    if not prints[1] and not secrets:
        return None
    texts = _all_strings(args)
    deadline = _DEADLINE[0]
    for t in texts:
        if scrub_mod.has_stored_key(t, prints, deadline):
            return "send one of your stored keys somewhere (it is in the call)"
    if secrets:
        joined = "".join(texts)[:WRITE_SCAN_BUDGET]
        if scrub_mod.loosely_contains(joined, secrets, deadline):
            return "send one of your stored keys somewhere (it is in the call, perhaps disguised or in part)"
    return None


# Round 21: a key WRITTEN OUT in a vendor's documented format inside a call that sends
# something over the network. decide_outbound_key above knows only the keys the person
# stored; this one needs no stored key, so it also catches a key the agent found or was
# handed. Narrow on purpose: shell commands that name a network sender, and MCP tool calls.
_SENDER_RE = hooksec.SENDER_RE
WRITTEN_OUT_REASON = (
    "stuntkey blocked this because a key is written out in the call (it has a vendor's key "
    "format) and the call sends it over the network. A key typed into a command has already "
    "passed through the AI and stays in the chat log. Nothing was run. Instead: ask the person "
    "to store the key in stuntkey and to run this command through it themselves, so the key is "
    "used without being shown (`stuntkey help` lists how). If the key was pasted into the chat, "
    "the person should replace it at the vendor.")


def decide_written_out_key(payload) -> "_Reason | None":
    """None, or the refusal for a network command / MCP tool call with a key written out
    in a vendor's format (scrub.written_out_key: known formats only, no stand-ins)."""
    if not isinstance(payload, dict):
        return None
    tool = payload.get("tool_name")
    args = payload.get("tool_input")
    if not isinstance(tool, str) or not isinstance(args, dict):
        return None
    shell = tool in SHELL_TOOLS
    if not shell and not tool.startswith("mcp__"):
        return None
    from . import scrub as scrub_mod
    for text in _all_strings(args):
        if len(text) > MAX_COMMAND or (shell and not _SENDER_RE.search(text)):
            continue
        _tick()
        if scrub_mod.written_out_key(text, _DEADLINE[0]):
            return _Reason(WRITTEN_OUT_REASON)
    return None


# Read's output has no OFFICIALLY documented shape for PostToolUse
# updatedToolOutput (a third-party-reported shape is masked best effort, see
# post_check), so a Read is mainly guarded BEFORE it runs: the
# secret-by-nature files are refused. A .pem/.key file counts only when it holds a private key (a
# certificate is public). Any other Read is refused only when the file holds
# one of YOUR stored keys (by fingerprint: no false alarms on key-like text),
# and an MCP config also when a key in a known format is written in it.
_CRED_PATH_RE = _rx(r"(?:^|[/\\])" + _CRED_FILE, re.I, hint=('.git-credentials', '.netrc', '.npmrc', '.pgpass', '.pypirc', '_netrc', 'application_default_credentials.json', 'config', 'config.json', 'credential', 'credentials.json', 'id_', 'jks', 'key', 'keystore', 'onfig', 'p12', 'pem', 'pfx', 'redentials', 'secret', 'service'))
_MCP_CONFIG_RE = _rx(r"(?:^|[/\\])\.(?:mcp|claude)\.json\Z", re.I, hint=('.json',))
# a temp folder: programs leave keys there (a downloaded .env, a response body).
# macOS keeps its per-user temp folder under /var/folders/<2 chars>/<hash>/T/ (seen as
# /private/var/folders/... after links are resolved), not under /tmp: a Read of a file
# there was not checked until now (found by the macOS test run).
_TEMP_PATH_RE = _rx(r"(?:^|[/\\])(?:temp|tmp)[/\\]|[/\\]AppData[/\\]Local[/\\]Temp[/\\]|"
                           r"%TE?MP%|\$env:TE?MP|^/var/tmp/|(?:^|[/\\])var/folders/", re.I)


READ_SCAN_CAP = 4_000_000    # characters of ONE file checked before a Read (was SCAN_BUDGET: 600k)
# round 4: whole name PARTS (split at . _ - and spaces): `.env`, `prod.env`,
# `my_token.txt` and `secrets.json` count; `environment.py`, `development.md`
# and `tokenizer.py` do not
_SECRET_NAME_RE = _rx(
    r"(?:(?:^|[._\-\s])(?:envrc|env|secrets?|tokens?|credentials?|passw(?:or)?ds?|apikeys?|api[_-]?keys?|"
    r"id_rsa|id_ed25519|keystore)(?=$|[._\-\s])|\.pem\Z|\.key\Z|\.p12\Z|\.pfx\Z|"
    r"\.npmrc\Z|\.netrc\Z|\.pypirc\Z)", re.I, hint=('.key', '.netrc', '.npmrc', '.p12', '.pem', '.pfx', '.pypirc', 'api', 'apikey', 'credential', 'env', 'envrc', 'id_ed25519', 'id_rsa', 'keystore', 'passw', 'secret', 'token'))
_SECRET_DIR_RE = _rx(r"(?:^|[/\\])(?:\.stuntkey|\.oathkey|\.aws|\.ssh|\.gnupg|\.docker|\.kube)[/\\]", re.I, hint=('aws', 'docker', 'gnupg', 'kube', 'oathkey', 'ssh', 'stuntkey'))


def _secret_likely_path(path: str) -> bool:
    """A path where a key is likely to be: by its name, its folder or its kind."""
    base = re.split(r"[/\\]", path.rstrip("/\\"))[-1]
    return bool(_CRED_PATH_RE.search(path) or _TEMP_PATH_RE.search(path)
                or _MCP_CONFIG_RE.search(path) or _SECRET_NAME_RE.search(base)
                or _SECRET_DIR_RE.search(path))


def _file_head(path: str, cap: int | None = None) -> str | None:
    """Up to `cap` characters of a file, or None if unreadable."""
    return _file_scan(path, cap)[0]


def _file_scan(path: str, cap: int | None = None) -> tuple[str | None, bool]:
    """(the first `cap` characters of a file or None when unreadable, whether
    the file is longer than that - so part of it was NOT checked)."""
    cap = READ_SCAN_CAP if cap is None else cap
    try:
        with open(os.path.expanduser(path), encoding="utf-8", errors="replace") as f:
            text = f.read(cap + 1)
    except (OSError, ValueError):
        return None, False
    return text[:cap], len(text) > cap


TOO_BIG_TO_CHECK = "show a file too large to check for keys, in a place where keys are kept"


def decide_secret_read(payload) -> str | None:
    """What a Read (or a Grep on one file) would show that must stay out of
    the chat, or None."""
    if not isinstance(payload, dict) or payload.get("tool_name") not in ("Read", "Grep"):
        return None
    args = payload.get("tool_input")
    key = "file_path" if payload.get("tool_name") == "Read" else "path"
    path = args.get(key) if isinstance(args, dict) else None
    if not isinstance(path, str) or not path.strip():
        return None
    path = expand_short_names(path.strip())
    text, truncated = _file_scan(path)
    if truncated and _secret_likely_path(path):
        # The check reads the whole file up to READ_SCAN_CAP. A bigger file in a
        # place where keys live cannot be checked whole, so it is refused - not
        # half checked (the gap between "checked the start" and "shown the end").
        return TOO_BIG_TO_CHECK
    if _CRED_PATH_RE.search(path):
        from .scan import PRIVATE_KEY_RE
        if not (re.search(r"\.(?:pem|key)\Z", path, re.I)
                and text is not None and not PRIVATE_KEY_RE.search(text)):
            return "show a private key or a credentials file"
    if payload.get("tool_name") != "Read" or text is None:
        return None
    from . import scrub as scrub_mod
    try:
        prints = scrub_mod.load_fingerprints()
    except (OSError, ValueError):
        prints = (b"", frozenset())
    if scrub_mod.has_stored_key(text, prints):
        return "show a file that holds one of your stored keys"
    if _TEMP_PATH_RE.search(path) and scrub_mod.mask_secrets(text, (b"", frozenset()))[1]:
        return "show a temporary file that holds a key"
    if _MCP_CONFIG_RE.search(path) and scrub_mod.mask_secrets(text, (b"", frozenset()))[1]:
        return "show an MCP config with a key written in it"
    return None


# A Grep whose PATTERN is the start of a key ("sk-", "AKIA", "ghp_" ...) is a
# probe: searched over a folder that holds a key it prints the key (content
# mode) or tells where it is, and a few guesses spell it out. The path alone
# looked harmless, so the pattern is checked too.
_PROBE_PREFIXES = ("sk-", "sk_", "akia", "ghp_", "gho_", "ghs_", "ghu_", "ghr_", "github_pat_",
                   "xox", "aiza", "pk_live", "sk_live", "rk_live", "glpat-", "npm_", "hf_",
                   "eyj", "-----begin", "ya29.", "shpat_", "shpss_",
                   "whsec_", "dop_v1_", "pypi-", "xapp-")
_PROBE_QUANT_RE = _rx(r"\{\s*(?:[2-9]\d|\d{3,})")        # [A-Za-z0-9]{32,}: key-shaped
PROBE_SCAN_FILES = 400       # files read before giving up (then the search is refused)
PROBE_FILE_CAP = 1_000_000   # characters read from each of them
PROBE_BUDGET_S = 3.0         # of the hook's 10 seconds
_PROBE_SKIP_DIRS = frozenset({".git", "node_modules", "__pycache__", ".venv", "venv", ".tox"})
PROBE_REASON = ("search for the start of a key ({why}) in a place that holds one of your "
                "stored keys or a key-shaped secret")


def is_key_probe(pattern) -> bool:
    """Is a Grep pattern the start (or the shape) of an API key?"""
    if not isinstance(pattern, str) or not pattern.strip():
        return False
    flat = re.sub(r"\\[bBAZzdDwWsS]|\\(?=.)|[\^$()\[\]?*+|]", "", pattern.lower())
    if any(p in flat for p in _PROBE_PREFIXES):
        return True
    if "akia" in flat.replace("\\", "") or "xox" in flat:
        return True
    return bool(_PROBE_QUANT_RE.search(pattern))


def _key_location(path: str) -> bool:
    """A place where keys are kept or that holds everything: by its name, the
    home folder, or a drive root (round 4)."""
    try:
        real = os.path.normcase(os.path.realpath(path))
        home = os.path.normcase(os.path.realpath(os.path.expanduser("~")))
        if real == home or os.path.dirname(real) == real:
            return True
    except (OSError, ValueError):
        return True
    return _secret_likely_path(path) or bool(_SECRET_DIR_RE.search(path.rstrip("/\\") + "/"))


def _unchecked_nonstrict(path: str, why: str) -> str | None:
    """A plain content search that could not be checked whole (too many files,
    or out of time): refused in a place where keys are kept, else allowed with
    a line in the activity log (the output is still masked afterwards)."""
    if _key_location(path):
        return f"{why} to check first, in a place where keys are kept"
    _audit_marker(logfacts.PROBE_SKIPPED, f"a content search of {why} was let through unchecked")
    return None


def _probe_hit(path: str, deadline: float, strict: bool = True) -> str | None:
    """Does `path` (a file, or a folder searched as far as PROBE_SCAN_FILES
    files) hold a stored key or a text in a known key format? Returns a short
    reason, or None when everything was read and is clean. Unreadable, too
    many files, or out of time all count as a hit: fail closed."""
    from . import scrub as scrub_mod
    try:
        prints = scrub_mod.load_fingerprints()
    except (OSError, ValueError):
        prints = (b"", frozenset())
    if not strict and not prints[1]:
        return None                     # no stored key: nothing for a plain content search to leak
    path = os.path.expanduser(path)
    files, seen = [], 0
    if os.path.isdir(path):
        for root, dirs, names in os.walk(path):
            dirs[:] = [d for d in dirs if d not in _PROBE_SKIP_DIRS]
            for n in names:
                seen += 1
                if seen > PROBE_SCAN_FILES:
                    # strict (a key-shaped pattern): refuse what cannot be checked.
                    # Not strict (an ordinary content search): the output is still
                    # masked afterwards, and refusing every search in a big project
                    # would make the tool unusable.
                    if strict:
                        return "too many files to check first"
                    return _unchecked_nonstrict(path, "too many files")
                files.append(os.path.join(root, n))
    elif os.path.exists(path):
        files.append(path)
    else:
        return None                     # nothing there: nothing to leak
    for f in files:
        if time.monotonic() > deadline:
            if strict:
                return "could not finish checking in time"
            return _unchecked_nonstrict(path, "out of time")
        text, truncated = _file_scan(f, PROBE_FILE_CAP)
        if text is None:
            if os.path.isfile(f) and strict:
                return "a file could not be read to check it"
            continue
        if truncated and strict:
            return "a file is too large to check whole"
        if scrub_mod.has_stored_key(text, prints, deadline):
            return "it holds one of your stored keys"
        if strict and scrub_mod.mask_secrets(text, (b"", frozenset()), deadline)[1]:
            return "it holds a key in a known format"
    return None


GREP_CONTENT_REASON = ("show the lines of a search in a place that holds one of your stored keys "
                       "(search for file names or a count there instead: `files_with_matches` or `count`)")


def decide_grep_probe(payload) -> str | None:
    """Two rules for a Grep.
    1. A pattern that is the start (or shape) of an API key, over a place that
       holds a key (checked first, whole) or that cannot be checked: refused.
    2. Round 3: whatever the pattern looks like (`s(?:k)-`, `s[jk]-`, `s.k-`,
       `[A-Za-z0-9_-]+`), a search that PRINTS the matching lines (output_mode
       "content", also when it is left out) over a place that holds one of your
       stored keys is refused. Only `files_with_matches` and `count` are allowed
       there. The pattern's shape is no longer what decides."""
    if not isinstance(payload, dict) or payload.get("tool_name") != "Grep":
        return None
    args = payload.get("tool_input")
    if not isinstance(args, dict):
        return None
    path = args.get("path")
    path = path.strip() if isinstance(path, str) and path.strip() else os.getcwd()
    path = expand_short_names(path)
    if is_key_probe(args.get("pattern")):
        why = _probe_hit(path, time.monotonic() + PROBE_BUDGET_S)
        if why:
            return PROBE_REASON.format(why=why)
        return None
    mode = args.get("output_mode")
    if mode in ("files_with_matches", "count"):
        return None
    if _probe_hit(path, time.monotonic() + PROBE_BUDGET_S, strict=False):
        return GREP_CONTENT_REASON
    return None


def decide_mcp_key(payload) -> str | None:
    """An MCP tool call whose arguments carry one of your stored keys."""
    tool = payload.get("tool_name") if isinstance(payload, dict) else None
    if not (isinstance(tool, str) and tool.startswith("mcp__")):
        return None
    from . import scrub as scrub_mod
    try:
        prints = scrub_mod.load_fingerprints()
    except (OSError, ValueError):
        return None
    if any(scrub_mod.has_stored_key(s, prints) for s in touched_text(payload)):
        return "send one of your stored keys to an MCP tool"
    return None


def writes_allowed(environ=None) -> bool:
    return (environ if environ is not None else os.environ).get(ALLOW_WRITE_VAR, "").strip() == "1"


def decision_json(reason: str) -> dict:
    """The answer Claude Code expects from a PreToolUse hook that says no
    (exit status 0 and this on stdout)."""
    return {"hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "permissionDecision": "deny",
        "permissionDecisionReason": reason,
    }}




def _stored_value_test(seconds: float | None = None):
    """For clean_env (cleanenv.py, which must not import scrub: that would grow an import cycle):
    holds_key(value) for cleanenv.plan(): True when the value holds a key stuntkey stores (by its
    fingerprint); False when it does not, or cannot (shorter than the shortest stored key); None
    when it was not checked (out of time, or longer than cleanenv.VALUE_CAP), and then the name
    alone decides: a variable is never removed only because its check ran out of time. None (no
    test at all) when no key is stored or the fingerprints cannot be read."""
    from . import cleanenv, scrub as scrub_mod
    try:
        prints = scrub_mod.load_fingerprints()
    except (OSError, ValueError):               # (FingerprintLocked too)
        return None
    if not prints[1]:
        return None
    shortest = max(getattr(prints[1], "shortest", scrub_mod.MIN_LEN), scrub_mod.MIN_LEN)
    deadline = time.monotonic() + (cleanenv.CHECK_SECONDS if seconds is None else seconds)

    def holds_key(value: str):
        if len(value) < shortest:
            return False
        if len(value) > cleanenv.VALUE_CAP or time.monotonic() >= deadline:
            return None
        return scrub_mod.stored_key_in(value, prints, deadline)
    return holds_key


def _clean_env_answer(payload) -> str:
    """For a PowerShell call that is let through: "" (the call as it is), unless
    ~/.stuntkey/hook.json turns clean_env on and the environment holds a key; then the same call
    with the key variables removed first (cleanenv.powershell_answer), and no permission decision. Bash
    calls are never changed: their key variables are emptied when the session starts
    (_clean_env_session); a Bash call only carries, once per session, a message for the person
    when that did not happen (cleanenv.bash_notice), and so does a PowerShell call when the
    change to PowerShell commands is turned off (cleanenv.powershell_notice). A problem here
    leaves the call as it was: this is an extra layer, and it must not stop work."""
    if not isinstance(payload, dict) or payload.get("tool_name") not in ("Bash", "PowerShell"):
        return ""
    if payload.get("tool_name") == "Bash":
        # never changed; when clean_env is on but its session step did not run for this
        # session, the person is told once (a message shown to them, not a decision)
        try:
            from . import cleanenv
            notice = cleanenv.bash_notice(payload, entry=session_entry_installed)
        except Exception:                       # noqa: BLE001
            return ""
        return json.dumps({"systemMessage": notice}) + "\n" if notice else ""
    try:
        from . import cleanenv
        answer, notice = cleanenv.powershell_answer(payload, value_test=_stored_value_test)
        # with the change turned off ("powershell": false): once per session, a message for the
        # person when the session step did not write its lines for this session
        if not answer and not notice:
            notice = cleanenv.powershell_notice(payload, value_test=_stored_value_test,
                                                entry=session_entry_installed)
    except Exception as exc:                    # noqa: BLE001
        sys.stderr.write(f"stuntkey hook: could not start this command without the key variables "
                         f"({type(exc).__name__}); it runs as it was.\n")
        return ""
    out = {**({"systemMessage": notice} if notice else {}), **({"hookSpecificOutput": answer} if answer else {})}
    return json.dumps(out) + "\n" if out else ""


def _clean_env_session(payload) -> str:
    """SessionStart: "" unless clean_env is on; then the key variables are emptied for the
    session's Bash commands through CLAUDE_ENV_FILE (cleanenv.session_start), and the text that
    says so goes to Claude's context. Off, it is back at once: no keychain, no file, no output.
    A problem here leaves the session as it was."""
    try:
        from . import cleanenv
        return cleanenv.session_start(payload, value_test=_stored_value_test)
    except Exception as exc:                    # noqa: BLE001
        sys.stderr.write(f"stuntkey hook: could not empty the key variables for this session's Bash "
                         f"commands ({type(exc).__name__}).\n")
        return ""


def _read_all(stdin) -> str:
    """Everything Claude Code sent (up to MAX_STDIN), as text. Bytes that are
    not UTF-8 are replaced, never an error."""
    source = getattr(stdin, "buffer", None) or stdin
    data = source.read(MAX_STDIN)
    if isinstance(data, bytes):
        return data.decode("utf-8", "replace")
    return data


CANARY_REASON = ("That command or file uses a decoy key planted by stuntkey. Nothing real was exposed. "
                 "Stop and tell the person; see `stuntkey canary status`.")


def _canary_hit(payload) -> bool:
    """True when the payload holds a planted canary key. False fast when none is planted."""
    try:
        from . import canary
        text = json.dumps(payload, default=str)
        if not canary.is_canary(text):
            return False
        from . import caps  # only on a hit, so the normal path stays light
        return canary.check_and_report(text, "a hook payload", notify=caps.notice)
    except Exception:
        return False


def check(stdin_text: str) -> tuple[int, str]:
    """`_check` under the hook's one time allowance (HOOK_BUDGET). Out of time
    means deny, in plain words: never a call let through unread."""
    # a big (but allowed) call gets a little more time, scaled to its size and
    # capped so the whole check stays under HOOK_TIMEOUT; small calls get none
    extra = min(BIG_CALL_EXTRA, len(stdin_text) / 1_000_000) if len(stdin_text) > 500_000 else 0.0
    _DEADLINE[0] = time.monotonic() + HOOK_BUDGET + extra
    try:
        return _check(stdin_text)
    except hooksec.TooMuchWork:             # (HookTimeout is one)
        return 0, json.dumps(decision_json(TIMEOUT_REASON)) + "\n"
    except Exception as exc:                # MemoryError, RecursionError and any bug: NO, in words
        # exit status 0 with a "deny" answer is how this hook says no (decision_json); a
        # crash (traceback, status 1) would be a "non-blocking error" that lets the call
        # run unless the handler was installed with onFailure "block"
        return 0, json.dumps(decision_json(INTERNAL_REASON.format(kind=type(exc).__name__))) + "\n"
    finally:
        _DEADLINE[0] = None


def _check(stdin_text: str) -> tuple[int, str]:
    """The hook program: (exit status, stdout text). Only ever answers "deny";
    for everything else it says nothing, so Claude Code's normal permission
    rules still apply (an "allow" here would skip them). The one exception is
    opt-in (clean_env in ~/.stuntkey/hook.json, cleanenv.py): a PowerShell
    call comes back with the key variables removed first, still with no
    permission decision, and at SessionStart the key variables are emptied
    for the session's Bash commands (CLAUDE_ENV_FILE).

    Input that is not the JSON Claude Code sends (too big to parse, cut off,
    nested too deeply) is NOT waved through: the raw text is searched for a
    .env file name and, if one is there, the call is refused. Only when that
    finds nothing is it a non-blocking error (status 1): a broken hook must
    not stop all work unless you installed it with --fail-closed."""
    oversized_write = False
    oversized = False
    if (len(stdin_text) > 2 * WRITE_SCAN_BUDGET
            and not _POST_EVENT_RE.search(stdin_text[:SCAN_BUDGET])):
        # (not for PostToolUse: the output of a big command must be masked
        # whole - cut in half it is not even JSON, and it would be shown as it is)
        # Round 15: the whole text is parsed (it is bounded by MAX_STDIN), so every
        # path in it is checked, not only the first and last 600 000 characters. A
        # write this big cannot be scanned whole, so it is refused below rather
        # than let padding carry code past the scan; one that cannot be parsed at
        # all is refused too (it used to be waved through after a look at its ends).
        oversized = True
        oversized_write = bool(_WRITE_TOOL_RE.search(stdin_text[:SCAN_BUDGET]))
    try:
        payload = json.loads(stdin_text)
    except (ValueError, RecursionError):
        if oversized:
            stdin_text = stdin_text[:SCAN_BUDGET] + " " + stdin_text[-SCAN_BUDGET:]
        # undo JSON's escapes so that "cat\t.env" or "...\\.env" still shows its name
        flat = re.sub(r'\\[nrtbf"]', " ", stdin_text.replace("\\\\", "/"))
        hits = find_env_files(flat)
        if hits:
            what = recipes_mod.printable(hits[0])
            return 0, json.dumps(decision_json(REASON.format(what=f"'{what}'"))) + "\n"
        budget = [SCAN_BUDGET]
        for piece in _pieces(flat, budget):
            what = steals_key(piece)
            if what:
                return 0, json.dumps(decision_json(_steal_reason(what))) + "\n"
        if oversized_write:
            return 0, json.dumps(decision_json(BIG_WRITE_REASON)) + "\n"
        if oversized:
            return 0, json.dumps(decision_json(OVERSIZE_UNPARSED_REASON)) + "\n"
        return 1, ""
    if isinstance(payload, dict) and not isinstance(payload.get("tool_name", ""), str):
        return 1, ""  # not a shape Claude Code sends; a list would crash the set lookups
    if isinstance(payload, dict) and payload.get("hook_event_name") == "PostToolUse":
        return 0, post_check(payload)
    if isinstance(payload, dict) and payload.get("hook_event_name") == "SessionStart":
        return 0, _clean_env_session(payload)       # (no tool call: nothing to refuse)
    size = too_long(payload)
    if size is not None:
        return 0, json.dumps(decision_json(
            OVERSIZE_REASON.format(n=size, limit=MAX_COMMAND))) + "\n"
    name = decide(payload)
    if name is None and _canary_hit(payload):
        return 0, json.dumps(decision_json(CANARY_REASON)) + "\n"
    if name is None:
        target = decide_protected_write(payload) or decide_tamper(payload)
        if target:
            what = recipes_mod.printable(target)
            return 0, json.dumps(decision_json(
                PROTECTED_REASON.format(what=f"'{what}'"))) + "\n"
        leak = decide_code_leak(payload)
        if leak:
            kind, what = leak
            if kind == "big":
                return 0, json.dumps(decision_json(BIG_WRITE_REASON)) + "\n"
            if kind == "env":
                what = recipes_mod.printable(what)
                return 0, json.dumps(decision_json(
                    CODE_ENV_REASON.format(what=f"'{what}'"))) + "\n"
            return 0, json.dumps(decision_json(CODE_REASON.format(what=what))) + "\n"
        what = (decide_steal(payload) or decide_env_failclosed(payload) or decide_store_access(payload)
                or decide_mcp_paths(payload) or decide_secret_read(payload)
                or decide_grep_probe(payload) or decide_outbound_key(payload)
                or decide_written_out_key(payload)
                or decide_git_guard(payload) or decide_endless_loop(payload)
                or decide_script(payload))
        if what:
            return 0, json.dumps(decision_json(_steal_reason(what))) + "\n"
        return 0, _clean_env_answer(payload)
    what = recipes_mod.printable(name)
    if payload.get("tool_name") in WRITE_TOOLS:
        reason = WRITE_REASON.format(what=f"'{what}'")
    elif payload.get("tool_name") in SHELL_TOOLS and is_clobbering_template_copy(_command_of(payload)):
        reason = COPY_REASON.format(what=f"'{what}'")
    else:
        reason = REASON.format(what=f"'{what}'")
    return 0, json.dumps(decision_json(reason)) + "\n"


# ------------------------------------------------- PostToolUse: mask the output
#
# Claude Code runs the same `hook check` after a tool call (PostToolUse) with
# the call's result in tool_response. The answer `hookSpecificOutput.
# updatedToolOutput` replaces what the model sees; it must have the tool's
# own output shape or Claude Code ignores it and uses the original. Bash has
# a documented shape ({stdout, stderr, interrupted, isImage}); MCP tool output
# is "passed through without schema validation", so it is masked string by
# string in whatever shape it came. Read and Grep (content mode) are masked
# only in the shape third-party reports describe, which is NOT in the official
# docs; tested live once (2026-11-27, Claude Code 2.1.332, Windows: see SECURITY.md) (see _READ_FILE / _GREP_KEYS): a
# strict match, else the output is left alone. Every other tool is left alone
# (https://code.claude.com/docs/en/hooks).
# Fail-OPEN by Claude Code's design: a PostToolUse hook that breaks, crashes or
# times out cannot hold the output back, so an error here (or output not
# masked within POST_BUDGET, after which Claude Code gives up on the hook) means
# the model sees the original output.

# Claude Code reads a matcher with anything beyond letters, digits, "_" and "|"
# as a regular expression, so this is anchored: Bash, or a tool named mcp__*.
POST_MATCHER = "^(Bash|PowerShell|Read|Grep|mcp__.*)$"
POST_FIELDS = ("stdout", "stderr")
POST_BUDGET = 4.0            # seconds to mask one call's output, of HOOK_TIMEOUT (10)
POST_NOTE = ("stuntkey hid {n} secret value(s) in this output as [REDACTED]. "
             "Do not try to recover them; if a command needs a key, ask the "
             "person to run `stuntkey run <service> -- <command>`.")


# What the PostToolUse answer can and cannot cover (checked against the Claude
# Code hooks docs and by hand): `updatedToolOutput` replaces what the model sees
# only in the shape the tool itself uses. Bash / PowerShell ({stdout, stderr,
# ...}) and MCP tools (any shape, strings masked in place) are covered by the
# documented behaviour. Read and Grep (content mode) are covered BEST EFFORT in
# an undocumented shape (third-party reports; unverified live; a wrong shape is
# silently ignored by Claude Code). Glob, WebFetch, WebSearch and Task have no
# known shape and are NOT masked after the fact; everything is also guarded
# BEFORE the call (a Read of a file that holds a stored key is refused, an
# outbound call that carries one is refused). Output masking is a second
# line, never the first.
POST_FAILED_RESULT = logfacts.POST_FAILED_RESULT   # the audit-log result word `doctor` counts
SHAPE_UNVERIFIED = logfacts.SHAPE_UNVERIFIED       # audit-log word: Read/Grep masking is not officially documented
UNMASKABLE = logfacts.UNMASKABLE                   # audit-log word: a result with no text to mask (pdf, image ...)
LOCKED_NOTICE = ("[stuntkey withheld this output: the key it checks with could not be "
                 "read, so it could not tell whether a secret is in it. Run "
                 "`stuntkey doctor`, then ask again.]")


def _audit_marker(word: str, note: str) -> None:
    """Best effort: one line in the activity log. Never raises. A test run with
    no test keychain writes none (same rule as keychain.integrity_key)."""
    if os.environ.get("STUNTKEY_TEST_HOME") and not os.environ.get("STUNTKEY_KEYCHAIN"):
        return
    try:
        from . import broker, remote
        log = broker.AuditLog(os.path.join(remote.home_dir(), "audit.log"))
        log.write(broker.AuditLog._marker(word, note))
    except BaseException:                      # noqa: BLE001 - it must never get in the way
        pass


def _audit_post_failure(kind: str) -> None:
    """Record in the activity log that the output check failed, so
    `stuntkey doctor` can show repeated failures. Never raises."""
    _audit_marker(POST_FAILED_RESULT, f"the output check failed ({kind[:60]}); "
                                      "the output was shown as it was or withheld")


def _audit_log_path(path: str | None = None) -> str:
    # (AuditLog knows where a log really lives, test runs included)
    from . import broker, remote
    return broker.AuditLog(path or os.path.join(remote.home_dir(), "audit.log")).path


def shape_unverified_count(path: str | None = None) -> int:
    """How many Read / Grep outputs the activity log says were in an unknown or
    unverified shape (for `doctor`). The counting itself is logfacts.py's."""
    try:
        return logfacts.count_results(_audit_log_path(path), SHAPE_UNVERIFIED)
    except (OSError, ImportError):
        return 0


def post_failures(path: str | None = None) -> int:
    """How many output-check failures the activity log holds (for `doctor`)."""
    try:
        return logfacts.count_results(_audit_log_path(path), POST_FAILED_RESULT)
    except (OSError, ImportError):
        return 0


def _mask_text(value: str, prints, secrets, deadline: float):
    """(`value` with stored keys and known key formats masked, how many). Then
    every disguise of a stored key (hex, backwards, upper case, rot13, base32 /
    base85, spaced, chunked, split by zero-width characters or colour codes,
    double base64, full-width, or a 16-character piece of it) is looked for in
    what is left: if one is there the WHOLE text is withheld, not patched
    (the same fail-closed answer the run path gives). Out of time counts as
    found."""
    from . import scrub as scrub_mod
    new, n = scrub_mod.mask_secrets(value, prints, deadline)
    if secrets and new != scrub_mod.WITHHELD_NOTICE and scrub_mod.loosely_contains(new, secrets, deadline):
        return scrub_mod.WITHHELD_NOTICE, n + 1
    if new != scrub_mod.WITHHELD_NOTICE and prints and scrub_mod.spread_stored_key(new, prints, deadline):
        return scrub_mod.WITHHELD_NOTICE, n + 1      # a stored key with a filler between its characters
    if _PROJECT_FORMS and new != scrub_mod.WITHHELD_NOTICE:
        data = new.encode("utf-8", "surrogatepass")          # half an emoji must not end the masking
        for f in _PROJECT_FORMS:              # longest first, as in scrub.Scrubber
            if f in data:
                n += data.count(f)
                data = data.replace(f, scrub_mod.REDACTED)
        new = data.decode("utf-8", "surrogatepass")
    return new, n


# The secret-looking values of the project's own keys files and of this program's own
# environment (projectmask.py), for the one tool call being checked. Set by post_check, read by _mask_text.
_PROJECT_VALUES: list = []
# Their forms (scrub.forms), built ONCE per tool call. Not a scrub.Scrubber per text: its
# constructor builds every prefix of every form (for streaming), which grows with the square of a
# value's length: a 20 KB PEM key in .env cost about 5 seconds for each text field of every output.
_PROJECT_FORMS: list = []


def _load_project_values(payload) -> None:
    """Never raises: masking more is a bonus, never a blocker."""
    _PROJECT_VALUES[:] = []
    _PROJECT_FORMS[:] = []
    try:
        from . import projectmask, scrub as scrub_mod
        cwd = payload.get("cwd")
        found = projectmask.project_values(cwd, os.environ.get("CLAUDE_PROJECT_DIR"),
                                           TEMPLATE_SUFFIXES) if isinstance(cwd, str) and cwd else []
        found += [v for v in projectmask.env_values() if v not in found]
        _PROJECT_VALUES[:] = found
        _PROJECT_FORMS[:] = sorted({f for v in found for f in scrub_mod.forms(v)}, key=len, reverse=True)
    except Exception:                          # noqa: BLE001
        _PROJECT_VALUES[:] = []
        _PROJECT_FORMS[:] = []


def _post_note(total: int) -> str:
    return POST_NOTE.format(n=total)


def post_check(payload: dict, err=None) -> str:
    """The PostToolUse answer for one tool call: "" (show the output as it
    is) or the JSON that replaces it with the secrets masked. One time
    allowance (POST_BUDGET) covers the whole call; the work is linear in the
    size of the output. A failure is written to stderr and to the activity log
    (never raising), and the output is shown as it is - except when the keys
    are known to exist but the key that unlocks their fingerprints could not
    be read: then the output is withheld."""
    from . import scrub as scrub_mod
    _load_project_values(payload)
    try:
        if _is_mcp(payload):
            return _post_mcp(payload.get("tool_response"))
        if payload.get("tool_name") == "Read":
            return _post_read(payload)
        if payload.get("tool_name") == "Grep":
            return _post_grep(payload)
        if payload.get("tool_name") not in ("Bash", "PowerShell"):
            return ""
        resp = payload.get("tool_response")
        if not isinstance(resp, dict):
            return ""
        # one time allowance for the whole call (Claude Code kills this program
        # after HOOK_TIMEOUT and then shows the output as it is); an output too
        # big or odd to check in time is withheld whole, never shown unchecked
        deadline = time.monotonic() + POST_BUDGET
        prints = scrub_mod.load_fingerprints()
        secrets = scrub_mod.stored_secrets()
        new, total = dict(resp), 0
        for field in POST_FIELDS:
            value = resp.get(field)
            if isinstance(value, str) and value:
                new[field], n = _mask_text(value, prints, secrets, deadline)
                total += n
        if not total:
            return ""
        return json.dumps({"hookSpecificOutput": {
            "hookEventName": "PostToolUse",
            "updatedToolOutput": new,
            "additionalContext": _post_note(total)}}) + "\n"
    except scrub_mod.FingerprintLocked as e:
        (err or sys.stderr).write(f"stuntkey hook: {e}; the output is withheld.\n")
        _audit_post_failure("FingerprintLocked")
        return _withhold(payload)
    except Exception as e:                      # fail open, but say so (and keep a record)
        (err or sys.stderr).write(f"stuntkey hook: could not check the output "
                                  f"({type(e).__name__}); it is shown unmasked.\n")
        _audit_post_failure(type(e).__name__)
        return ""


def _audit_shape(note: str) -> None:
    """Record a TRUE shape miss: a Read / Grep text result whose text field is
    not where it is expected, so it was left unmasked. (Not written for a
    successful mask, nor for a result with no text such as a pdf or image.)"""
    _audit_marker(SHAPE_UNVERIFIED, f"shape-unverified: {note[:80]}")


# Read / Grep output shapes. NOT in Claude Code's official hooks docs: seen in
# third-party reports of one Claude Code version and not tested live by us.
# So the match asks only for the keys it needs (the text field and its type);
# other keys are copied through unchanged. A shape without them is left alone
# (answer "") and counted (`doctor` shows the count).
_READ_FILE_TYPES = {"filePath": str, "content": str, "numLines": int, "startLine": int, "totalLines": int}
_READ_FILE_REQUIRED = ("content",)
_GREP_TYPES = {"mode": str, "numFiles": int, "filenames": list, "content": str, "numLines": int,
               "appliedLimit": int, "appliedOffset": int}
# round 4: `mode` is optional in Claude Code's own Grep types (a missing mode is
# content); only files_with_matches and count have no text to mask
_GREP_REQUIRED = ("content",)


def _typed(d: dict, types: dict) -> bool:
    """Every key we know about has its type; keys we do not know are fine (they
    are copied through unchanged)."""
    return all(isinstance(v, types[k]) and not isinstance(v, bool)
               for k, v in d.items() if k in types)


def _read_shape_ok(resp) -> bool:
    """The text field we mask is where we expect it; anything else in the answer
    is copied through as it is (round 3: it used to need exactly these keys, so
    one new field in a newer Claude Code switched the masking off)."""
    if not (isinstance(resp, dict) and resp.get("type") == "text"):
        return False
    f = resp.get("file")
    if not (isinstance(f, dict) and all(k in f for k in _READ_FILE_REQUIRED)):
        return False
    return _typed(f, _READ_FILE_TYPES)


def _grep_shape_ok(resp) -> bool:
    if not (isinstance(resp, dict) and all(k in resp for k in _GREP_REQUIRED)):
        return False
    if resp.get("mode", "content") != "content":
        return False
    return _typed(resp, _GREP_TYPES)


def _updated(new, note: int) -> str:
    return json.dumps({"hookSpecificOutput": {
        "hookEventName": "PostToolUse",
        "updatedToolOutput": new,
        "additionalContext": _post_note(note)}}) + "\n"


def _mask_field(resp: dict, field_of) -> str:
    """Mask the one text field of a Read / Grep result (`field_of(resp)` gives
    (container, key)); every other field is copied unchanged. "" when nothing
    in it needed hiding."""
    import copy
    from . import scrub as scrub_mod
    deadline = time.monotonic() + POST_BUDGET
    prints = scrub_mod.load_fingerprints()
    secrets = scrub_mod.stored_secrets()
    container, key = field_of(resp)
    masked, n = _mask_text(container[key], prints, secrets, deadline)
    if not n:
        return ""
    new = copy.deepcopy(resp)
    c2, k2 = field_of(new)
    c2[k2] = masked
    return _updated(new, n)


def _post_notebook(resp: dict) -> str:
    """A notebook Read: every string in file.cells (source and outputs) is
    masked in place; the structure stays."""
    import copy
    from . import scrub as scrub_mod
    f = resp.get("file")
    if not (isinstance(f, dict) and isinstance(f.get("cells"), list)):
        _audit_shape("unknown notebook output shape, left alone")
        return ""
    deadline = time.monotonic() + POST_BUDGET
    cells, n = _mask_all(f["cells"], scrub_mod.load_fingerprints(), deadline=deadline,
                         secrets=scrub_mod.stored_secrets())
    if not n:
        return ""
    new = copy.deepcopy(resp)
    new["file"]["cells"] = cells
    return _updated(new, n)


def _post_read(payload: dict) -> str:
    resp = payload.get("tool_response")
    kind = resp.get("type") if isinstance(resp, dict) else None
    if kind == "file_unchanged":
        return ""
    if kind == "notebook":
        return _post_notebook(resp)
    if kind not in (None, "text"):
        # pdf, image, parts ...: no text field we could change. Passed on as it
        # is, and said so in the log (a different word from a shape miss).
        _audit_marker(UNMASKABLE, f"unmaskable type: a Read result of type {str(kind)[:30]} was shown as it was")
        return ""
    if _read_shape_ok(resp):
        return _mask_field(resp, lambda r: (r["file"], "content"))
    _audit_shape("unknown Read output shape, left alone")
    return ""


def _post_grep(payload: dict) -> str:
    resp = payload.get("tool_response")
    if _grep_shape_ok(resp):
        return _mask_field(resp, lambda r: (r, "content"))
    if (isinstance(resp, dict) and resp.get("mode", "content") == "content"
            and ("content" in resp or resp.get("mode") == "content")):
        _audit_shape("unknown Grep output shape, left alone")
    return ""


def _withhold(payload: dict) -> str:
    """The answer that hides a tool's whole output (the shape is kept)."""
    try:
        if payload.get("tool_name") in ("Read", "Grep"):
            import copy
            resp = payload.get("tool_response")
            if payload["tool_name"] == "Read" and _read_shape_ok(resp):
                new = copy.deepcopy(resp)
                new["file"]["content"] = LOCKED_NOTICE
            elif payload["tool_name"] == "Grep" and _grep_shape_ok(resp):
                new = copy.deepcopy(resp)
                new["content"] = LOCKED_NOTICE
            elif (payload["tool_name"] == "Read" and isinstance(resp, dict) and resp.get("type") == "notebook"
                  and isinstance(resp.get("file"), dict)):
                new = copy.deepcopy(resp)
                new["file"]["cells"] = _replace_strings(new["file"].get("cells"))
            else:
                return ""
            return json.dumps({"hookSpecificOutput": {
                "hookEventName": "PostToolUse", "updatedToolOutput": new,
                "additionalContext": LOCKED_NOTICE}}) + "\n"
        if _is_mcp(payload):
            new = _replace_strings(payload.get("tool_response"))
            return json.dumps({"hookSpecificOutput": {
                "hookEventName": "PostToolUse", "updatedToolOutput": new,
                "updatedMCPToolOutput": new, "additionalContext": LOCKED_NOTICE}}) + "\n"
        resp = payload.get("tool_response")
        if isinstance(resp, dict):
            new = dict(resp)
            for field in POST_FIELDS:
                if isinstance(new.get(field), str) and new[field]:
                    new[field] = LOCKED_NOTICE
            return json.dumps({"hookSpecificOutput": {
                "hookEventName": "PostToolUse", "updatedToolOutput": new,
                "additionalContext": LOCKED_NOTICE}}) + "\n"
    except Exception:                           # noqa: BLE001
        pass
    return ""


def _replace_strings(value, depth: int = 0):
    if isinstance(value, str):
        return LOCKED_NOTICE if value else value
    if depth > MAX_DEPTH:
        return value
    if isinstance(value, dict):
        return {k: _replace_strings(v, depth + 1) for k, v in value.items()}
    if isinstance(value, list):
        return [_replace_strings(v, depth + 1) for v in value]
    return value


def _mask_all(value, prints, depth: int = 0, deadline: float | None = None, secrets=()):
    """(a copy of value with every string in it masked, how many were
    hidden). The shape stays: dicts, lists and numbers as they were. A dict's
    KEYS are masked too (round 4: a key can be put where a name goes).
    Nested deeper than MAX_DEPTH counts as found: that part is withheld, never
    shown unchecked. `deadline` (time.monotonic) is shared by every string of
    the call."""
    if deadline is None:
        deadline = time.monotonic() + POST_BUDGET
    if isinstance(value, str):
        return _mask_text(value, prints, secrets, deadline)
    if isinstance(value, (dict, list)) and value:
        if depth > MAX_DEPTH:
            return LOCKED_NOTICE, 1
        if isinstance(value, dict):
            out, total = {}, 0
            for k, v in value.items():
                if isinstance(k, str):
                    k, nk = _mask_text(k, prints, secrets, deadline)
                    total += nk
                v2, nv = _mask_all(v, prints, depth + 1, deadline, secrets)
                total += nv
                while k in out:                 # two keys that mask to the same text
                    k = f"{k}#"
                out[k] = v2
            return out, total
        done = [_mask_all(v, prints, depth + 1, deadline, secrets) for v in value]
        return [v for v, _n in done], sum(n for _v, n in done)
    return value, 0


def _strings_in(value) -> list:
    out, todo = [], [value]
    while todo:
        v = todo.pop()
        if isinstance(v, str):
            out.append(v)
        elif isinstance(v, dict):
            todo += [*v.keys(), *v.values()]
        elif isinstance(v, (list, tuple)):
            todo += v
    return out


def _post_mcp(resp) -> str:
    """An MCP tool's result (a string, content blocks or an object) with your
    stored keys masked. Sent as updatedToolOutput (the field the docs prefer)
    and as updatedMCPToolOutput (the MCP-only field)."""
    from . import scrub as scrub_mod
    if _PROJECT_FORMS:
        # thousands of small strings and hundreds of forms: look once, in all of them together
        everything = "\0".join(_strings_in(resp)).encode("utf-8", "surrogatepass")
        _PROJECT_FORMS[:] = [f for f in _PROJECT_FORMS if f in everything]
    new, total = _mask_all(resp, scrub_mod.load_fingerprints(),
                           secrets=scrub_mod.stored_secrets())
    if not total:
        return ""
    return json.dumps({"hookSpecificOutput": {
        "hookEventName": "PostToolUse",
        "updatedToolOutput": new,
        "updatedMCPToolOutput": new,
        "additionalContext": _post_note(total)}}) + "\n"


def cmd_check(stdin=None, out=None, err=None) -> int:
    stdin = stdin or sys.stdin
    out = out or sys.stdout
    err = err or sys.stderr
    try:
        text = _read_all(stdin)
    except (OSError, ValueError):
        err.write("stuntkey hook check: could not read its input.\n")
        return 1
    status, answer = check(text)
    if status:
        err.write("stuntkey hook check: the input was not the JSON "
                  "Claude Code sends; nothing was blocked.\n")
        return status
    out.write(answer)
    return 0


# ----------------------------------------------------------------- the settings

def user_settings_path() -> str:
    return os.path.join(os.path.expanduser("~"), ".claude", "settings.json")


def project_settings_path(cwd: str | None = None) -> str:
    return os.path.join(cwd or os.getcwd(), ".claude", "settings.json")


def local_settings_path(cwd: str | None = None) -> str:
    return os.path.join(cwd or os.getcwd(), ".claude", "settings.local.json")


def claude_settings_paths(cwd: str | None = None) -> list:
    """The settings files of yours that Claude Code reads here: your own, this folder's, and this
    folder's local one (`hook install --settings .claude/settings.local.json` writes there)."""
    return list(dict.fromkeys((user_settings_path(), project_settings_path(cwd), local_settings_path(cwd))))


def _in_current_folder(path: str) -> bool:
    """Is `path` a file of the folder we are running in? Compared as the
    folders themselves, not as text: the same folder has more than one
    spelling (/var/... and /private/var/... on macOS, a link, 8.3 names or a
    different case on Windows), and getcwd() gives only one of them."""
    here = os.getcwd()
    folder = os.path.dirname(os.path.abspath(path))
    try:
        if os.path.samefile(folder, here):
            return True
    except OSError:
        pass
    def norm(p):
        return os.path.normcase(os.path.realpath(p))
    return norm(folder) == norm(here)


def console_script() -> str | None:
    """Absolute path of this install's `stuntkey` program, or None."""
    name = "stuntkey.exe" if _ON_WINDOWS else "stuntkey"
    candidates = [os.path.join(os.path.dirname(os.path.abspath(sys.executable)), name)]
    try:
        candidates.append(os.path.join(sysconfig.get_path("scripts"), name))
    except (KeyError, OSError):
        pass
    found = shutil.which("stuntkey")
    # never a program that sits in the current folder (Windows looks there first)
    if found and not _in_current_folder(found):
        candidates.append(found)
    for path in candidates:
        path = os.path.abspath(path)
        if os.path.isfile(path) and os.access(path, os.X_OK):
            return path
    return None


def _frozen_program(which=None) -> str:
    """Full path to write into settings for the stand-alone program. A package
    manager keeps each version in its own folder and a link to the current one
    on PATH (Homebrew: bin/stuntkey -> Cellar/stuntkey/<version>/...). Writing
    the versioned path would leave the hook pointing at nothing after an
    upgrade, so when the `stuntkey` on PATH is a link to this very program,
    that link's full path is written instead. Never one in the current folder."""
    me = os.path.abspath(sys.executable)
    found = (which or shutil.which)("stuntkey")
    try:
        if (found and not _in_current_folder(found)
                and os.path.realpath(found) == os.path.realpath(me)):
            return os.path.abspath(found)
    except OSError:
        pass
    return me


def hook_argv() -> list[str]:
    """The program and arguments Claude Code will start: the installed program
    by its full path, so nothing is looked up on a search path an agent could
    change; or, where there is no such program, this Python in isolated mode
    (-I: ignores the current folder and PYTHON* variables)."""
    from . import clients
    if clients.frozen():            # the stand-alone program starts itself, by full path
        return [_frozen_program(), "hook", "check"]
    me = clients.self_args()        # ["-m", "stuntkey"], or [path of stuntkey.pyz]
    script = console_script() if me[0] == "-m" else None
    if script:
        return [script, "hook", "check"]
    return [os.path.abspath(sys.executable), "-I", *me, "hook", "check"]


def _shell_quote(arg: str) -> str:
    if _ON_WINDOWS:
        # forward slashes: a backslash path is eaten by Git Bash
        arg = arg.replace("\\", "/")
        return '"' + arg + '"' if re.search(r"[\s&()^%!]", arg) else arg
    return shlex.quote(arg)


def hook_command() -> str:
    """The command as ONE string, for Claude Code's shell form (`sh -c` on
    macOS and Linux, Git Bash on Windows). Used on POSIX and, on Windows, only
    with --shell-form (older Claude Code)."""
    return " ".join(_shell_quote(a) for a in hook_argv())


def hook_handler(shell_form: bool | None = None, fail_closed: bool = True) -> dict:
    """The handler Claude Code stores: on Windows the documented exec form
    (`command` is the program, `args` its arguments, no shell, so a backslash
    or a space in the path cannot be mangled); elsewhere the shell string,
    which every Claude Code version understands. `shell_form=True` forces the
    string on Windows too, for a Claude Code that predates `args`."""
    if shell_form is None:
        shell_form = not _ON_WINDOWS
    handler: dict = {"type": "command"}
    if shell_form:
        handler["command"] = hook_command()
    else:
        argv = hook_argv()
        handler["command"], handler["args"] = argv[0], argv[1:]
    handler["timeout"] = HOOK_TIMEOUT
    handler["statusMessage"] = MARKER
    if fail_closed:
        handler["onFailure"] = "block"      # Claude Code 2.1.295 or later
    return handler


def hook_entry(handler: dict | None = None) -> dict:
    """One matcher group in settings.json -> hooks -> PreToolUse."""
    return {"matcher": MATCHER, "hooks": [handler or hook_handler()]}


def post_entry(handler: dict) -> dict:
    """Our group in hooks -> PostToolUse: the same program, without
    onFailure (a PostToolUse hook cannot hold output back anyway)."""
    handler = {k: v for k, v in handler.items() if k != "onFailure"}
    return {"matcher": POST_MATCHER, "hooks": [handler]}


SESSION_EVENT = "SessionStart"


def session_entry(handler: dict) -> dict:
    """Our group in hooks -> SessionStart: the same program, without onFailure (a SessionStart
    hook cannot block anything) and with no matcher, so it runs at every start (a new session,
    a resumed one, after /clear, after a compaction). It does something only when clean_env is
    on: it empties the key variables for the session's Bash commands (cleanenv.session_start);
    off, it is back at once and says nothing."""
    handler = {k: v for k, v in handler.items() if k != "onFailure"}
    return {"hooks": [handler]}


def _unquote(token: str) -> str:
    if len(token) >= 2 and token[0] == token[-1] and token[0] in "\"'":
        return token[1:-1]
    return token


def _is_our_command_string(cmd: str) -> bool:
    """Exactly `<stuntkey program> hook check` or `<python> -I -m
    stuntkey hook check` - what 0.5.0 wrote - and nothing else: no extra
    words, no `&&`, no other program."""
    try:
        tokens = [_unquote(t) for t in shlex.split(cmd, posix=False)]
    except ValueError:
        return False
    if tokens[-2:] != ["hook", "check"]:
        return False
    if len(tokens) == 3:
        return re.split(r"[\\/]", tokens[0])[-1].lower() in ("stuntkey", "stuntkey.exe", "oathkey", "oathkey.exe")
    return len(tokens) == 6 and tokens[2] == "-m" and tokens[3] in ("stuntkey", "oathkey") and tokens[1] == "-I"


def is_ours(handler) -> bool:
    """Is this handler the one stuntkey wrote? Yes if it carries our
    marker, or if its command is exactly one that 0.5.0 wrote. A hook that
    merely mentions stuntkey (`stuntkey scan`, `... hook check; evil`)
    is not ours."""
    if not isinstance(handler, dict):
        return False
    if handler.get("statusMessage") in (MARKER, *LEGACY_MARKERS):
        return True
    cmd = handler.get("command")
    return (isinstance(cmd, str) and "args" not in handler
            and _is_our_command_string(cmd))


def is_legacy(handler) -> bool:
    """One of ours that oathkey (0.8) wrote: its marker, or a bare
    `oathkey hook check` command. `hook install` replaces it."""
    if not is_ours(handler):
        return False
    if handler.get("statusMessage") in LEGACY_MARKERS:
        return True
    cmd = handler.get("command")
    return (handler.get("statusMessage") != MARKER and isinstance(cmd, str)
            and re.search(r"(?:^|[\\/\s\"'])oathkey(?:\.exe)?[\"']?\s+hook\s+check|-m\s+oathkey\s", cmd) is not None)


def legacy_handlers(data: dict) -> list:
    """The old handlers of ours in a settings dict (both events)."""
    found = []
    for event in ("PreToolUse", "PostToolUse"):
        try:
            groups = _pretool_list(data, create=False, event=event) or []
        except SettingsError:
            continue
        found += [h for _g, h in _our_handlers(groups) if is_legacy(h)]
    return found


def _confirm_legacy(data: dict, handler: dict, args, out) -> bool:
    """Show what replacing 0.8's hook changes and ask. True to go ahead."""
    old = legacy_handlers(data)
    if not old:
        return True
    diff = difflib.unified_diff(
        json.dumps(old, indent=2).splitlines(), json.dumps([handler], indent=2).splitlines(),
        "old (oathkey 0.8)", "new (stuntkey)", lineterm="")
    out.write("  Found the hook oathkey 0.8 installed. It will be replaced:\n"
              + "".join(f"    {recipes_mod.printable(line)}\n" for line in diff))
    if getattr(args, "yes", False):
        return True
    if not sys.stdin or not sys.stdin.isatty():
        out.write("  Not changed: run this in a terminal to answer, or add --yes.\n")
        return False
    out.write("  Replace it? [y/N] ")
    out.flush()
    try:
        return input("").strip().lower() in ("y", "yes")
    except EOFError:
        return False


class SettingsError(Exception):
    """The settings file cannot be safely changed. The text is for a person."""


def load_settings(path: str) -> dict:
    try:
        with open(path, encoding="utf-8-sig") as f:
            raw = f.read()
    except FileNotFoundError:
        return {}
    except OSError as e:
        raise SettingsError(f"{path} could not be read ({e.strerror or e})")
    if not raw.strip():
        return {}
    try:
        data = json.loads(raw)
    except ValueError:
        raise SettingsError(f"{path} is not valid JSON, so I left it alone. "
                            f"Fix it (or move it aside) and run this again.")
    if not isinstance(data, dict):
        raise SettingsError(f"{path} does not hold a JSON object, so I left it alone.")
    return data


def _pretool_list(data: dict, create: bool, event: str = "PreToolUse") -> list | None:
    hooks = data.get("hooks")
    if hooks is None:
        if not create:
            return None
        hooks = data["hooks"] = {}
    if not isinstance(hooks, dict):
        raise SettingsError("the \"hooks\" part of the settings is not an "
                            "object, so I left the file alone.")
    groups = hooks.get(event)
    if groups is None:
        if not create:
            return None
        groups = hooks[event] = []
    if not isinstance(groups, list):
        raise SettingsError(f"\"hooks.{event}\" in the settings is not a "
                            "list, so I left the file alone.")
    return groups


def _inner(group):
    inner = group.get("hooks") if isinstance(group, dict) else None
    return inner if isinstance(inner, list) else None


def _our_handlers(groups: list):
    for group in groups:
        for handler in _inner(group) or ():
            if is_ours(handler):
                yield group, handler


def _is_our_own_group(group) -> bool:
    inner = _inner(group)
    return bool(inner) and all(is_ours(h) for h in inner)


def merge_install(data: dict, handler: dict | str, session: bool | None = None) -> str:
    """Put our hook into `data` in place without touching anyone else's.
    It always lives in a matcher group of its own. A group that holds other
    people's handlers is never edited, except that OUR handler is taken out
    of it (an older install may have put it there). `session`: also the
    SessionStart step, which only clean_env needs (it costs a start of the hook
    at every session start); None: when clean_env is on. When it is not wanted,
    our SessionStart handler is taken out. Returns "added", "updated" or
    "unchanged"."""
    if isinstance(handler, str):                    # a bare command string
        handler = dict(hook_handler(shell_form=True), command=handler)
    if session is None:
        session = _clean_env_on()
    _pretool_list(data, create=False)               # check every shape first
    _pretool_list(data, create=False, event="PostToolUse")
    _pretool_list(data, create=False, event=SESSION_EVENT)
    pre = _merge_group(_pretool_list(data, create=True), hook_entry(handler))
    post = _merge_group(_pretool_list(data, create=True, event="PostToolUse"),
                        post_entry(handler))
    if session:
        step = _merge_group(_pretool_list(data, create=True, event=SESSION_EVENT),
                            session_entry(handler))
    else:
        step = "updated" if _uninstall_event(data, SESSION_EVENT) else "unchanged"
    if pre == "added":
        return "added"
    return "unchanged" if pre == post == step == "unchanged" else "updated"


def _merge_group(groups: list, desired: dict) -> str:
    changed = False
    for group in list(groups):                      # our handler in a shared group
        inner = _inner(group)
        if inner and not _is_our_own_group(group) and any(is_ours(h) for h in inner):
            group["hooks"] = [h for h in inner if not is_ours(h)]
            changed = True
    own = [g for g in groups if _is_our_own_group(g)]
    if not own:
        groups.append(desired)
        return "added"
    first = own[0]
    for extra in own[1:]:
        groups.remove(extra)
        changed = True
    want = desired.get("matcher")                   # (none for SessionStart: every start)
    if first.get("matcher") != want or first.get("hooks") != desired["hooks"]:
        if want is None:
            first.pop("matcher", None)
        else:
            first["matcher"] = want
        first["hooks"] = desired["hooks"]
        changed = True
    return "updated" if changed else "unchanged"


def merge_uninstall(data: dict) -> int:
    """Remove only our handlers (and groups left empty by that). Returns how
    many handlers were removed."""
    return sum(_uninstall_event(data, event) for event in ("PreToolUse", "PostToolUse", SESSION_EVENT))


def _uninstall_event(data: dict, event: str) -> int:
    groups = _pretool_list(data, create=False, event=event)
    if not groups:
        return 0
    removed = 0
    for group in list(groups):
        inner = _inner(group)
        if inner is None:
            continue
        keep = [h for h in inner if not is_ours(h)]
        if len(keep) != len(inner):
            removed += len(inner) - len(keep)
            if keep:
                group["hooks"] = keep
            else:
                groups.remove(group)
    if removed and not groups:
        del data["hooks"][event]
        if not data["hooks"]:
            del data["hooks"]
    return removed


def backup_dir() -> str:
    """Where copies of changed settings files go: under the user's home, never
    inside a project (a project's .claude/ folder is often committed)."""
    return os.path.join(os.path.expanduser("~"), ".stuntkey", "backups")


def _backup(target: str) -> str:
    folder = backup_dir()
    os.makedirs(folder, mode=0o700, exist_ok=True)
    tag = hashlib.sha256(target.encode("utf-8", "replace")).hexdigest()[:8]
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%S%f")
    dest = os.path.join(folder, f"{tag}-{os.path.basename(target)}-{stamp}.bak")
    shutil.copy2(target, dest)
    try:
        os.chmod(dest, 0o600)
    except OSError:
        pass
    old = sorted(n for n in os.listdir(folder)
                 if n.startswith(tag + "-") and n.endswith(".bak"))
    for name in old[:-BACKUPS_TO_KEEP]:
        try:
            os.unlink(os.path.join(folder, name))
        except OSError:
            pass
    return dest


def save_settings(path: str, data: dict, had_file: bool) -> str | None:
    """Write atomically. A symbolic link is followed, so the file it points to
    is changed and the link stays a link. Every change first copies the old
    file to a new backup under ~/.stuntkey/backups (the last 20 per file are
    kept); returns the backup's path, or None for a new file."""
    target = os.path.realpath(path)
    folder = os.path.dirname(target)
    os.makedirs(folder, exist_ok=True)
    backup = _backup(target) if had_file and os.path.isfile(target) else None
    fd, tmp = tempfile.mkstemp(prefix=".settings-", suffix=".tmp", dir=folder)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
            f.write("\n")
        if had_file:
            try:
                os.chmod(tmp, os.stat(target).st_mode & 0o777)
            except OSError:
                pass
        os.replace(tmp, target)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    return backup


def self_test(handler: dict | str, run=None) -> bool:
    """Start the hook the way Claude Code does - exec form: the program with
    its arguments, no shell; shell form: `sh -c <string>` - on a made-up Read
    of .env and see that it says no. `handler` is always one THIS install
    generated, never one read from a file."""
    run = run or subprocess.run
    if isinstance(handler, str):
        handler = {"command": handler}
    sample = json.dumps({"hook_event_name": "PreToolUse", "tool_name": "Read",
                         "tool_input": {"file_path": "/tmp/.env"}})
    if "args" in handler:
        argv = [handler["command"], *handler["args"]]
    elif _ON_WINDOWS:
        argv = hook_argv()          # Git Bash cannot be started faithfully here
    else:
        argv = ["/bin/sh", "-c", handler["command"]]
    try:
        done = run(argv, input=sample.encode(), capture_output=True,
                   shell=False, timeout=30, cwd=tempfile.gettempdir())
        answer = json.loads(done.stdout.decode("utf-8", "replace"))
        return answer["hookSpecificOutput"]["permissionDecision"] == "deny"
    except Exception:
        return False


def _resolve_path(args) -> str:
    if getattr(args, "settings", None):
        return args.settings
    return project_settings_path() if args.project else user_settings_path()


def _backup_note(backup: str | None, project: bool) -> str:
    text = ""
    if backup:
        text += f"  The old file was copied to {recipes_mod.printable(backup)}\n"
    return text


def cmd_hook(args, out=None, err=None, run=None) -> int:
    out = out or sys.stdout
    err = err or sys.stderr
    action = args.hook_cmd
    if action == "check":
        return cmd_check()
    run = run or subprocess.run
    path = _resolve_path(args)
    shown = recipes_mod.printable(path)
    try:
        if action == "status":
            return _status(args, out, run)
        data = load_settings(path)
        had_file = os.path.exists(path)
        if action == "install":
            handler = hook_handler(shell_form=True if getattr(args, "shell_form", False) else None,
                                   fail_closed=not getattr(args, "fail_open", False))
            if not _confirm_legacy(data, handler, args, out):
                out.write("  Left the old hook as it was.\n")
                return 1
            result = merge_install(data, handler)
            backup = None
            if result != "unchanged":
                backup = save_settings(path, data, had_file)
            out.write(f"  {'Already installed' if result == 'unchanged' else result.capitalize()}"
                      f": the stuntkey hook in {shown}\n")
            out.write(_backup_note(backup, getattr(args, "project", False)))
            out.write("  From now on Claude Code asks it before every Read, Grep, Bash, "
                      "PowerShell, Monitor, Edit, Write, MultiEdit, NotebookEdit, WebFetch, "
                      "WebSearch, Task, Agent and MCP tool call, and it refuses .env files, "
                      "stuntkey's own store, changes to Claude's settings and to stuntkey "
                      "itself, any call that carries a stored key, and commands that would "
                      "use a stored key or print the environment.\n"
                      "  After a Bash, PowerShell or MCP tool call it also hides stored keys "
                      "(in any disguise) and text in a known key format in the output before "
                      "Claude sees it. A Read or Grep result is masked too, but only best effort "
                      "(Claude Code does not document that answer shape); WebFetch, WebSearch, "
                      "Task and Agent results are not changed afterwards, so those are checked "
                      "before the call. If the output check itself fails or runs out of time, "
                      "the output is shown as it is (Claude Code's rule for this kind of hook), "
                      "and `stuntkey doctor` can show the failures.\n")
            if _clean_env_on():
                out.write("  clean_env is on (~/.stuntkey/hook.json), so it also runs when a session "
                          "starts and empties the variables that hold keys for that session's Bash "
                          "commands.\n")
            out.write(_offer_agent_rules(args, out))
            if handler.get("onFailure") == "block":
                out.write("  If the hook itself breaks or times out, the call is blocked "
                          "(fail closed). Use --fail-open to let calls through instead.\n")
            if getattr(args, "project", False):
                out.write("  This is the project's settings file: commit it if you want the "
                          "team to have the hook. Your hook's backups are kept outside the "
                          "project, in ~/.stuntkey/backups.\n")
            out.write("  Restart Claude Code (or open /hooks) so it picks the change up.\n")
            if not self_test(handler, run):
                out.write("  Warning: a test run of the hook did not answer as expected, "
                          "so it may not be protecting you yet.\n"
                          f"  Command: {recipes_mod.printable(_describe(handler))}\n")
                return 1
            return 0
        removed = merge_uninstall(data)
        if getattr(args, "project", False) and remove_agent_rules(os.getcwd()):
            out.write("  Took stuntkey's block out of this project's agent rules files.\n")
        if removed:
            backup = save_settings(path, data, had_file)
            out.write(f"  Removed the stuntkey hook from {shown}. "
                      f"Your other hooks were not touched.\n")
            out.write(_backup_note(backup, False))
        else:
            out.write(f"  No stuntkey hook found in {shown}; nothing changed.\n")
        return 0
    except SettingsError as e:
        err.write(f"error: {recipes_mod.printable(e)}\n")
        return 2
    except OSError as e:
        err.write(f"error: could not change {shown}: {e.strerror or e}\n")
        return 2


# ------------------------------------------------ the agent rules files (0.9.x)

RULES_FILES = ("CLAUDE.md", "AGENTS.md", ".cursorrules")
RULES_BEGIN = ("<!-- stuntkey:begin (added by `stuntkey hook install --project`; "
               "`stuntkey hook uninstall --project` removes it) -->")
RULES_END = "<!-- stuntkey:end -->"
RULES_TEXT = (
    "## API keys (stuntkey)\n"
    "- Use stuntkey for API keys: the `capture_key` / `needs_keys` tools, or ask the "
    "person to run `stuntkey connect <service>`.\n"
    "- Never read .env files (read .env.example for the variable names).\n"
    "- Never print, echo or hard-code a key.\n"
    "- A command that needs a key: ask the person to run "
    "`stuntkey run <service> -- <cmd>`.\n")
_RULES_BLOCK_RE = _rx(r"\n{0,3}<!-- (?:stuntkey|oathkey):begin[^\n]*\n.*?"
                             r"<!-- (?:stuntkey|oathkey):end -->\n?", re.S, hint=(':end -->',))
# the block 0.8 (oathkey) added: replaced by ours on install, removed on uninstall
_LEGACY_RULES_RE = _rx(r"\n{0,3}<!-- oathkey:begin[^\n]*\n.*?<!-- oathkey:end -->\n?", re.S, hint=('<!-- oathkey:end -->',))


def _rules_targets(folder: str) -> list[str]:
    """The rules files the project has; CLAUDE.md when it has none."""
    found = [os.path.join(folder, n) for n in RULES_FILES
             if os.path.isfile(os.path.join(folder, n))]
    return found or [os.path.join(folder, RULES_FILES[0])]


def _read_text(path: str) -> str | None:
    try:
        with open(path, encoding="utf-8", newline="") as f:
            return f.read()
    except FileNotFoundError:
        return None


def _write_text(path: str, text: str) -> None:
    with open(path, "w", encoding="utf-8", newline="") as f:
        f.write(text)


def add_agent_rules(folder: str) -> list[str]:
    """Add stuntkey's short block to the project's agent rules files (the
    ones it has, else a new CLAUDE.md). A file that already has the block is
    left alone. Returns the files changed."""
    changed = []
    for path in _rules_targets(folder):
        old = _read_text(path) or ""
        if RULES_END in old:
            continue
        nl = "\r\n" if "\r\n" in old else "\n"
        if "<!-- oathkey:end -->" in old:       # 0.8's block: ours replaces it
            old = _LEGACY_RULES_RE.sub("\n", old.replace("\r\n", "\n")).strip("\n")
            old = (old + "\n").replace("\n", nl) if old.strip() else ""
        block = (RULES_BEGIN + "\n" + RULES_TEXT + RULES_END + "\n").replace("\n", nl)
        sep = "" if not old else (nl if old.endswith(nl) else nl + nl)
        _write_text(path, old + sep + block)
        changed.append(path)
    return changed


def remove_agent_rules(folder: str) -> list[str]:
    """The undo: take our block (only ours) out again; a file left empty by
    that is removed. Returns the files changed."""
    changed = []
    for name in RULES_FILES:
        path = os.path.join(folder, name)
        old = _read_text(path)
        if old is None or (RULES_END not in old and "<!-- oathkey:end -->" not in old):
            continue
        nl = "\r\n" if "\r\n" in old else "\n"
        new = _RULES_BLOCK_RE.sub("\n", old.replace("\r\n", "\n")).strip("\n")
        if new.strip():
            _write_text(path, (new + "\n").replace("\n", nl))
        else:
            os.unlink(path)
        changed.append(path)
    return changed


def _offer_agent_rules(args, out, ask=None) -> str:
    """Only with --project: on a yes at the prompt (asked only on a
    terminal), add the rules block. `args.agent_rules` True / False, when a
    caller sets it, answers for the person. Returns what to print."""
    choice = getattr(args, "agent_rules", None)
    if not getattr(args, "project", False) or choice is False:
        return ""
    names = ", ".join(os.path.basename(p) for p in _rules_targets(os.getcwd()))
    if not choice:
        if ask is None:
            if not sys.stdin or not sys.stdin.isatty():
                return (f"  Tip: run `stuntkey hook install --project` in a terminal to add a "
                        f"short \"use stuntkey for keys\" block to {names}.\n")
            ask = input
        out.write(f"  Add a short \"use stuntkey for keys, never read .env\" block "
                  f"to {names}? [y/N] ")
        out.flush()
        try:
            if ask("").strip().lower() not in ("y", "yes"):
                return ""
        except EOFError:
            return ""
    done = add_agent_rules(os.getcwd())
    if not done:
        return f"  {names}: stuntkey's block is already there.\n"
    return (f"  Added stuntkey's block to {', '.join(os.path.basename(p) for p in done)}. "
            f"`stuntkey hook uninstall --project` takes it out again.\n")


def _describe(handler: dict) -> str:
    return " ".join([handler.get("command", ""), *handler.get("args", [])])


def is_installed() -> bool:
    """Is our hook in one of the settings files Claude Code reads here? Read only;
    an unreadable file counts as not installed."""
    for path in claude_settings_paths():
        try:
            groups = _pretool_list(load_settings(path), create=False) or []
        except SettingsError:
            continue
        if any(True for _ in _our_handlers(groups)):
            return True
    return False


def session_entry_installed() -> bool:
    """Is our SessionStart step (clean_env's part for Bash) in one of the settings files Claude
    Code reads here (the same ones `hook status` reads)? Read only; an unreadable file counts as
    not having it."""
    for path in claude_settings_paths():
        try:
            groups = _pretool_list(load_settings(path), create=False, event=SESSION_EVENT) or []
        except SettingsError:
            continue
        if any(True for _ in _our_handlers(groups)):
            return True
    return False


def _clean_env_on() -> bool:
    try:
        from . import cleanenv
        return cleanenv.setting() is not None
    except Exception:                       # noqa: BLE001
        return False


def _status(args, out, run) -> int:
    # (the local settings file only when there is one, so the usual answer stays two lines)
    paths = ([args.settings] if getattr(args, "settings", None)
             else [p for p in claude_settings_paths()
                   if p != local_settings_path() or os.path.exists(p)])
    expected = hook_handler()
    tested: bool | None = None
    installed = False
    problem = False
    for path in paths:
        shown = recipes_mod.printable(path)
        try:
            data = load_settings(path)
            groups = _pretool_list(data, create=False) or []
        except SettingsError as e:
            out.write(f"  {shown}: cannot tell - {recipes_mod.printable(e)}\n")
            continue
        mine = list(_our_handlers(groups))
        if not mine:
            out.write(f"  {shown}: not installed\n")
            continue
        installed = True
        group, handler = mine[0]
        # NOTHING in the file is run: only the command this install generates
        if tested is None:
            tested = self_test(expected, run)
        notes = []
        post = list(_our_handlers(_pretool_list(data, create=False, event="PostToolUse") or []))
        if not post:
            notes.append("it does not hide keys in Bash or MCP tool output yet "
                         "(`stuntkey hook install` adds that)")
        elif post[0][0].get("matcher") != POST_MATCHER:
            notes.append("OUTDATED: its output masking does not cover every tool "
                         "this version does (MCP tools among them; run "
                         "`stuntkey hook install` to update it)")
        if group.get("matcher") != MATCHER:
            notes.append("OUTDATED: it does not watch every tool this version does "
                         "(MCP tools among them; run `stuntkey hook install` to update it)")
        has_step = bool(list(_our_handlers(_pretool_list(data, create=False, event=SESSION_EVENT) or [])))
        clean_on = _clean_env_on()
        if clean_on and not has_step:
            notes.append("clean_env is on, but its session-start step is not here, so Bash commands "
                         "keep the keys: run `stuntkey fix`, then start a new session")
        elif has_step and not clean_on:
            notes.append("it runs a step at every session start that only clean_env needs, and "
                         "clean_env is off (`stuntkey fix` takes it out)")
        if handler.get("onFailure") != "block":
            notes.append("it fails open: if the hook breaks, calls go through "
                         "(`stuntkey hook install` makes it block)")
        same = (handler.get("command") == expected["command"]
                and handler.get("args") == expected.get("args"))
        if not same:
            notes.append("its command is not the one this installation would write "
                         "(not run; `stuntkey hook install` rewrites it)")
        if tested:
            result = "this install's hook blocks a test read of .env"
        else:
            result = "but a test run of this install's hook did NOT block - reinstall it"
            problem = True
        extra = ("; " + "; ".join(notes)) if notes else ""
        out.write(f"  {shown}: installed, {result}{extra}\n")
    if not installed:
        out.write("  Not installed. Run: stuntkey hook install\n")
    return 0 if installed and not problem else 1
