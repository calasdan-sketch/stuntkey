"""Round 21: refuse a shell loop that has no end and no pause and calls a remote server.

`while true; do curl https://api.example.com/...; done` and
`until curl -sf https://api.example.com; do :; done` keep calling until someone
stops them. Against a paid API that is a bill; against any server it is a flood.
Spending caps (the `caps` command) stop it for calls made through stuntkey; this
stops the plain shell form before it starts, with the hook alone.

Refused only when ALL of these hold, so everyday loops pass:
  * the loop has no end: `while true`, `while :`, `while [ 1 ]`, `for ((;;))`,
    `until <a network command>` / `while ! <a network command>`, or PowerShell
    `while ($true)`;
  * the condition or the body calls a server by a literal http(s) address that is
    not this computer (localhost, 127.x, ::1, 0.0.0.0, host.docker.internal);
  * nothing in it pauses or leaves: no `sleep`, `Start-Sleep`, `break`, `exit`,
    `return`, and the command does not run under `timeout`.

What it does NOT see (plain list): an address held in a variable, a loop inside a
script file or another language, a loop with a `sleep 0`. It is a seat belt for
the common shell mistake, not a spending limit: caps are the limit.

Off with the rest of the guard: STUNTKEY_GUARD=off (hookguard.level), which only
the person can set.
"""
from __future__ import annotations

import re

MAX_LEN = 20_000

_QUOTED_RE = re.compile(r"(?<!-c)(?<!-c )(?<!-Command )'[^'\n]{0,2000}'")
_TIMEOUT_RE = re.compile(r"(?:^|[\s;&|(])(?:g?timeout)\s+(?:-\S+\s+)*\d")
_HEADS = (
    re.compile(r"\bwhile\s+(?:true|:|1|\[\s*1\s*\]|\[\[\s*1\s*\]\]|\(\(\s*1\s*\)\))\s*(?:;|\n)\s*do\b(?P<body>.*?)(?:\bdone\b|\Z)", re.S),
    re.compile(r"\bfor\s*\(\(\s*;\s*;\s*\)\)\s*(?:;|\n)?\s*do\b(?P<body>.*?)(?:\bdone\b|\Z)", re.S),
    # a condition that is itself a command: `until curl ...`, `while ! curl ...`
    re.compile(r"\b(?:until\s+|while\s+!\s*)(?P<cond>[^;\n]{0,2000}?)\s*(?:;|\n)\s*do\b(?P<body>.*?)(?:\bdone\b|\Z)", re.S),
    re.compile(r"\bwhile\s*\(\s*(?:\$true|1)\s*\)\s*\{(?P<body>[^}]*)\}?", re.S | re.I),
)
_NET_RE = re.compile(r"(?<![\w-])(?:curl|wget|http|https|xh|Invoke-WebRequest|iwr|Invoke-RestMethod|irm)(?:\.exe)?(?![\w-])", re.I)
_URL_RE = re.compile(r"https?://(\[[0-9a-fA-F:]+\]|[^\s/:'\"$`<>|;&)]+)", re.I)
_LOCAL_RE = re.compile(r"^(?:localhost|127(?:\.\d{1,3}){3}|0\.0\.0\.0|\[::1\]|host\.docker\.internal|[\w-]+\.localhost)$", re.I)
_PAUSE_RE = re.compile(r"(?<![\w-])(?:sleep|Start-Sleep|break|exit|return)(?![\w-])", re.I)

REASON = (
    "stuntkey blocked this because it is a loop with no end and no pause that calls a remote "
    "server ({host}). It would keep calling until someone stops it, which can run up a bill or "
    "flood the service. Nothing was run. Instead: give the loop an end (`for i in 1 2 3`), or a "
    "pause and a way out (`sleep 2`, `break`), or run it under `timeout 60`. A spending cap "
    "(the person sets one with stuntkey's `caps` command) limits a key whatever the code does. "
    "(The person can change this: STUNTKEY_GUARD=off.)")


def _remote_host(text: str) -> str | None:
    """The first server named by a literal address that is not this computer."""
    for m in _URL_RE.finditer(text):
        host = m.group(1)
        if not _LOCAL_RE.match(host):
            return host
    return None


def check(text: str) -> str | None:
    """None, or the full refusal for an endless, pause-free loop that calls a remote server."""
    if len(text) > MAX_LEN or "://" not in text:
        return None
    low = text.lower()
    if "while" not in low and "until" not in low and "for" not in low:
        return None
    text = _QUOTED_RE.sub("''", text)            # 'words that only mention a loop' are not a loop
    if _TIMEOUT_RE.search(text):
        return None
    for rx in _HEADS:
        for m in rx.finditer(text):
            groups = m.groupdict()
            cond, body = groups.get("cond") or "", groups.get("body") or ""
            if "cond" in groups and not _NET_RE.search(cond):
                continue                          # `until [ -f done.txt ]`: it ends by itself
            part = cond + "\n" + body
            if _PAUSE_RE.search(part) or not _NET_RE.search(part):
                continue
            host = _remote_host(part)
            if host:
                return REASON.format(host=host[:80])
    return None
