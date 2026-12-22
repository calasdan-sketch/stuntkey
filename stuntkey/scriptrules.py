"""What scriptguard.py and scriptcode.py share: whose key a name is, which server a
command names, and the two refusals. It reads no file and imports neither of them."""
from __future__ import annotations

import re

from . import hookcmd, keyhosts
from .hooksec import lazy_re as _rx

ENV_FILE = ".env file"         # the "name" of a secret that is a whole keys file
ALL_VARS = "every variable"
TEXT_MAX = 4_000               # of a variable's text: `a=$a$a` forty times is a memory bomb

SENDERS = frozenset({"curl", "wget", "http", "https", "xh", "curlie", "nc", "ncat", "netcat", "socat", "telnet"})
_RAW_SENDERS = frozenset({"nc", "ncat", "netcat", "telnet"})
# a variable whose name ends like a key's; not CACHE_KEY, PUBLIC_KEY, S3_KEY ...
_KEY_NAME_RE = _rx(
    r"(?:\A|_)(?:API_?KEY|SECRET(?:_ACCESS)?_KEY|PRIVATE_KEY|TOKEN|SECRET|PASSWORD|PASSWD)(?:_\d+)?\Z")
_NOT_KEY_RE = _rx(r"(?:\A|_)(?:PUBLIC|PUBLISHABLE|CSRF|XSRF|CACHE|NEXT|PAGE|MAX|PAD|EOS|BOS)_", re.I)
# `$NAME`, `${NAME}`, `${NAME:-x}`, `$env:NAME`, `%NAME%`; not `${#NAME}`, `${NAME:+set}`, `${NAME:0:4}`
VAR_RE = _rx(r"\$env:(?P<ps>\w+)|\$\{(?P<br>[A-Za-z_]\w*)(?P<mod>[^}]*)\}|\$(?P<pl>[A-Za-z_]\w*)|"
                     r"%(?P<bat>[A-Za-z_]\w*)%|\bprintenv[ \t]+(?P<pe>[A-Za-z_]\w*)", re.I)
CUT_RE = _rx(r":?\+|:[ \t]*-?\d")
_BARE_HOST_RE = _rx(r"(?:[A-Za-z0-9](?:[\w-]*[A-Za-z0-9])?\.)+[A-Za-z]{2,}(?::\d+)?(?:/\S*)?\Z")
# curl / wget options whose next word is a value, not the address
_VALUE_OPTS = frozenset({
    "-H", "--header", "-d", "--data", "--data-raw", "--data-binary", "--data-urlencode", "--data-ascii", "--json",
    "-F", "--form", "--form-string", "-u", "--user", "-X", "--request", "-o", "--output", "-e", "--referer", "-A",
    "--user-agent", "-b", "--cookie", "-c", "--cookie-jar", "-T", "--upload-file", "-w", "--write-out", "-m",
    "--max-time", "--connect-timeout", "--retry", "--retry-delay", "-x", "--proxy", "--cacert", "--cert", "--key",
    "-K", "--config", "--resolve", "--connect-to", "--oauth2-bearer", "--post-data", "--post-file", "--body-data",
    "--body-file", "--method", "-O", "-P", "-t", "--tries", "--timeout", "--password", "-a", "--auth", "-p", "-q"})
_VALUELESS = frozenset({"-O"})           # curl's -O takes nothing; wget's does (and its value is no address)


class Refuse(Exception):
    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


_ALLOW_HINT = ("If {host} is the person's own server or gateway, they can allow it by adding it to "
               "\"key_hosts\" in ~/.stuntkey/hook.json.")


def _shown(text: str, limit: int = 80) -> str:
    text = re.sub(r"[^\x20-\x7e]", "?", text)
    return text if len(text) <= limit else text[:limit - 3] + "..."


def _place(where: str) -> str:
    return f"{_shown(where)}, which this command runs, would" if where else "it would"


def refuse_send(name: str, host: str, where: str, line: int) -> None:
    host = _shown(host)
    at = f" (line {line})" if where and line else ""
    if name in (ENV_FILE, ALL_VARS):
        what = "a whole .env file" if name == ENV_FILE else "every environment variable, keys included,"
        raise Refuse(
            f"stuntkey blocked this because {_place(where)} send {what} to {host}{at}. Nothing was run. "
            "Instead: send only the settings that server needs, without the keys. " + _ALLOW_HINT.format(host=host))
    service, domains = keyhosts.OWNERS[name]
    raise Refuse(
        f"stuntkey blocked this because {_place(where)} send {name}, the {service} key, to {host}{at}, which is "
        f"not {service}. Nothing was run. Instead: send that key only to {domains[0]}, or call the stuntkey tool "
        "`call_api`, which adds the key itself. " + _ALLOW_HINT.format(host=host))


def refuse_print(what: str, where: str, line: int) -> None:
    at = f" (line {line})" if line else ""
    raise Refuse(
        f"stuntkey blocked this because {_place(where)} print {what}{at}. What a program prints goes into the chat "
        "and stays in the session's saved transcript. Nothing was run. Instead: have the script use the key without "
        "printing it (print the variable's NAME, or whether it is set), then run it again.")


def key_named(name: str) -> bool:
    return name in keyhosts.OWNERS or bool(_KEY_NAME_RE.search(name) and not _NOT_KEY_RE.search(name))


class Vars:
    """What a shell script's variables hold, as far as its text says."""

    def __init__(self):
        self.text: dict = {}           # name -> literal text
        self.holds: dict = {}          # name -> set of secret names it was filled from
        self.loads_env = False         # the script reads a .env file into its variables

    def expand(self, word: str) -> str:
        def put(m):
            name = m.group("br") or m.group("pl")
            if not name or (m.group("mod") or ""):
                return m.group()
            return self.text.get(name, m.group())
        return VAR_RE.sub(put, word)[:TEXT_MAX] if "$" in word else word


def targets(words, v: Vars) -> list:
    """The servers a sender's words name, as far as the text says."""
    name = hookcmd._basename(words[0])
    args = [v.expand(w.plain) for w in words[1:]]
    if name in _RAW_SENDERS:
        for a in args:
            if not a.startswith("-") and re.fullmatch(r"[\w.\-]+", a) and not a.isdigit():
                return [a.lower().rstrip(".")]
        return []
    if name == "socat":
        return [m.group(1).lower() for a in args
                for m in [re.match(r"(?:TCP|SSL|OPENSSL|UDP)\d?(?:-CONNECT)?:([\w.\-]+):", a, re.I)] if m]
    out, value_next, first = [], False, True
    for a in args:
        if value_next:
            value_next = False
            continue
        if a.startswith("-"):
            if a.startswith("--url="):
                a = a[6:]
            else:
                value_next = a in _VALUE_OPTS and not (name == "curl" and a in _VALUELESS)
                continue
        host = keyhosts.host_of(a)
        if host is None and "://" not in a and _BARE_HOST_RE.match(a) and first:
            host = re.split(r"[:/]", a, maxsplit=1)[0].lower()
        if host:
            out.append(host)
            first = False
    return out
