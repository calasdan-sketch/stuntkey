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
# half of a pair that is meant to be seen (it stands in sign-in addresses): not a secret by itself
_SHOWN_ID_RE = _rx(r"_(?:CLIENT|APP|ACCOUNT|ACCESS_KEY)_S?ID\Z")
# `$NAME`, `${NAME}`, `${NAME:-x}`, `$env:NAME`, `%NAME%`; not `${#NAME}`, `${NAME:+set}`, `${NAME:0:4}`
VAR_RE = _rx(r"\$env:(?P<ps>\w+)|\$\{(?P<br>[A-Za-z_]\w*)(?P<mod>[^{}\n]{0,200})\}|\$(?P<pl>[A-Za-z_]\w*)|"
             r"%(?P<bat>[A-Za-z_]\w*)%", re.I)
# what leaves only a part of the value: `:+set`, `:0:4`, `%%-*`, `##*-`, `//?/*`
CUT_RE = _rx(r":?\+|:[ \t]*-?\d|%%?[^}]*\*|##?[^}]*\*|//?[?.\[]")
_NAME_RE = _rx(r"[A-Za-z_][A-Za-z0-9_]{0,63}\Z")
_BARE_HOST_RE = _rx(r"(?:[A-Za-z0-9](?:[\w-]*[A-Za-z0-9])?\.)+[A-Za-z]{2,}(?::\d+)?(?:/\S*)?\Z")
_LITERAL_IP_RE = _rx(r"\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?(?:/\S*)?\Z")
# options whose next word is a value, not the address
_CURL_SHORT = "AbcCdDeEFHKmoPQrtTuUwxXyYz"
_WGET_SHORT = "aAeiBDIlOoPQRtTUwX"
_VALUE_OPTS = frozenset((
    "--header --data --data-raw --data-binary --data-urlencode --data-ascii --json --form --form-string --user "
    "--request --output --referer --user-agent --cookie --cookie-jar --upload-file --write-out --max-time "
    "--connect-timeout --retry --retry-delay --retry-max-time --proxy --cacert --capath --cert --cert-type --key "
    "--key-type --config --resolve --connect-to --oauth2-bearer --post-data --post-file --body-data --body-file "
    "--method --tries --timeout --password --auth --dump-header --stderr --noproxy --doh-url --netrc-file --socks5 "
    "--socks4 --socks5-hostname --socks4a --preproxy --proxy-user --proxy-header --etag-save --etag-compare "
    "--output-dir --trace --trace-ascii --range --limit-rate --max-redirs --max-filesize --interface --ciphers "
    "--output-document --output-file --directory-prefix --load-cookies --save-cookies --wait --quota --accept "
    "--reject --domains --http-user --http-password --aws-sigv4 --variable --session --auth-type --unix-socket "
    "--pass --pinnedpubkey --url-query --time-cond --speed-limit --speed-time --keepalive-time").split())
# the options that say where the ANSWER goes: their value is not sent
_ANSWER_OPTS = frozenset({"--output", "--dump-header", "--stderr", "--trace", "--trace-ascii", "--cookie-jar",
                          "--output-dir", "--etag-save", "--output-document", "--output-file", "--directory-prefix",
                          "--save-cookies", "--write-out"})


class Refuse(Exception):
    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


_ALLOW_HINT = ("If {host} is the person's own server or gateway, they can allow it themselves: put "
               "{{\"key_hosts\": [\"{host}\"]}} in the file ~/.stuntkey/hook.json (make the file if it is not "
               "there).")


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
        f"stuntkey blocked this because {_place(where)} print {_shown(what)}{at}. What a program prints goes into the chat "
        "and stays in the session's saved transcript. Nothing was run. Instead: have the script use the key without "
        "printing it (print the variable's NAME, or whether it is set), then run it again.")


def key_named(name: str) -> bool:
    """Does a variable of this name hold a key? Only a plain name: text from a script that
    is not one must never reach a message."""
    if not _NAME_RE.match(name) or _SHOWN_ID_RE.search(name):
        return False
    return name in keyhosts.OWNERS or bool(_KEY_NAME_RE.search(name) and not _NOT_KEY_RE.search(name))


def names_in(text: str) -> list:
    """The variables a text uses whole, in order (`$X`, `${X:-y}`, `$env:X`, `%X%`)."""
    out: list = []
    for m in VAR_RE.finditer(re.sub(r"\\\$", " ", text) if "\\$" in text else text):
        if m.group("br") and CUT_RE.match(m.group("mod") or ""):
            continue
        name = m.group("ps") or m.group("br") or m.group("pl") or m.group("bat")
        if name not in out:
            out.append(name)
    return out


def line_of(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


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


def _options(name: str, args: list) -> list:
    """[(word, what it is)] for the arguments of curl, wget and the like: "option", "address"
    (a word that stands by itself), or the option whose value it is, spelled long."""
    short = _CURL_SHORT if name in ("curl", "curlie") else _WGET_SHORT if name == "wget" else "asAopX"
    answer = {"curl": {"o": "--output", "D": "--dump-header", "c": "--cookie-jar", "w": "--write-out"},
              "wget": {"O": "--output-document", "o": "--output-file", "P": "--directory-prefix"}}.get(name, {})
    out, value_of = [], ""
    for a in args:
        if value_of:
            out.append((a, value_of))
            value_of = ""
        elif a.startswith("--"):
            opt, eq, value = a.partition("=")
            if eq:
                out.append((value, opt))
            else:
                out.append((a, "option"))
                value_of = opt if opt in _VALUE_OPTS or opt == "--url" else ""
        elif a.startswith("-") and len(a) > 1:
            k = next((k for k, letter in enumerate(a[1:], 1) if letter in short), 0)
            what = answer.get(a[k], "-" + a[k]) if k else "option"
            if k and k + 1 < len(a):                 # -ofile, -d"text"
                out.append((a[k + 1:], what))
            else:
                out.append((a, "option"))
                value_of = what if k else ""
        else:
            out.append((a, "address"))
    return out


def sent_words(name: str, words: list) -> list:
    """The words of a sender's command without those that only say where the answer goes."""
    kinds = _options(name, [w.plain for w in words[1:]])        # one entry for each word
    return [w for w, (_a, what) in zip(words[1:], kinds) if what not in _ANSWER_OPTS]


def targets(words, v: Vars) -> list:
    """The servers a sender's words name, as far as the text says."""
    name = hookcmd.basename(words[0])
    args = [v.expand(w.plain) for w in words[1:]]
    if name in _RAW_SENDERS:
        for a in args:
            if not a.startswith("-") and re.fullmatch(r"[\w.\-]+", a) and not a.isdigit():
                return [a.lower().rstrip(".")]
        return []
    if name == "socat":
        return [m.group(1).lower() for a in args
                for m in [re.match(r"(?:TCP|SSL|OPENSSL|UDP)\d?(?:-CONNECT)?:([\w.\-]+):", a, re.I)] if m]
    kinds = _options(name, args)
    out = [h for a, what in kinds if what in ("address", "--url") for h in [keyhosts.host_of(a)] if h]
    if out or any("://" in a for a in args):
        return out
    for a, what in kinds:                            # `curl example.com/x`: no https:// in front
        if what in ("address", "--url") and (_BARE_HOST_RE.match(a) or _LITERAL_IP_RE.match(a)):
            return [re.split(r"[:/]", a, maxsplit=1)[0].lower()]
    return []
