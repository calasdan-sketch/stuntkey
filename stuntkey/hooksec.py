"""Round 15 (security): shell syntax the hook's name rules do not model.

Bash can build a file name out of pieces that vanish before the program runs:
`.e\\nv`, `.e${x}nv`, `.e$@nv`, `.e$(:)nv`, `.${x:-env}`, `$'.stuntkey'`,
`.stunt{key,x}`. This module undoes those the way bash would (resolve_shell,
brace_variants, fold_literals), so the ordinary name rules in hook.py can read
the result, and it marks what cannot be worked out (a command substitution, a
variable set from one) with a sentinel so the caller can FAIL CLOSED: refuse
a reader of a file whose name is only known at run time, but only in a folder
that really holds a .env file (so `echo $HOME`, `git status` and `pytest` stay
untouched).

Still pattern-based and only ever a speed bump: a program that builds the name
from a file, the network or a computation the text does not show gets past
it. (Said plainly in SECURITY.md.) Pure standard library, no import of hook.py.
"""
from __future__ import annotations

import fnmatch
import ntpath
import os
import posixpath
import re
import time

class TooMuchWork(Exception):
    """A command took more checking than the hook allows (time or number of things
    to look at). The hook then answers NO (deny), never "let it through"."""


DEADLINE: list = [None]      # a time.monotonic() value while a check runs, else None (hook.check sets it)
MAX_BRACE_GROUPS = 12        # `{a,b}` groups in one command before it is refused unexpanded
MAX_MATCHES = 200            # most commands of one kind (find, cd, ls ...) looked at in one call


def tick() -> None:
    """Called between the steps of a loop over a command's parts."""
    d = DEADLINE[0]
    if d is not None and time.monotonic() > d:
        raise TooMuchWork


def cap(n: int) -> int:
    """Fail closed when a command holds more of one kind of part than any
    ordinary command does (a pathological one is refused, not examined)."""
    if n > MAX_MATCHES:
        raise TooMuchWork
    return n


_FOLD_LAST = [None, ""]     # the text last folded and its folded form (the same text is asked of many rules)
ALL_LAZY: list = []          # every LazyRegex made (the tests check each hint against its pattern)


def _fold(text: str) -> str:
    """The text as the regex engine's ignore-case matching sees ASCII: casefold
    (K Kelvin -> k, long s -> s) and the dotless i -> i."""
    if _FOLD_LAST[0] is text:
        return _FOLD_LAST[1]
    folded = text.casefold().replace("\u0131", "i")
    _FOLD_LAST[0] = text
    _FOLD_LAST[1] = folded
    return folded


class LazyRegex:
    """A pattern that is compiled the first time it is used, not when the module
    loads. The hook starts a new Python for every tool call and has ~230 patterns;
    an ordinary command touches a fraction of them, so compiling on first use
    keeps the start-up short without any precompiled data to trust.

    `hint` is an optional tuple of lower-case ASCII strings of which at least one
    MUST appear (ignoring case) in any text the pattern matches; a text with none
    of them cannot match, so it is answered "no match" without compiling or running
    the pattern. Each hint is derived from the pattern by scripts/gen_hook_hints.py
    and tests/test_r20_hook_qa.py re-derives and compares every one, so an edited
    pattern with a stale hint fails the test run."""
    __slots__ = ("pattern", "_flags", "_c", "hint")

    def __init__(self, pattern: str, flags: int = 0, hint=None):
        self.pattern = pattern
        self._flags = flags
        self._c = None
        self.hint = hint
        ALL_LAZY.append(self)

    def _get(self):
        c = self._c
        if c is None:
            c = self._c = re.compile(self.pattern, self._flags)
        return c

    def _possible(self, text) -> bool:
        hint = self.hint
        if hint is None or not isinstance(text, str):
            return True
        folded = _fold(text)
        for h in hint:
            if h in folded:
                return True
        return False

    def search(self, text, *a, **k):
        if not self._possible(text):
            return None
        return self._get().search(text, *a, **k)

    def match(self, text, *a, **k):
        if not self._possible(text):
            return None
        return self._get().match(text, *a, **k)

    def fullmatch(self, text, *a, **k):
        if not self._possible(text):
            return None
        return self._get().fullmatch(text, *a, **k)

    def finditer(self, text, *a, **k):
        if not self._possible(text):
            return iter(())
        return self._get().finditer(text, *a, **k)

    def findall(self, text, *a, **k):
        if not self._possible(text):
            return []
        return self._get().findall(text, *a, **k)

    def sub(self, *a, **k):
        return self._get().sub(*a, **k)

    def subn(self, *a, **k):
        return self._get().subn(*a, **k)

    def split(self, *a, **k):
        return self._get().split(*a, **k)

    def __getattr__(self, name):          # flags, groups, groupindex, scanner
        return getattr(self._get(), name)


def lazy_re(pattern: str, flags: int = 0, hint=None) -> LazyRegex:
    return LazyRegex(pattern, flags, hint)


_rx = lazy_re

UNKNOWN = "\x00"          # something bash works out at run time (a command substitution)
BUILT = "\x01"            # ... and it is built by decoding / echoing / printing (base64 -d, printf)
MAX_VARIANTS = 12

# ------------------------------------------------------------------ resolving

_ANSI_RE = _rx(r"\$'((?:[^'\\]|\\.)*)'", re.S)
_ESC_RE = _rx(r"\\(?:x([0-9a-fA-F]{1,2})|u([0-9a-fA-F]{4})|([0-7]{1,3})|(.))", re.S)
_ESC_MAP = {"a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b", "f": "\f", "n": "\n", "r": "\r",
            "t": "\t", "v": "\v", "\\": "\\", "'": "'", '"': '"', "?": "?"}
# a program that sends something over the network (hook.py and scriptguard.py)
SENDER_RE = _rx(r"(?<![\w-])(?:curl|wget|http|https|xh|nc|ncat|netcat|socat|scp|sftp|ftp|"
                r"Invoke-WebRequest|iwr|Invoke-RestMethod|irm)(?:\.exe)?(?![\w-])", re.I, hint=None)
_PARAM_RE = _rx(r"\$\{([^{}]*)\}")
_NAME = r"[A-Za-z_][A-Za-z0-9_]{0,60}"
_NAMEONLY_RE = _rx(r"(" + _NAME + r")\Z")
_DEFAULT_RE = _rx(r"(" + _NAME + r")(:?)([-=+?])(.*)\Z", re.S)
_SLICE_RE = _rx(r"(" + _NAME + r"):\s*(-?\d+)\s*(?::\s*(-?\d+)\s*)?\Z")
_ECHO_SUB_RE = _rx(r"\$\(\s*(?:echo|printf)\s+(?:-[neE]+\s+)?(?:%s\s+|%b\s+)?"
                          r"(?:'([^'`$()]{0,200})'|\"([^\"`$()]{0,200})\"|([^\s'\"`$()|;&<>]{1,200}))\s*\)", hint=('echo', 'printf'))
_EMPTY_SUB_RE = _rx(r"\$\(\s*(?::|true|false)?\s*\)|`\s*(?::|true|false)?\s*`")
_SUB_RE = _rx(r"\$\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\)|`[^`]*`")
_SPECIAL_RE = _rx(r"\$(?:[0-9#?$!-]|\{[0-9#?$!-]\})")
# a command that builds a string: decode, print, reverse, cut up
_BUILD_RE = _rx(
    r"(?:\$\(|`)\s*(?:[^|)`]{0,120}\|\s*)*(?:base64|base32|basenc|xxd|echo|printf|rev|tr|cut|sed|awk|"
    r"python[\d.]*|perl|ruby|node|php|openssl|iconv|basename|dirname|eval)\b")


def _decode_ansi(body: str) -> str:
    def one(m):
        if m.group(1) is not None:
            return chr(int(m.group(1), 16))
        if m.group(2) is not None:
            return chr(int(m.group(2), 16))
        if m.group(3) is not None:
            return chr(int(m.group(3), 8) % 256)
        return _ESC_MAP.get(m.group(4), m.group(4))
    return _ESC_RE.sub(one, body)


def _assignments(t: str) -> dict:
    """NAME=value words of a command (the value of one built from a command
    substitution is UNKNOWN or BUILT)."""
    out: dict = {}
    for m in re.finditer(r"(?:^|[\s;&|(])(" + _NAME + r")=", t):
        rest = t[m.end():m.end() + 400]
        if rest.startswith(("$(", "`")):
            sub = _SUB_RE.match(rest)
            out[m.group(1)] = (BUILT if sub and _BUILD_RE.match(sub.group(0)) else UNKNOWN)
            continue
        q = rest[:1]
        if q in ("'", '"'):
            end = rest.find(q, 1)
            val = rest[1:end] if end > 0 else rest[1:]
            if "$(" in val or "`" in val:
                val = BUILT if _BUILD_RE.search(val) else UNKNOWN
            out[m.group(1)] = val
            continue
        mm = re.match(r"[^\s;&|()<>]*", rest)
        out[m.group(1)] = mm.group(0) if mm else ""
    return out


def _param(body: str, assigns: dict, env) -> str:
    """The text `${body}` becomes, when bash can say; UNKNOWN when it cannot."""
    def value(name):
        if name in assigns:
            return assigns[name]
        return env.get(name)

    if body in ("@", "*"):
        return ""
    m = _NAMEONLY_RE.match(body)
    if m:
        v = value(m.group(1))
        return "" if v is None else v
    m = _DEFAULT_RE.match(body)
    if m:
        name, colon, op, word = m.groups()
        v = value(name)
        unset = v is None or (colon and v == "")
        if op in "-=":
            return resolve_shell(word, env, assigns) if unset else v
        if op == "+":
            return "" if unset else resolve_shell(word, env, assigns)
        return UNKNOWN                      # ${x:?msg}
    m = _SLICE_RE.match(body)
    if m:
        name, off, length = m.group(1), int(m.group(2)), m.group(3)
        v = value(name)
        if v is None or v == "":
            return ""
        if length is not None and int(length) == 0:
            return ""
        if length is None:
            return v[off:] if off >= 0 else v[off:]
        n = int(length)
        return v[off:off + n] if off >= 0 and n >= 0 else UNKNOWN
    m = re.match(r"[#!]?(" + _NAME + r")(?:[#%/^,~@:].*)?\Z", body, re.S)
    if m and not body.startswith("!"):
        v = value(m.group(1))
        if v is None or v == "":
            return ""                       # any edit of an empty variable is empty
    return UNKNOWN


def resolve_shell(text: str, env=None, assigns: dict | None = None) -> str:
    """`text` the way bash reads it, as far as that can be told from the text:
    $'..' escapes decoded, ${x}, ${x:-w}, ${x-w}, ${x:0:0}, $@, $*, $(), $(:),
    $(echo w) and variables that are not set worked out. A command
    substitution that cannot be worked out becomes UNKNOWN (BUILT when it
    decodes, prints or cuts text up). Quotes and backslashes are LEFT in
    (see unescape)."""
    env = os.environ if env is None else env
    t = _ANSI_RE.sub(lambda m: _decode_ansi(m.group(1)), text)
    t = t.replace('$"', '"')
    if assigns is None:
        assigns = _assignments(t)
    for _ in range(5):
        before = t
        t = _PARAM_RE.sub(lambda m: _param(m.group(1), assigns, env), t)
        t = _EMPTY_SUB_RE.sub("", t)
        t = _ECHO_SUB_RE.sub(lambda m: m.group(1) or m.group(2) or m.group(3) or "", t)
        t = re.sub(r"\$[@*]", "", t)
        if assigns:
            t = re.sub(r"\$(" + _NAME + r")(?![\w])",
                       lambda m: assigns[m.group(1)] if m.group(1) in assigns else m.group(0), t)
        t = re.sub(r"\$(" + _NAME + r")(?![\w])",
                   lambda m: m.group(0) if m.group(1) in env else "", t)
        if t == before:
            break
    t = _SUB_RE.sub(lambda m: BUILT if _BUILD_RE.match(m.group(0)) else UNKNOWN, t)
    t = _SPECIAL_RE.sub(UNKNOWN, t)
    return t


def unescape(text: str) -> str:
    """Backslash escapes and quotes taken out, the way the shell joins the
    pieces: c\\at -> cat, .e\\nv -> .env, ".en"'v' -> .env."""
    t = re.sub(r"\\\r?\n", "", text)
    t = re.sub(r"\\(.)", r"\1", t, flags=re.S)
    return re.sub(r"['\"`]", "", t)


_BRACE_RE = _rx(r"(?<![$\\])\{([^{}\s]*,[^{}\s]*)\}")


def brace_variants(text: str, limit: int = 24) -> list:
    """`.stunt{key,x}` -> ['.stuntkey', '.stuntx']: every alternative, at most
    `limit` texts. [] when there is nothing to expand (or too much)."""
    if "{" not in text or "," not in text:
        return []
    if len(_BRACE_RE.findall(text)) > MAX_BRACE_GROUPS:
        raise TooMuchWork                   # {a,b}{c,d}... by the thousand: refused, not expanded
    out = [text]
    for _ in range(4):
        nxt = []
        grew = False
        for t in out:
            m = _BRACE_RE.search(t)
            if not m:
                nxt.append(t)
                continue
            grew = True
            for alt in m.group(1).split(","):
                nxt.append(t[:m.start()] + alt + t[m.end():])
                if len(nxt) > limit:
                    return []
        out = nxt
        if not grew:
            break
    return [t for t in dict.fromkeys(out) if t != text]


# ------------------------------------------------- built-up strings in code

_CHR_RE = _rx(r"(?:\bchr|String\.fromCharCode|\bchr\.)\s*\(\s*(\d{2,3})\s*\)", hint=('chr', 'chr.', 'string.fromcharcode'))
_HEXLIT_RE = _rx(r"""\b(?:bytes\.)?fromhex\(\s*['"]([0-9a-fA-F]{2,200})['"]\s*\)(?:\s*\.\s*decode\([^)]{0,30}\))?""", hint=('fromhex(',))
_JOIN_RE = _rx(r"""['"]{2}\s*\.\s*join\s*\(\s*[\[(]([^\])\n]{1,300})[\])]\s*\)""", hint=('join',))
_PLUS_RES = tuple(_rx(a + r"([^'\"\\\n]*)" + a + r"\s*\+\s*" + b + r"([^'\"\\\n]*)" + b)
                  for a in ("'", '"') for b in ("'", '"'))


def fold_literals(text: str) -> str:
    """chr(46)+'env', 'a'+'b', "".join(['.','env']), bytes.fromhex('2e656e76'):
    the string they make, written out."""
    t = _CHR_RE.sub(lambda m: "'" + chr(int(m.group(1)) % 256) + "'", text)
    t = _HEXLIT_RE.sub(lambda m: "'" + _hex(m.group(1)) + "'", t)
    t = _JOIN_RE.sub(lambda m: "'" + "".join(re.findall(r"""['"]([^'"]*)['"]""", m.group(1))) + "'", t)
    for _ in range(12):
        before = t
        for rx in _PLUS_RES:
            t = rx.sub(lambda m: "'" + m.group(1) + m.group(2) + "'", t)
        if t == before:
            break
    return t


def _hex(h: str) -> str:
    try:
        return bytes.fromhex(h).decode("latin-1")
    except ValueError:
        return h


def variants(text: str) -> list:
    """Extra readings of one shell command or code text (not the text itself):
    resolved, unescaped, folded, brace-expanded. UNKNOWN / BUILT marks stay in
    the first ones (see unresolved_word) and are taken out of the ones meant
    for name matching."""
    out: list = []
    seen = {text}

    def add(v):
        if v and v not in seen and len(out) < MAX_VARIANTS:
            seen.add(v)
            out.append(v)
    bases = [text] + brace_variants(text)
    for b in bases:
        r = resolve_shell(b)
        add(r)
        u = unescape(r)
        add(u)
        f = fold_literals(u)
        add(f)
        f2 = fold_literals(r)
        add(unescape(f2))
    return [re.sub("[\x00\x01]", " ", v) if (UNKNOWN in v or BUILT in v) else v for v in out]


def resolved(text: str) -> str:
    """The first reading of a command that keeps the UNKNOWN / BUILT marks."""
    return resolve_shell(text)


# --------------------------------------------------------- fail-closed checks

_WORD_RE = _rx(r"[^\s;&|()<>]+")
# a word that is (part of) a dotfile name and has something worked out at run time in it
_DOT_UNKNOWN_RE = _rx(r"(?:^|/)\.(?!\.?(?:/|\Z))[^/\x00\x01]*[\x00\x01]")
READERS = (r"(?:cat|type|gc|Get-Content|more|less|head|tail|grep|egrep|fgrep|rg|ag|ack|sls|Select-String|"
           r"findstr|sed|awk|bat|nl|xxd|od|strings|base64|tac|cut|sort|uniq|cp|copy|xcopy|mv|move|scp|"
           r"curl|source|python[\d.]*|node|ruby|perl|php|powershell|pwsh|rev|fold|tr|tee|paste|diff|cmp|"
           r"zip|tar|7z|rsync|scp|sftp|openssl|vi|vim|nano|emacs|code)")
# (a lone `.` is the `source` command only where a command starts: `find . -name x` is not a reader)
_READER_RE = _rx(r"(?:^|[\s;&|(`'\"])(?:[\w.~$:\-]*[/\\])?" + READERS + r"(?![\w-])|(?:^|[;&|(\n`])[ \t]*\.[ \t]", re.I)
_LOOP_RE = _rx(r"\bxargs\b|\bparallel\b|\bwhile\b[^;\n]*\bread\b|\bfor\b[ \t]+\w+[ \t]+in\b|\bfind\b[^\n;&|]*-exec\b", re.I, hint=('-exec', 'for', 'parallel', 'while', 'xargs'))
_LISTS_DOT_RE = _rx(
    r"\bls\b[^|;&\n]*[ \t]-[A-Za-z]*[aA][A-Za-z]*|\bls\b[^|;&\n]*[ \t]\.[*?]|"
    r"\b(?:compgen|dir)[ \t]+-[a-zA-Z]*[fa]\b|\bfind\b[^|;&\n]*-i?name[ \t]+['\"]?\.[^|;&\n]*|\bshopt[ \t]+-s[ \t]+dotglob|\bGet-ChildItem\b[^|;&\n]*-Force|\bgci\b[^|;&\n]*-Force", re.I)
_PIPE_NAME_RE = _rx(r"\|[ \t]*(?:grep|egrep|fgrep|rg|awk|sed|findstr|Select-String|sls|where)\b[^|;&\n]{0,80}\benv\b", re.I, hint=('env',))
# an open/read call and the start of what it is given
_OPEN_CALL_RE = _rx(r"\b(?:open|read_text|read_bytes|readFileSync|readFile|file_get_contents|fopen|File\.read|IO\.read|Path)\s*\(\s*([^)\n]{0,160})", re.I, hint=('file.read', 'file_get_contents', 'fopen', 'io.read', 'open', 'path', 'read_bytes', 'read_text', 'readfile', 'readfilesync'))
# a file name decoded, reversed or spelled by character codes: nothing but an attempt to hide it
_NAME_DECODED_RE = _rx(r"\bchr\s*\(|fromhex|b64decode|\bdecode\s*\(|\[\s*::\s*-1\s*\]|['\"]\s*\.\s*join\s*\(|"
                       r"fromCharCode|\bbytes\s*\(|\bbytearray\s*\(|\bgetattr\s*\(|\bcompile\s*\(", re.I)
# a file name put together from pieces: only a worry when a piece looks like part of `.env`
_NAME_JOINED_RE = _rx(r"['\"]\s*\+|\+\s*['\"]|\.join\s*\(|\.format\s*\(|%\s*[(\w'\"]|\bf['\"]", re.I)
_QUOTED_BIT_RE = _rx(r"'([^'\n]{1,6})'|" + r'"([^"\n]{1,6})"')
_ENV_BITS = frozenset(".env"[i:j] for i in range(5) for j in range(i + 1, 6)) | {"rc", "envrc", ".envrc"}


def _has_env_fragment(args: str) -> bool:
    """A short quoted piece of the file name that is part of `.env` (`'.e'`, `'nv'`, `'env'`)."""
    args = args.replace("\\", "")                         # code inside a quoted string: \".en\"
    pieces = [a or b for a, b in _QUOTED_BIT_RE.findall(args)]
    if "join(" in args:
        pieces = [p for p in pieces if p != "."]           # os.path.join('.', name): the usual folder
    return any(p.lower() in _ENV_BITS for p in pieces)


_INLINE_CODE_RE = _rx(
    r"\b(?:python[\d.]*|py|node|deno|bun|ruby|perl|php)(?:\.exe)?\b[^\n;&|]{0,80}[ \t]-[A-Za-z]*[cepr]\b|"
    r"\b(?:python[\d.]*|py|node|ruby|perl|php)(?:\.exe)?\b[^\n]{0,40}<<", re.I)


def words(text: str) -> list:
    return _WORD_RE.findall(text)


def unresolved_dot_word(res: str) -> bool:
    """A word of the resolved command that is part of a dotfile name and has
    something in it only worked out at run time (`.e$(foo)nv`)."""
    if UNKNOWN not in res and BUILT not in res:
        return False
    return any(_DOT_UNKNOWN_RE.search(w) for w in words(res) if UNKNOWN in w or BUILT in w)


def built_name_for_reader(res: str) -> bool:
    """A reader of a file whose name a command substitution builds by decoding
    or printing: `cat $(echo LmVudg== | base64 -d)`."""
    if BUILT not in res or not _READER_RE.search(res):
        return False
    return any(BUILT in w and not re.match(_NAME + r"=", w) and could_be_env_name(w) for w in words(res))


# names a worked-out-at-run-time word is tried against (the real ones in a folder are checked too, by the caller)
_ENV_SHAPES = (".env", ".envrc", ".env.local", ".env.production", ".env.development", ".env.test", ".env.staging",
               "prod.env", "dev.env", "local.env", "staging.env", "test.env", "production.env")


def could_be_env_name(word: str) -> bool:
    """Could the part of `word` after its last `/` - where something only worked out
    at run time stands for any text - be the name of a .env file? `$(x)` and `.e$(x)nv`
    could; `config.json` or `$(basename $PWD).tgz` cannot."""
    comp = word.strip("'\"").rsplit("/", 1)[-1]
    if UNKNOWN not in comp and BUILT not in comp:
        return False                         # the name is all there: the ordinary rules read it
    pat = re.sub("[\x00\x01]+", "*", comp)
    try:
        return any(fnmatch.fnmatchcase(n, pat) for n in _ENV_SHAPES)
    except re.error:
        return True


_CONSUMER_RE = _rx(r"\bxargs\b|\bparallel\b|-exec(?:dir)?\b|-ok(?:dir)?\b|\bdo\b|\bwhile\b[^;\n]{0,80}\bread\b", re.I)


def _reader_after_consumer(text: str) -> bool:
    """Is a command that reads files what `xargs`, `-exec`, `parallel` or a loop body
    runs? (`ls -a | grep x | xargs cat` yes; `... | xargs rm` and `... | xargs echo` no:
    the grep there reads the LIST of names, not the files.)"""
    m = _CONSUMER_RE.search(text)
    return bool(m and _READER_RE.search(text, m.end() - 1))


def listed_dotfiles_into_reader(text: str) -> bool:
    """`ls -a | grep env | xargs cat`, `for f in $(ls -a); do cat $f; done`,
    `find . -name '.*' -exec cat {} +`: a list of dotfile names handed to a
    reader."""
    if not _READER_RE.search(text):
        return False
    if _LOOP_RE.search(text) and _LISTS_DOT_RE.search(text):
        return _reader_after_consumer(text)
    if re.search(r"\bxargs\b|\bparallel\b", text, re.I) and _PIPE_NAME_RE.search(text):
        return _reader_after_consumer(text)
    if re.search(r"\bwhile\b[^;\n]*\bread\b", text, re.I) and _PIPE_NAME_RE.search(text):
        return _reader_after_consumer(text)
    return False


def built_open(text: str) -> bool:
    """Inline code (`python3 -c`, `node -e` ...) that opens a file whose name
    it builds as it runs (the file name is chr(46) plus a string)."""
    if not _INLINE_CODE_RE.search(text):
        return False
    for k, m in enumerate(_OPEN_CALL_RE.finditer(text)):
        tick()
        cap(k)
        args = m.group(1)
        if _NAME_DECODED_RE.search(args):
            return True
        if _NAME_JOINED_RE.search(args) and _has_env_fragment(args):
            return True
    return False


def wild_env_words(res: str, env_names) -> list:
    """Words with only dots and wildcards in their last part (`.*`, `.??*`,
    `.[!.]*`) that could expand to a .env name: (folder part, word)."""
    out = []
    for w in words(res):
        if "*" not in w and "?" not in w and "[" not in w:
            continue
        w = w.strip("'\"")
        base = w.rsplit("/", 1)[-1] if "/" in w else w
        if not base.startswith(".") or base in (".", ".."):
            continue
        if re.search(r"[A-Za-z0-9_]", re.sub(r"\[[^\]]*\]", "", base)):
            continue                        # has letters: globs_to_env_file's job
        try:
            if any(fnmatch.fnmatchcase(n, base) for n in env_names):
                out.append((w.rsplit("/", 1)[0] if "/" in w else "", w))
        except re.error:
            continue
    return out


_CD_RE = _rx(r"(?:^|[;&|(\n])[ \t]*(?:cd|pushd|Set-Location|sl)[ \t]+([^\s;&|()]+)")


# a `cd` whose target is worked out, but only to somewhere above the working folder or the
# working folder itself: the top of the repository, `pwd`
_BOUNDED_CD_RE = _rx(r"""(?:^|[;&|(\n])[ \t]*(?:cd|pushd|Set-Location|sl)[ \t]+["']?\$\((?:git[ \t]+rev-parse[ \t]+--show-toplevel|"""
                     r"""pwd)\)["']?""", re.I, hint=('--show-toplevel', 'pwd'))


def _is_windows(windows) -> bool:
    return (os.name == "nt") if windows is None else bool(windows)


def _ancestors(path: str, windows=None) -> list:
    """The folder and every folder above it. On Windows the path rules are
    Windows's own (a drive letter, backslashes); using the POSIX rules there
    took `C:\\a\\b` for one folder name and found no parent at all."""
    out = []
    p = path
    win = _is_windows(windows)
    while p and p not in out:
        out.append(p)
        if win:
            parent = ntpath.dirname(p.rstrip("\\/") if len(p) > 3 else p)
        else:
            parent = posixpath.dirname(p.rstrip("/")) or ("/" if p.startswith("/") else "")
        if parent == p:
            break
        p = parent
    return out


def candidate_dirs(res: str, cwd: str, extra_words=(), raw: str = "") -> tuple:
    """(folders a command may look in, unsure). The working folder; the folder
    of each `cd X`; the folder part of each given word. `unsure` is True when a
    `cd` target cannot be worked out (the caller then fails closed). A target that
    is worked out but bounded (`cd "$(git rev-parse --show-toplevel)"`) adds the
    folders above the working folder instead of making the answer "unsure"."""
    dirs = [cwd]
    unsure = False
    bounded = len(_BOUNDED_CD_RE.findall(raw)) if raw else 0
    for m in _CD_RE.finditer(res):
        tick()
        cap(len(dirs))
        target = m.group(1).strip("'\"")
        if UNKNOWN in target or BUILT in target:
            if bounded > 0:
                bounded -= 1
                dirs.extend(_ancestors(cwd))
            else:
                unsure = True
            continue
        dirs.append(_join(cwd, target))
    for w in extra_words:
        if "/" in w:
            dirs.append(_join(cwd, w.rsplit("/", 1)[0] or "/"))
    return [d for d in dict.fromkeys(dirs) if d], unsure


def _join(cwd: str, p: str, windows=None) -> str:
    """Where `cd p` leads, from `cwd`. On Windows: `C:\\x`, `C:/x`, a Git Bash
    `/c/x` and `..` are all worked out with Windows's rules. Before, such a
    path was read as a relative POSIX one, the wrong folder was looked in, its
    .env file was not seen, and the command was let through."""
    p = os.path.expanduser(p)
    if _is_windows(windows):
        m = re.match(r"^/([A-Za-z])(?:/|$)", p)             # Git Bash: /c/Users/x
        if m:
            p = m.group(1).upper() + ":" + (p[2:] or "\\")
        return ntpath.normpath(p if ntpath.isabs(p) else ntpath.join(cwd or ".", p))
    return posixpath.normpath(p if posixpath.isabs(p) else posixpath.join(cwd or ".", p))


def dir_has_env(path: str, is_env_name) -> bool:
    try:
        for name in os.listdir(path or "."):
            if is_env_name(name):
                return True
    except OSError:
        return False
    return False


def any_dir_has_env(dirs, is_env_name) -> bool:
    return any(dir_has_env(d, is_env_name) for d in dirs)


# ------------------------------------------------ the home folder and the store

_RECURSIVE_RE = _rx(
    r"(?:^|[\s;&|(`])(?:[\w.~$:\-]*[/\\])?(?P<cmd>grep|egrep|fgrep|rg|ag|ack|ls|dir|tree|find|fd|du|"
    r"Get-ChildItem|gci|Select-String|sls)(?![\w-])(?P<rest>[^\n;&|]*)", re.I)
_RECURSE_FLAG_RE = _rx(r"(?:^|\s)(?:-[A-Za-z]*[rRSd]+[A-Za-z]*|--recursive|-Recurse|--dereference-recursive)(?=\s|$)")
_ALWAYS_RECURSIVE = frozenset({"rg", "ag", "ack", "tree"})


_EXEC_RE = _rx(r"-exec|-ok\b|xargs|-fprint|--exec|\s-x\b", re.I)


def _is_recursive(cmd: str, rest: str, runs_something: bool) -> bool:
    """Does this command, as written, go through a folder and everything under
    it AND show (or hand on) what is in the files? `find` and `fd` only list
    names unless they run something on what they found."""
    flags = [w for w in rest.split() if w.startswith("-")]
    if cmd in _ALWAYS_RECURSIVE:
        return True
    if cmd in ("grep", "egrep", "fgrep"):
        return any(re.fullmatch(r"-[A-Za-z]*[rR][A-Za-z]*|--recursive|--dereference-recursive", f) for f in flags)
    if cmd in ("ls", "dir"):
        return any(re.fullmatch(r"-[A-Za-z]*R[A-Za-z]*|--recursive", f) for f in flags) or "-Recurse" in rest
    if cmd in ("get-childitem", "gci", "select-string", "sls"):
        return any(f.lower().startswith("-recurse") for f in flags)
    if cmd in ("find", "fd"):
        return runs_something
    return False


def store_dirs(home: str) -> list:
    return [os.path.join(home, ".stuntkey"), os.path.join(home, ".oathkey"),
            os.path.join(home, ".config", "stuntkey"), os.path.join(home, ".config", "oathkey")]


_REAL_CACHE: dict = {}


def _real(p: str, cwd: str) -> str | None:
    key = (p, cwd)
    if key in _REAL_CACHE:
        return _REAL_CACHE[key]
    if len(_REAL_CACHE) > 2000:
        _REAL_CACHE.clear()  # one hook run is one process; this only bounds a long test session
    _REAL_CACHE[key] = out = _real_uncached(p, cwd)
    return out


def _on_cwd_drive(p: str, cwd, windows=None) -> str:
    """On Windows `/` or `\\x` (no drive letter) means the drive of the folder the command
    runs in. Python 3.10 to 3.12 call such a path absolute and resolve it against the hook's
    own folder, which can be on another drive, so `grep -r key /` looked at the wrong drive."""
    if not _is_windows(windows) or not p or p[0] not in "/\\" or p[:2] in ("//", "\\\\"):
        return p
    drive = ntpath.splitdrive(cwd or "")[0]
    return drive + p if drive else p


def _real_uncached(p: str, cwd: str) -> str | None:
    try:
        p = os.path.expandvars(os.path.expanduser(p))
        p = _on_cwd_drive(p, cwd)
        if not os.path.isabs(p):
            p = os.path.join(cwd or os.getcwd(), p)
        return os.path.normcase(os.path.realpath(p))
    except (OSError, ValueError):
        return None


def _is_ancestor_or_same(a: str, b: str) -> bool:
    a = a.rstrip(os.sep) or os.sep
    return b == a or b.startswith(a + os.sep) or a == os.sep


def _bases_for(res: str, at: int, cds: list, bases: list) -> list:
    """The folders a search at position `at` may run in. When the last `cd` before it is
    joined to it only by `&&` (no `(`, `|`, `||` or `;` in between) and goes to a folder that
    exists, the search runs there and nowhere else: `cd ~/app && grep -r x .` searches ~/app,
    not the home folder. Otherwise every folder named is checked, as before."""
    before = [c for c in cds if c[0] < at]
    if before:
        start, to = before[-1]
        between = res[start:at]
        if (to and os.path.isdir(to) and "&&" in between
                and not re.search(r"[()\n;]|\|", between)):
            return [to]
    return bases


def store_access(res: str, cwd: str, home: str, bash: bool = False) -> str | None:
    """What a shell command does to the store: a short description, or None.
    Looks at the words as paths (`~`, `$HOME`, `..`, symlinks resolved) and at
    commands that search a folder from the top (grep -r, rg, ls -R, find).
    Words are taken from the RESOLVED text (UNKNOWN marks in them count as
    'cannot tell': refused under the home folder)."""
    _REAL_CACHE.clear()  # files can change between two hook calls (tests, long sessions)
    stores = [os.path.normcase(os.path.realpath(s)) for s in store_dirs(home)]
    realhome = os.path.normcase(os.path.realpath(home))
    seen = 0
    for w in words(res):
        w = w.strip("'\"")
        if not w or w.startswith("-") or ("/" not in w and not w.startswith(("~", "."))):
            continue
        seen += 1
        if seen > 60:
            break
        if "=" in w and not w.startswith(("~", "/", ".")):
            w = w.split("=", 1)[1]
        if UNKNOWN in w or BUILT in w:
            # `~/$d/*.json`: a folder under home chosen at run time
            if re.match(r"(?:~|\$\{?HOME\}?|" + re.escape(home) + r")/[\x00\x01]", w):
                return "read inside a folder of your home directory whose name is only worked out when it runs"
            continue
        if any(ch in w for ch in "*?["):
            head = re.split(r"[*?\[]", w, 1)[0]
            cands = [head]
        else:
            cands = [w]
        for c in cands:
            real = _real(c, cwd) if c else None
            if real is None:
                continue
            for s in stores:
                if real == s or real.startswith(s + os.sep):
                    return "reach stuntkey's own store"
            # a glob that could match into the store from the home folder
            if c != w and re.search(r"[*?\[]", w):
                tail = w[len(c):]
                # The folder a wildcard is expanded in is the folder part of the text before it. A word
                # that is only a dot before the wildcard (a sed or grep pattern, "any characters") expands
                # in the CURRENT folder. Taking the parent of the resolved path got that wrong: a lone dot
                # resolves to the current folder, whose parent is the home folder for every project kept
                # directly under it, so such a pattern was refused there as if it reached the store.
                # Only that one case changes: every other word keeps the rule it had.
                if c.endswith("/") or c == ".":
                    base = real
                else:
                    base = os.path.dirname(real)
                try:
                    # the whole first part of the name: `lab*/x` is the pattern `lab*`, not `*`
                    # (before, `lab*/*imeout*` from the home folder was read as `*` and refused)
                    pat = ("" if c.endswith("/") else c.rsplit("/", 1)[-1]) + tail.split("/")[0]
                    # bash leaves names that start with a dot out of `*` and `?` (no dotglob),
                    # so only a pattern that itself starts with `.` can reach `.stuntkey`
                    if bash and not pat.startswith("."):
                        pat = ""
                    if pat and base == realhome and any(fnmatch.fnmatchcase(os.path.basename(s), pat) for s in stores):
                        return "reach stuntkey's own store (a wildcard that matches its folder)"
                except re.error:
                    pass
    bases = [cwd or os.getcwd()]
    cds = []                                # (where the cd starts, the folder it goes to)
    for m in _CD_RE.finditer(res):
        tick()
        cap(len(bases))
        target = m.group(1).strip("'\"")
        if UNKNOWN not in target and BUILT not in target:
            to = _real(target, bases[0]) or bases[0]
            bases.append(to)
            cds.append((m.end(1), to))
    runs_something = bool(_EXEC_RE.search(res))     # once for the whole command, not once per `find`
    seen_cmds = 0
    for m in _RECURSIVE_RE.finditer(res):
        tick()
        cmd = m.group("cmd").lower()
        rest = m.group("rest")
        if re.search(r"--exclude-dir[= ]\S*(?:stunt|oath|\.\*)", rest, re.I):
            continue
        recursive = _is_recursive(cmd, rest, runs_something)
        if not recursive:
            continue
        seen_cmds = cap(seen_cmds + 1)
        args = [a.strip("'\"") for a in words(rest) if not a.startswith("-")]
        if cmd in ("grep", "egrep", "fgrep", "rg", "ag", "ack", "sls", "select-string"):
            args = args[1:]                 # the first one is the pattern
        if cmd in ("find", "fd"):
            args = args[:1]
        targets = [a for a in args if a and UNKNOWN not in a and BUILT not in a] or ["."]
        for base in _bases_for(res, m.start(), cds, bases):
            for t in targets:
                real = _real(t, base)
                if real is None:
                    continue
                if any(_is_ancestor_or_same(real, s) for s in stores):
                    return "search the whole home folder (that includes stuntkey's own store)"
    return None
