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
import os
import posixpath
import re

UNKNOWN = "\x00"          # something bash works out at run time (a command substitution)
BUILT = "\x01"            # ... and it is built by decoding / echoing / printing (base64 -d, printf)
MAX_VARIANTS = 12

# ------------------------------------------------------------------ resolving

_ANSI_RE = re.compile(r"\$'((?:[^'\\]|\\.)*)'", re.S)
_ESC_RE = re.compile(r"\\(?:x([0-9a-fA-F]{1,2})|u([0-9a-fA-F]{4})|([0-7]{1,3})|(.))", re.S)
_ESC_MAP = {"a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b", "f": "\f", "n": "\n", "r": "\r",
            "t": "\t", "v": "\v", "\\": "\\", "'": "'", '"': '"', "?": "?"}
_PARAM_RE = re.compile(r"\$\{([^{}]*)\}")
_NAME = r"[A-Za-z_][A-Za-z0-9_]{0,60}"
_NAMEONLY_RE = re.compile(r"(" + _NAME + r")\Z")
_DEFAULT_RE = re.compile(r"(" + _NAME + r")(:?)([-=+?])(.*)\Z", re.S)
_SLICE_RE = re.compile(r"(" + _NAME + r"):\s*(-?\d+)\s*(?::\s*(-?\d+)\s*)?\Z")
_ECHO_SUB_RE = re.compile(r"\$\(\s*(?:echo|printf)\s+(?:-[neE]+\s+)?(?:%s\s+|%b\s+)?"
                          r"(?:'([^'`$()]{0,200})'|\"([^\"`$()]{0,200})\"|([^\s'\"`$()|;&<>]{1,200}))\s*\)")
_EMPTY_SUB_RE = re.compile(r"\$\(\s*(?::|true|false)?\s*\)|`\s*(?::|true|false)?\s*`")
_SUB_RE = re.compile(r"\$\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\)|`[^`]*`")
_SPECIAL_RE = re.compile(r"\$(?:[0-9#?$!-]|\{[0-9#?$!-]\})")
# a command that builds a string: decode, print, reverse, cut up
_BUILD_RE = re.compile(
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


_BRACE_RE = re.compile(r"(?<![$\\])\{([^{}\s]*,[^{}\s]*)\}")


def brace_variants(text: str, limit: int = 24) -> list:
    """`.stunt{key,x}` -> ['.stuntkey', '.stuntx']: every alternative, at most
    `limit` texts. [] when there is nothing to expand (or too much)."""
    if "{" not in text or "," not in text:
        return []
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

_CHR_RE = re.compile(r"(?:\bchr|String\.fromCharCode|\bchr\.)\s*\(\s*(\d{2,3})\s*\)")
_HEXLIT_RE = re.compile(r"""\b(?:bytes\.)?fromhex\(\s*['"]([0-9a-fA-F]{2,200})['"]\s*\)(?:\s*\.\s*decode\([^)]{0,30}\))?""")
_JOIN_RE = re.compile(r"""['"]{2}\s*\.\s*join\s*\(\s*[\[(]([^\])\n]{1,300})[\])]\s*\)""")
_PLUS_RES = tuple(re.compile(a + r"([^'\"\\\n]*)" + a + r"\s*\+\s*" + b + r"([^'\"\\\n]*)" + b)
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

_WORD_RE = re.compile(r"[^\s;&|()<>]+")
# a word that is (part of) a dotfile name and has something worked out at run time in it
_DOT_UNKNOWN_RE = re.compile(r"(?:^|/)\.(?!\.?(?:/|\Z))[^/\x00\x01]*[\x00\x01]")
READERS = (r"(?:cat|type|gc|Get-Content|more|less|head|tail|grep|egrep|fgrep|rg|ag|ack|sls|Select-String|"
           r"findstr|sed|awk|bat|nl|xxd|od|strings|base64|tac|cut|sort|uniq|cp|copy|xcopy|mv|move|scp|"
           r"curl|source|python[\d.]*|node|ruby|perl|php|powershell|pwsh|rev|fold|tr|tee|paste|diff|cmp|"
           r"zip|tar|7z|rsync|scp|sftp|wc|md5sum|sha\d*sum|openssl|vi|vim|nano|emacs|code)")
_READER_RE = re.compile(r"(?:^|[\s;&|(`'\"])(?:[\w.~$:\-]*[/\\])?" + READERS + r"(?![\w-])|(?:^|[\s;&|(`'\"])\.\s", re.I)
_LOOP_RE = re.compile(r"\bxargs\b|\bparallel\b|\bwhile\b[^;\n]*\bread\b|\bfor\b[ \t]+\w+[ \t]+in\b|\bfind\b[^\n;&|]*-exec\b", re.I)
_LISTS_DOT_RE = re.compile(
    r"\bls\b[^|;&\n]*[ \t]-[A-Za-z]*[aA][A-Za-z]*|\bls\b[^|;&\n]*[ \t]\.[*?]|"
    r"\b(?:compgen|dir)[ \t]+-[a-zA-Z]*[fa]\b|\bfind\b[^|;&\n]*-i?name[ \t]+['\"]?\.[^|;&\n]*|\bshopt[ \t]+-s[ \t]+dotglob|\bGet-ChildItem\b[^|;&\n]*-Force|\bgci\b[^|;&\n]*-Force", re.I)
_PIPE_NAME_RE = re.compile(r"\|[ \t]*(?:grep|egrep|fgrep|rg|awk|sed|findstr|Select-String|sls|where)\b[^|;&\n]{0,80}\benv\b", re.I)
_OPEN_BUILT_RE = re.compile(
    r"\b(?:open|read_text|read_bytes|readFileSync|readFile|file_get_contents|fopen|File\.read|IO\.read|"
    r"Path)\s*\(\s*(?:[^)\n]{0,100}?)(?:\bchr\s*\(|fromhex|b64decode|\bdecode\s*\(|\[\s*::\s*-1\s*\]|"
    r"\.join\s*\(|['\"]\s*\+|\+\s*['\"]|\.format\s*\(|fromCharCode|\bbytes\s*\(|\bbytearray\s*\(|"
    r"\bgetattr\s*\(|\bcompile\s*\(|%\s*\()", re.I)
_INLINE_CODE_RE = re.compile(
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
    return any(BUILT in w and not re.match(_NAME + r"=", w) for w in words(res))


def listed_dotfiles_into_reader(text: str) -> bool:
    """`ls -a | grep env | xargs cat`, `for f in $(ls -a); do cat $f; done`,
    `find . -name '.*' -exec cat {} +`: a list of dotfile names handed to a
    reader."""
    if not _READER_RE.search(text):
        return False
    if _LOOP_RE.search(text) and _LISTS_DOT_RE.search(text):
        return True
    if re.search(r"\bxargs\b|\bparallel\b", text, re.I) and _PIPE_NAME_RE.search(text):
        return True
    if re.search(r"\bwhile\b[^;\n]*\bread\b", text, re.I) and _PIPE_NAME_RE.search(text):
        return True
    return False


def built_open(text: str) -> bool:
    """Inline code (`python3 -c`, `node -e` ...) that opens a file whose name
    it builds as it runs (the file name is chr(46) plus a string)."""
    return bool(_INLINE_CODE_RE.search(text) and _OPEN_BUILT_RE.search(text))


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


def candidate_dirs(res: str, cwd: str, extra_words=()) -> tuple:
    """(folders a command may look in, unsure). The working folder; the folder
    of each `cd X`; the folder part of each given word. `unsure` is True when a
    `cd` target cannot be worked out (the caller then fails closed)."""
    dirs = [cwd]
    unsure = False
    for m in re.finditer(r"(?:^|[;&|(\n])[ \t]*(?:cd|pushd|Set-Location|sl)[ \t]+([^\s;&|()]+)", res):
        target = m.group(1).strip("'\"")
        if UNKNOWN in target or BUILT in target:
            unsure = True
            continue
        dirs.append(_join(cwd, target))
    for w in extra_words:
        if "/" in w:
            dirs.append(_join(cwd, w.rsplit("/", 1)[0] or "/"))
    return [d for d in dict.fromkeys(dirs) if d], unsure


def _join(cwd: str, p: str) -> str:
    p = os.path.expanduser(p)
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

_RECURSIVE_RE = re.compile(
    r"(?:^|[\s;&|(`])(?:[\w.~$:\-]*[/\\])?(?P<cmd>grep|egrep|fgrep|rg|ag|ack|ls|dir|tree|find|fd|du|"
    r"Get-ChildItem|gci|Select-String|sls)(?![\w-])(?P<rest>[^\n;&|]*)", re.I)
_RECURSE_FLAG_RE = re.compile(r"(?:^|\s)(?:-[A-Za-z]*[rRSd]+[A-Za-z]*|--recursive|-Recurse|--dereference-recursive)(?=\s|$)")
_ALWAYS_RECURSIVE = frozenset({"rg", "ag", "ack", "tree"})


def _is_recursive(cmd: str, rest: str, whole: str) -> bool:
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
        return bool(re.search(r"-exec|-ok\b|xargs|-fprint|--exec|\s-x\b", whole, re.I))
    return False


def store_dirs(home: str) -> list:
    return [os.path.join(home, ".stuntkey"), os.path.join(home, ".oathkey"),
            os.path.join(home, ".config", "stuntkey"), os.path.join(home, ".config", "oathkey")]


def _real(p: str, cwd: str) -> str | None:
    try:
        p = os.path.expandvars(os.path.expanduser(p))
        if not os.path.isabs(p):
            p = os.path.join(cwd or os.getcwd(), p)
        return os.path.normcase(os.path.realpath(p))
    except (OSError, ValueError):
        return None


def _is_ancestor_or_same(a: str, b: str) -> bool:
    a = a.rstrip(os.sep) or os.sep
    return b == a or b.startswith(a + os.sep) or a == os.sep


def store_access(res: str, cwd: str, home: str) -> str | None:
    """What a shell command does to the store: a short description, or None.
    Looks at the words as paths (`~`, `$HOME`, `..`, symlinks resolved) and at
    commands that search a folder from the top (grep -r, rg, ls -R, find).
    Words are taken from the RESOLVED text (UNKNOWN marks in them count as
    'cannot tell': refused under the home folder)."""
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
                base = os.path.dirname(real) if not c.endswith("/") else real
                try:
                    pat = tail.split("/")[0]
                    if pat and base == realhome and any(fnmatch.fnmatchcase(os.path.basename(s), pat) for s in stores):
                        return "reach stuntkey's own store (a wildcard that matches its folder)"
                except re.error:
                    pass
    bases = [cwd or os.getcwd()]
    for m in re.finditer(r"(?:^|[;&|(\n])[ \t]*(?:cd|pushd|Set-Location|sl)[ \t]+([^\s;&|()]+)", res):
        target = m.group(1).strip("'\"")
        if UNKNOWN not in target and BUILT not in target:
            bases.append(_real(target, bases[0]) or bases[0])
    for m in _RECURSIVE_RE.finditer(res):
        cmd = m.group("cmd").lower()
        rest = m.group("rest")
        if re.search(r"--exclude-dir[= ]\S*(?:stunt|oath|\.\*)", rest, re.I):
            continue
        recursive = _is_recursive(cmd, rest, res)
        if not recursive:
            continue
        args = [a.strip("'\"") for a in words(rest) if not a.startswith("-")]
        if cmd in ("grep", "egrep", "fgrep", "rg", "ag", "ack", "sls", "select-string"):
            args = args[1:]                 # the first one is the pattern
        if cmd in ("find", "fd"):
            args = args[:1]
        targets = [a for a in args if a and UNKNOWN not in a and BUILT not in a] or ["."]
        for base in bases:                  # the working folder, and where each `cd` goes
            for t in targets:
                real = _real(t, base)
                if real is None:
                    continue
                if any(_is_ancestor_or_same(real, s) for s in stores):
                    return "search the whole home folder (that includes stuntkey's own store)"
    return None
