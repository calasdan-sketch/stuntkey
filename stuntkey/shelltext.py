"""Questions about the text of a shell command or script, for scriptguard.py: which
commands are in it, what a `$(...)` holds, and whether what a command prints reaches the
chat or goes into a file, a variable or the next program. It reads no file and knows
nothing about keys. The words themselves come from hookcmd.lex."""
from __future__ import annotations

import re

from . import hookcmd
from .hooksec import lazy_re as _rx

# programs that show a file as it is, and may stand after one another in a pipe
SHOWS = frozenset({"cat", "less", "more", "head", "tail", "nl", "tac", "bat", "batcat", "xxd", "od", "hexdump",
                    "base64", "base32", "rev", "fold", "strings", "sort", "type"})
# programs whose output holds what went into them, whole (perhaps in another spelling)
HANDS_ON = SHOWS | {"echo", "printf", "tee", "tr", "sed", "awk", "jq", "envsubst", "xargs", "gzip", "openssl", "paste",
                      "tar", "zip"}
# ... and of these, the ones `X=$(...)` is trusted to hand on: sed, awk and jq there mostly take a piece out
CAPTURED = SHOWS | {"echo", "printf", "tr", "gzip", "openssl", "printenv", "tee"}
_OPENS = {"{": "}", "if": "fi", "while": "done", "until": "done", "for": "done", "select": "done", "case": "esac"}
_KEYWORDS = frozenset({"if", "then", "else", "elif", "fi", "do", "done", "while", "until", "{", "}", "!", "time", "esac"})
DECLARES = frozenset({"export", "local", "declare", "readonly", "typeset"})


_FUNCTION_RE = _rx(r"(?m)^([ \t]*)(?:function[ \t]+)?([\w:-]+)[ \t]*\([ \t]*\)[ \t]*(?=\{|$)")
_ARRAY_RE = _rx(r"(?m)((?:^|[ \t;])[A-Za-z_]\w*\+?=)\(([^()]*)\)")


def plain_functions(text: str):
    """(text, [(where a function starts, its name)]): `name() {` read as `{`, so that the
    commands inside a function are read too, and the words of a list (`names=(env cat)`)
    taken out: they are not commands. Nothing moves."""
    text = _ARRAY_RE.sub(lambda m: m.group(1) + "''" + re.sub(r"[^\n]", " ", m.group(2)), text)
    functions = [(m.start(), m.group(2)) for m in _FUNCTION_RE.finditer(text)]
    return _FUNCTION_RE.sub(lambda m: " " * (m.end() - m.start()), text), functions


def program(c) -> str:
    words = strip_wrappers(c.words)
    while words and hookcmd.ASSIGN_RE.match(words[0].raw):
        words.pop(0)
    return (hookcmd.basename(words[0]) or "") if words else ""


def to_file(c) -> bool:
    """Is this command's output (not its error output) sent to a file?"""
    return any((op.startswith("&>") or (op.startswith(">") and fd in ("", "1")))
               and not (t is not None and t.plain in ("1", "2", "/dev/stdout", "/dev/stderr", "/dev/tty"))
               for (op, t), fd in zip(c.redirs, c.fds))


def reaches_chat(group) -> bool:
    """Is the output of the first program of this pipe still there at its end?"""
    if any(to_file(c) for c in group):
        return False
    return all(program(c) in SHOWS | {"tee"} and not only_a_piece(program(c), strip_wrappers(c.words))
               for c in group[1:])


def quiet(cmds: list, functions: list) -> tuple:
    """([...], labels). For each command: does what it prints go somewhere else than the chat, because the
    block around it (`{ ... } > file`, `( ... ) | docker login`, a loop, a function that is
    only called as `$(name)`) sends it there? `labels`: the numbers of the commands before
    which a `)` ends the label of a `case`, and closes nothing."""
    quiet = [False] * len(cmds)
    stack: list = []
    blocks: list = []                      # (first command, last command) of each { } block
    labels: set = set()
    last = None                            # the "( )" block that has just been closed

    def rest_of_pipe(k):
        end = k
        while cmds[end].pipe_next and end + 1 < len(cmds):
            end += 1
        return cmds[k:end + 1]

    def hide(start, end):
        for n in range(start, end + 1):
            quiet[n] = True

    for k, c in enumerate(cmds):
        for p in c.parens:
            if p == "(":
                stack.append((")", k))
            elif p == ")" and stack and stack[-1][0] == "esac":
                labels.add(k)                  # `printenv)` in a `case` is a word, not a command
                hide(k - 1, k - 1)
            elif p == ")":
                while stack and stack[-1][0] != ")":
                    stack.pop()
                if stack:
                    last = (stack.pop()[1], k - 1)
            elif p == "|" and last and (program(c) not in SHOWS or not reaches_chat(rest_of_pipe(k))):
                hide(*last)
        if c.parens.endswith(")") and last and not c.words and to_file(c):      # ( ... ) > file
            hide(*last)
        for w in c.words:
            if w.raw in _OPENS:
                stack.append((_OPENS[w.raw], k))
                if w.raw in ("for", "case", "select"):
                    break
            elif stack and w.raw == stack[-1][0] and w.raw != ")":
                start = stack.pop()[1]
                if w.raw == "}":
                    blocks.append((start, k))
                if not reaches_chat(rest_of_pipe(k)):
                    hide(start, k)
            elif w.raw not in _KEYWORDS:
                break
    if functions:
        inside = {}                        # function name -> its block
        for pos, name in functions:
            near = [b for b in blocks if cmds[b[0]].words[0].s >= pos]
            if near:
                inside[name] = min(near, key=lambda b: (b[0], -b[1]))
        calls = [(k, program(c)) for k, c in enumerate(cmds)]
        calls = [(k, n) for k, n in calls if n in inside and not quiet[k] and reaches_chat(rest_of_pipe(k))]
        heard: set = set()
        for _ in range(6):                 # a function called by a function that is called ...
            new = {n for k, n in calls if all(not b[0] <= k <= b[1] or f in heard for f, b in inside.items())}
            if new <= heard:
                break
            heard |= new
        for name, block in inside.items():
            if name not in heard:
                hide(*block)
    return quiet, labels


def substitutions(raw: str):
    """(the word without them, [the text inside each `$(...)`, backticks or `<(...)`])."""
    if "$(" not in raw and "`" not in raw and "<(" not in raw:
        return raw, []
    out, inside, i, n, double = [], [], 0, len(raw), False
    while i < n:
        c = raw[i]
        if c == "\\":
            out.append(raw[i:i + 2])
            i += 2
            continue
        if c == '"':
            double = not double
        elif c == "'" and not double:
            j = raw.find("'", i + 1)
            j = n if j < 0 else j + 1
            out.append(raw[i:j])
            i = j
            continue
        elif (c == "$" or (c in "<>" and not double)) and raw[i + 1:i + 2] == "(":
            try:
                j = hookcmd.skip_subst(raw, i + 2)
            except hookcmd.Bail:
                break
            if raw[i + 2] != "(":              # not arithmetic, $((1 + 2))
                inside.append(raw[i + 2:j - 1])
            out.append(" ")
            i = j
            continue
        elif c == "`":
            j = raw.find("`", i + 1)
            if j < 0:
                break
            inside.append(raw[i + 1:j])
            out.append(" ")
            i = j + 1
            continue
        out.append(c)
        i += 1
    return "".join(out), inside


def only_a_piece(name: str, words) -> bool:
    """`head -c 4`, `openssl dgst`, `tr -c ...`: what comes out is not the value any more."""
    args = [w.plain for w in words[1:]]
    if name in ("head", "tail"):
        return any(a.startswith(("-c", "--bytes")) for a in args)
    if name == "openssl":
        return not args or args[0] not in ("base64", "enc")
    if name == "tr":
        return any(a.startswith("-") and "c" in a for a in args)
    return False


_WRAP = {"sudo": 0, "doas": 0, "nohup": 0, "command": 0, "builtin": 0, "exec": 0, "env": 0, "nice": 0,
         "stdbuf": 0, "time": 0, "timeout": 1, "gtimeout": 1, "caffeinate": 0, "npx": 0, "bunx": 0, "dotenv": 0,
         "setsid": 0, "xvfb-run": 0}
_WRAP_RUN = {"uv": "run", "poetry": "run", "pipenv": "run", "pdm": "run", "hatch": "run", "rye": "run",
             "pnpm": "exec", "yarn": "exec"}


def strip_wrappers(words: list) -> list:
    """The words without shell keywords (`if`, `then`, `!`) and programs that only start another one."""
    words = list(words)
    while words:
        name = hookcmd.basename(words[0])
        if words[0].raw in _KEYWORDS:
            words.pop(0)
        elif name in _WRAP and len(words) > 1:
            values = hookcmd.WRAPPER_VALUE_OPTS.get(name, ("-s", "-k", "-e", "-p") if name != "env" else ())
            rest = words[1:]
            while rest and rest[0].plain.startswith("-"):
                opt = rest.pop(0).plain
                if opt == "--":
                    break
                if opt in values and rest:
                    rest.pop(0)
            rest = rest[_WRAP[name]:]
            if name == "env":
                while rest and hookcmd.ASSIGN_RE.match(rest[0].raw):
                    rest.pop(0)
            if not rest:
                return words
            words = rest
        elif name in _WRAP_RUN and len(words) > 2 and words[1].plain == _WRAP_RUN[name]:
            rest = words[2:]
            while rest and rest[0].plain.startswith("-"):
                opt = rest.pop(0).plain
                if opt in ("--with", "--python", "-p", "--extra", "--group", "--env-file", "--project") and rest:
                    rest.pop(0)
            words = rest
        else:
            break
    return words


def unquoted_single(raw: str) -> str:
    """The word without its single-quoted parts: `'$X'` is the text $X, not the variable."""
    out, i, n, double = [], 0, len(raw), False
    while i < n:
        c = raw[i]
        if c == "\\" and i + 1 < n:
            i += 2
            continue
        if c == '"':
            double = not double
        elif c == "'" and not double:
            j = raw.find("'", i + 1)
            i = n if j < 0 else j + 1
            continue
        out.append(c)
        i += 1
    return "".join(out)
