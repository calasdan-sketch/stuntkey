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


_FUNCTION_RE = _rx(r"(?m)(?:^|(?<=;))([ \t]*)(?:(?:function[ \t]+)?([\w:-]+)[ \t]*\([ \t]*\)|function[ \t]+([\w:-]+))"
                   r"[ \t]*(?=[{(]|$)")
_ARRAY_RE = _rx(r"(?m)(?:^|(?<=[ \t;]))([A-Za-z_]\w*\+?=)\(([^()]*)\)")


def plain_functions(text: str):
    """(text, [(where a function starts, its name)], {where a list starts: its words}):
    `name() {` read as `{`, so that the commands inside a function are read too, and the
    words of a list (`args=(-H "$X")`) taken out: they are not commands. Nothing moves."""
    lists: dict = {}

    def empty(m):
        lists[m.start(1)] = m.group(2)
        return m.group(1) + "''" + re.sub(r"[^\n]", " ", m.group(2))

    text = _ARRAY_RE.sub(empty, text)
    functions = [(m.start(), m.group(2) or m.group(3)) for m in _FUNCTION_RE.finditer(text)]
    return _FUNCTION_RE.sub(lambda m: " " * (m.end() - m.start()), text), functions, lists


def name_of(word) -> str:
    """The program a word starts: `/usr/bin/curl`, `curl.exe` and `curl` are one program."""
    name = hookcmd.basename(word) or ""
    return re.sub(r"\.(?:exe|cmd|bat|com)\Z", "", name, flags=re.I) if "." in name else name


def program(c) -> str:
    words = strip_wrappers(c.words)
    k = 0
    while k < len(words) and hookcmd.ASSIGN_RE.match(words[k].raw):
        k += 1
    return name_of(words[k]) if k < len(words) else ""


def to_file(c) -> bool:
    """Is this command's output (not its error output) sent to a file?"""
    return any((op.startswith("&>") or (op.startswith(">") and fd in ("", "1"))) and not _seen(op, t)
               for (op, t), fd in zip(c.redirs, c.fds))


def _seen(op: str, t) -> bool:
    """`>&2`, `>/dev/tty`, `> >(tee log)`: not a file, somebody still sees it."""
    if t is None:
        return False
    return t.plain in ("/dev/stdout", "/dev/stderr", "/dev/tty") or (op == ">&" and t.plain in ("1", "2")) or \
        (t.raw.startswith(">(") and "tee" in t.raw)


class Block:
    """`( )`, `{ }`, `if`, a loop or `case`, from its first command to the one that closes it."""
    __slots__ = ("kind", "closer", "start", "end", "function", "label")

    def __init__(self, kind, closer, start, function=""):
        self.kind, self.closer, self.start, self.end, self.function = kind, closer, start, -1, function
        self.label = start + 1             # in a `case`: the command its next label starts at


class Layout:
    """How the commands of a script stand together.

    quiet[k]   what command k prints goes somewhere else than the chat, because the block around it
               sends it there (`{ ... } > file`, `( ... ) | docker login`, a function that is only called
               as `$(name)`, everything after `exec > log`)
    reach[k]   what command k prints is still there at the end of its own pipe
    events[k]  what happens just before command k: ("open", block), ("branch", block), ("else", block),
               ("close", block)
    One pass over the commands: a script made of forty thousand blocks takes no longer than another."""

    def __init__(self, cmds: list, text: str, functions: list):
        n = len(cmds)
        names = [program(c) for c in cmds]
        filed = [to_file(c) for c in cmds]
        passes = [name in SHOWS or name == "tee" for name in names]
        for k, c in enumerate(cmds):
            if passes[k] and c.pipe_prev and only_a_piece(names[k], strip_wrappers(c.words)):
                passes[k] = False
        self.reach = reach = [False] * n
        for k in range(n - 1, -1, -1):
            more = cmds[k].pipe_next and k + 1 < n
            reach[k] = not filed[k] and (not more or (passes[k + 1] and reach[k + 1]))
        self.events: dict = {}
        self.names = names
        self.marks = [0] * (n + 1)
        self._blocks(cmds, text, functions, names, filed, passes)
        self.quiet = self._hidden(n)
        if any(self.function_blocks):
            self._only_called(n, cmds)
            self.quiet = self._hidden(n)

    def hide(self, start: int, end: int) -> None:
        if start <= end:
            self.marks[start] += 1
            self.marks[end + 1] -= 1

    def _hidden(self, n: int) -> list:
        out, level = [], 0
        for k in range(n):
            level += self.marks[k]
            out.append(level > 0)
        return out

    def _blocks(self, cmds, text, functions, names, filed, passes) -> None:
        stack: list = []
        self.function_blocks: list = []
        self.owner: list = []                  # the function each command stands in, or None
        inside: list = []                      # the functions that are open
        nth = 0
        last = None                            # the "( )" block that has just been closed
        muted: list = []                       # [first command, how many "(" were open] after `exec > log`
        brackets = 0

        def event(k, what, block):
            self.events.setdefault(k, []).append((what, block))

        def opens(k, kind, closer, at, between):
            nonlocal nth
            name = ""
            while nth < len(functions) and functions[nth][0] <= at:
                pos, found = functions[nth]
                nth += 1
                name = found if at - pos < 2000 and text[pos:at].strip() == between else ""
            block = Block(kind, closer, k, name)
            stack.append(block)
            if name:
                inside.append(block)
                self.function_blocks.append(block)
            event(k, "open", block)

        def closes(k):
            nonlocal brackets
            block = stack.pop()
            block.end = k
            if block.kind == "(":
                brackets -= 1
                while muted and muted[-1][1] > brackets:
                    self.hide(muted.pop()[0], k - 1)
            if block.function and inside and inside[-1] is block:
                inside.pop()
            event(k, "close", block)
            return block

        for k, c in enumerate(cmds):
            at = c.words[0].s if c.words else -1
            label = bool(stack) and stack[-1].kind == "case" and stack[-1].label == k
            for p in c.parens:
                top = stack[-1] if stack else None
                if p == ";":
                    if top is not None and top.kind == "case":
                        top.label = k
                        label = True
                        event(k, "branch", top)
                elif p == "(":
                    if not label:              # `(start)` in a `case` is a label too
                        brackets += 1
                        opens(k, "(", ")", at, "(")
                    label = False
                elif p == ")" and top is not None and top.kind == "case":
                    self.hide(top.label, k - 1)        # `printenv)` there is a word, not a command
                elif p == ")":
                    if any(b.kind == "(" for b in stack[-50:]):
                        while stack and stack[-1].kind != "(":
                            closes(k)
                        if stack:
                            last = closes(k)
                elif p == "|" and last and not (passes[k] and self.reach[k]):
                    self.hide(last.start, last.end - 1)
            if c.parens.endswith(")") and last and not c.words and filed[k]:            # ( ... ) > file
                self.hide(last.start, last.end - 1)
            for w in c.words:
                if w.raw in _OPENS:
                    kind = "{" if w.raw == "{" else w.raw if w.raw in ("if", "case") else "loop"
                    opens(k, kind, _OPENS[w.raw], w.s, "")
                    if w.raw in ("for", "case", "select"):
                        break
                elif stack and w.raw == stack[-1].closer and w.raw != ")":
                    block = closes(k)
                    if not self.reach[k]:
                        self.hide(block.start, k)
                elif w.raw in ("else", "elif"):
                    if stack and stack[-1].kind == "if":
                        event(k, "else" if w.raw == "else" else "branch", stack[-1])
                elif w.raw not in _KEYWORDS:
                    break
            if names[k] == "exec" and len(strip_wrappers(c.words)) == 1:
                back = any(op == ">&" and fd in ("", "1") for (op, _t), fd in zip(c.redirs, c.fds))
                if filed[k] and not back:
                    muted.append((k + 1, brackets))
                elif muted and back:                   # `exec 1>&3`: the output comes back
                    self.hide(muted.pop()[0], k - 1)
            self.owner.append(inside[-1] if inside else None)
        for start, _n in muted:
            self.hide(start, len(cmds) - 1)

    def _only_called(self, n: int, cmds: list) -> None:
        """A function whose answer nobody prints is as quiet as its callers: it is heard when it is
        called where it can be heard, or by a function that is."""
        by_name = {b.function: b for b in self.function_blocks}
        calls: dict = {}
        for k in range(n):
            name = self.names[k]
            if name == "trap" and len(cmds[k].words) > 2:      # `trap cleanup EXIT` calls it when the script ends
                name = re.split(r"[\s;]", cmds[k].words[1].plain.strip(), maxsplit=1)[0]
            if name in by_name and not self.quiet[k] and self.reach[k]:
                calls.setdefault(self.owner[k], set()).add(name)
        heard: set = set()
        todo = [None]
        while todo:
            for name in calls.get(todo.pop(), ()):
                if name not in heard:
                    heard.add(name)
                    todo.append(by_name[name])
        for b in self.function_blocks:
            if b.function not in heard:
                self.hide(b.start, b.end if b.end >= 0 else n - 1)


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
    """`head -c 4`, `openssl dgst`, `tr -c ...`, `tr A-Za-z x`, `printf %.4s`: what comes out is not the
    value any more."""
    args = [w.plain for w in words[1:]]
    if name in ("head", "tail"):
        for k, a in enumerate(args):
            if a.startswith(("-c", "--bytes")):
                number = a.lstrip("-bytesc=") or (args[k + 1] if k + 1 < len(args) else "")
                return not re.fullmatch(r"\+\d+|\d{3,}\w*|(?:1[7-9]|[2-9]\d)|\d+[A-Za-z]+", number)
        return False
    if name == "openssl":
        return not args or args[0] not in ("base64", "enc")
    if name == "tr":
        if any(a.startswith("-") and "c" in a for a in args):
            return True
        sets = [a for a in args if not a.startswith("-") or a == "-"]
        return len(sets) == 2 and len(sets[1]) == 1 and bool(re.search(r"\w-\w|\[:(?:alnum|alpha|graph|print)", sets[0]))
    if name == "printf":
        return bool(args and re.search(r"%-?\d*\.\d{1,2}s", args[0]))
    return False


def inner_text(word) -> str:
    """The text a program gets for a word like `"print(\\"x\\")"`: quotes and backslashes taken off."""
    raw = word.raw
    if len(raw) > 1 and raw[0] == raw[-1] == '"':
        return re.sub(r"\\([\"\\$`])", r"\1", raw[1:-1])
    return word.plain


_WRAP = {"sudo": 0, "doas": 0, "nohup": 0, "command": 0, "builtin": 0, "exec": 0, "env": 0, "nice": 0,
         "stdbuf": 0, "time": 0, "timeout": 1, "gtimeout": 1, "caffeinate": 0, "npx": 0, "bunx": 0, "dotenv": 0,
         "setsid": 0, "xvfb-run": 0}
_WRAP_RUN = {"uv": "run", "poetry": "run", "pipenv": "run", "pdm": "run", "hatch": "run", "rye": "run",
             "pnpm": "exec", "yarn": "exec"}


def clean_env(words: list) -> bool:
    """`env -i ... program`: the program gets none of the variables."""
    k = next((k for k, w in enumerate(words[:20]) if name_of(w) == "env"), None)
    return k is not None and any(w.plain in ("-", "-i", "--ignore-environment") for w in words[k + 1:k + 3])


def strip_wrappers(words: list) -> list:
    """The words without shell keywords (`if`, `then`, `!`) and programs that only start another one."""
    words = list(words)
    for _ in range(20):                    # `sudo sudo sudo ...` a thousand times is no command
        if not words:
            break
        name = name_of(words[0])
        if words[0].raw in _KEYWORDS:
            words = words[1:]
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
