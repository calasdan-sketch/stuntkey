"""Round 20: which words of a shell command only MENTION a .env file name.

hook.py refuses a command that names a .env file. That is right for `cat .env`
and wrong for `git commit -m "stop reading .env"`, `grep -rn process.env src`,
`echo .env >> .gitignore` or `git check-ignore -v .env`: in those the name is
text (a message, a search pattern, a line to write) or a name the program only
looks up, and no program ever reads the file's CONTENTS. This module takes a
command apart the way a shell does (quotes, operators, redirects, here-documents)
and says which words are such text, for a short list of commands whose
arguments are known. `blank_mentions` returns the command with those words
replaced by spaces; hook.py then looks for .env names in what is left.

Rules it keeps (each is a test in tests/test_r20_hook_qa.py):
* Anything it does not understand (an unclosed quote, a function or alias
  definition, `eval`, `xargs`, `read`, `source`) leaves the text UNCHANGED, so
  the old, stricter answer stands. It can only ever remove a refusal, never add one.
* A word with `$(...)`, backticks or `${...}` in it is never text: the shell
  makes something of it.
* The file operands of a reader are never text: `grep KEY .env` and `sed p .env`
  keep their .env, only the pattern / script word goes.
* Output that could run as commands (a pipe into `sh`, `python`, `xargs`, a
  redirect into a file that is not a plain note or ignore file) turns it off.
Pure standard library; no import of hook.py.
"""
from __future__ import annotations

import posixpath
import re

from .hooksec import lazy_re as _rx

MAX_LEN = 20_000               # a longer command is not taken apart (the old answer stands)
MAX_WORDS = 4_000


class _Bail(Exception):
    """The command is not something this module reads: leave it as it is."""


class _Word:
    __slots__ = ("s", "e", "raw", "plain", "subst")

    def __init__(self, s, e, raw, plain, subst):
        self.s, self.e, self.raw, self.plain, self.subst = s, e, raw, plain, subst


class _Cmd:
    __slots__ = ("words", "redirs", "fds", "heredocs", "literal", "pipe_next", "pipe_prev", "sep", "parens")

    def __init__(self):
        self.words: list = []          # the words, assignments and command name included
        self.redirs: list = []         # (operator, target word or None)
        self.fds: list = []            # for each of them, the number written in front of it, or ""
        self.heredocs: list = []       # (delimiter, body start, body end)
        self.literal: set = set()      # starts of the bodies whose delimiter is quoted: no variables in them
        self.parens = ""               # the "(", ")" and ";;" (as ";") before this command; "|" after a ")"
        self.pipe_next = False
        self.pipe_prev = False
        self.sep = ""


# --------------------------------------------------------------- the lexer

# `nest`: 0 reads quotes and brackets the plain way, as the hook's checks always have. From 1 on
# (scriptguard.py) `"$(cmd "with its own quotes")"`, comments and here-documents inside `$( )` are
# read as the shell reads them; the number is how deep the brackets are.

def _skip_quoted(text: str, i: int, q: str, nest: int = 0) -> int:
    """`i` is just after the opening quote `q`; the index just after the closing one."""
    n = len(text)
    while i < n:
        c = text[i]
        if q == '"' and c == "\\":
            i += 2
            continue
        if nest and q == '"' and c == "$" and text[i + 1:i + 2] == "(":
            if nest > 20:
                raise _Bail
            i = _skip_subst(text, i + 2, nest + 1)
            continue
        if c == q:
            return i + 1
        i += 1
    raise _Bail


_HERE_RE = _rx(r"<<(-?)[ \t]*(['\"]?)([\w.\-]+)\2")
_SUM_RE = _rx(r"\(\((?:[^()\n]|\([^()\n]*\)){0,400}\)\)")            # (( 1 << 2 )): a sum, not two brackets


def _skip_subst(text: str, i: int, nest: int = 0) -> int:
    """`i` is just after `$(`: the index just after the matching `)`."""
    n = len(text)
    depth = 1
    sums = not nest or text[i:i + 1] == "("             # $((1 << 2)): no comments or here-documents there
    waiting: list = []                                  # here-documents that start at the next line
    start = i
    cases: list = []                                    # for each open `case ... esac`: how deep the brackets were
    label = -1                                          # the first `)` that was read as a label of a `case`
    while i < n:
        c = text[i]
        if c == "\\":
            i += 2
            continue
        if c == "'":
            i = _skip_quoted(text, i + 1, "'")
            continue
        if c == '"':
            i = _skip_quoted(text, i + 1, '"', nest)
            continue
        if not sums and c in "ce" and text.startswith(("case", "esac"), i) and _own_word(text, i, start):
            if c == "c":
                cases.append(depth)
            elif cases:
                cases.pop()
            i += 4
            continue
        if cases and c == ")" and depth == cases[-1]:   # $(case $x in a) ... ;; esac): `a)` ends a label
            label = i if label < 0 else label
            i += 1
            continue
        if not sums and c == "#" and text[i - 1] in " \t\n;&|(":
            j = text.find("\n", i)
            i = n if j < 0 else j
            continue
        if not sums and c == "<" and text[i:i + 2] == "<<":
            m = _HERE_RE.match(text, i) if text[i + 2:i + 3] != "<" else None
            if m:
                waiting.append((m.group(3), m.group(1)))
            i = m.end() if m else i + 3
            continue
        if c == "\n" and waiting:
            i += 1
            for word, tabs in waiting:
                while i < n:
                    j = text.find("\n", i)
                    j = n if j < 0 else j
                    line = text[i:j].rstrip("\r")
                    i = j + 1
                    if (line.lstrip("\t") if tabs else line) == word:
                        break
            waiting = []
            continue
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    if label >= 0:
        return label + 1                                # no `esac` came: that `)` was the end after all
    raise _Bail


def _own_word(text: str, i: int, start: int) -> bool:
    """Is the four-letter word at `i` (`case`, `esac`) a command's first word there?"""
    if text[i + 4:i + 5] not in ("", " ", "\t", "\n", ";", ")", "&", "|"):
        return False
    k = i - 1
    while k >= start and text[k] in " \t":
        k -= 1
    return k < start or text[k] in "\n;&|("


def _word(text: str, i: int, nest: int = 0):
    """The word starting at `i`: (_Word, index after it)."""
    n = len(text)
    s = i
    subst = False
    plain: list = []
    while i < n:
        c = text[i]
        if c in " \t\n;&|()<>":
            if c in "<>" and i + 1 < n and text[i + 1] == "(":      # <(cmd) >(cmd)
                subst = True
                i = _skip_subst(text, i + 2, nest)
                continue
            break
        if c == "\\":
            if i + 1 >= n:
                raise _Bail
            if text[i + 1] != "\n":
                plain.append(text[i + 1])
            i += 2
            continue
        if c == "'":
            j = _skip_quoted(text, i + 1, "'")
            plain.append(text[i + 1:j - 1])
            i = j
            continue
        if c == '"':
            j = _skip_quoted(text, i + 1, '"', nest)
            body = text[i + 1:j - 1]
            if "$(" in body or "`" in body or "${" in body or "$((" in body:
                subst = True
            plain.append(body)
            i = j
            continue
        if c == "$" and i + 1 < n:
            d = text[i + 1]
            if d == "(":
                subst = True
                i = _skip_subst(text, i + 2, nest)
                continue
            if d == "{":
                subst = True
                j = text.find("}", i + 2)
                if j < 0:
                    raise _Bail
                i = j + 1
                continue
            if d == "'":                      # $'..' ANSI-C quoting
                j = i + 2
                while j < n and text[j] != "'":
                    j += 2 if text[j] == "\\" else 1
                if j >= n:
                    raise _Bail
                subst = True                   # escapes may spell anything: not text
                i = j + 1
                continue
        if c == "`":
            j = text.find("`", i + 1)
            if j < 0:
                raise _Bail
            subst = True
            i = j + 1
            continue
        plain.append(c)
        i += 1
    if i == s:
        raise _Bail
    return _Word(s, i, text[s:i], "".join(plain), subst), i


_REDIR_OPS = ("<<<", "<<-", "<<", "&>>", "&>", ">>", ">|", ">&", "<&", "<>", ">", "<")


def _lex(text: str, max_words: int = MAX_WORDS, nest: int = 0) -> list:
    """The simple commands of `text`, in order."""
    n = len(text)
    i = 0
    cmds: list = []
    cur = _Cmd()
    pending_redir = None            # an operator waiting for its target word
    pending_heredocs: list = []     # (cmd, delimiter, strip tabs, quoted) whose bodies start at the next newline
    count = 0
    fd = ""

    def end_cmd(sep: str):
        nonlocal cur
        if cur.words or cur.redirs:
            cur.sep = sep
            cmds.append(cur)
        was_pipe = sep in ("|", "|&")
        nxt = _Cmd()
        if not (cur.words or cur.redirs):        # `( a ) | b`: what stood before nothing belongs to the next one
            nxt.parens = cur.parens + ("|" if was_pipe else "")
        if was_pipe and (cur.words or cur.redirs):
            cur.pipe_next = True
            nxt.pipe_prev = True
        cur = nxt

    while i < n:
        c = text[i]
        if c in " \t":
            i += 1
            continue
        if c == "\n":
            if pending_redir is not None:
                raise _Bail
            end_cmd("\n")
            i += 1
            if pending_heredocs:
                for hcmd, delim, strip, quoted in pending_heredocs:
                    start = i
                    while True:
                        if i >= n:
                            raise _Bail
                        j = text.find("\n", i)
                        line = text[i:] if j < 0 else text[i:j]
                        if (line.lstrip("\t") if strip else line) == delim:
                            body_end = i
                            i = n if j < 0 else j + 1
                            break
                        if j < 0:
                            raise _Bail
                        i = j + 1
                    hcmd.heredocs.append((delim, start, body_end))
                    if quoted:
                        hcmd.literal.add(start)
                pending_heredocs = []
            continue
        if c == "\\" and text[i + 1:i + 2] == "\n":
            i += 2
            continue
        if c == "#" and (i == 0 or text[i - 1] in " \t\n;&|("):
            j = text.find("\n", i)
            i = n if j < 0 else j
            continue
        if c in ";&|()":
            if c == "&" and text[i + 1:i + 2] == ">":          # &> and &>> are redirects
                pass
            else:
                if pending_redir is not None:
                    raise _Bail
                two = text[i:i + 2]
                total = _SUM_RE.match(text, i) if nest and two == "((" else None
                if total:
                    i = total.end()
                    continue
                op = two if two in ("&&", "||", ";;", "|&") else c
                end_cmd(op)
                if op in ("(", ")", ";;"):
                    cur.parens += op[0]
                i += len(op)
                continue
        if c in "<>" or (c == "&" and text[i + 1:i + 2] == ">"):
            if text[i + 1:i + 2] == "(":
                pass
            else:
                if pending_redir is not None:
                    raise _Bail
                op = next(o for o in _REDIR_OPS if text.startswith(o, i))
                i += len(op)
                if op in ("<<", "<<-"):
                    while i < n and text[i] in " \t":
                        i += 1
                    w, i = _word(text, i, nest)
                    if w.subst:
                        raise _Bail
                    pending_heredocs.append((cur, w.plain, op == "<<-", w.raw != w.plain))
                    cur.redirs.append((op, None))
                    cur.fds.append("")
                    continue
                pending_redir = op
                continue
        w, i = _word(text, i, nest)
        count += 1
        if count > max_words:
            raise _Bail
        if pending_redir is not None:
            cur.redirs.append((pending_redir, w))
            cur.fds.append(fd)
            fd = ""
            pending_redir = None
        elif w.plain.isdigit() and i < n and text[i] in "<>":
            fd = w.plain                                      # `2>file`: the 2 is a file descriptor
        else:
            cur.words.append(w)
    if pending_redir is not None or pending_heredocs:
        raise _Bail
    end_cmd("")
    return cmds


# ------------------------------------------------------------ what is text

_INTERPRETER_RE = _rx(
    r"(?:ba|z|da|k|c|tc|fi|a)?sh|python[\d.]*|py|node(?:js)?|deno|bun|perl|ruby|php|lua|pwsh|powershell|cmd|"
    r"eval|exec|source|\.|xargs|parallel|env|busybox|sudo|su|doas|ssh|screen|tmux|watch|timeout|nohup|"
    r"command|builtin|time|nice|stdbuf|script|expect", re.I)
_WRAPPERS = frozenset({"sudo", "time", "nohup", "command", "builtin"})
# a function definition (`echo() { cat "$1"; }`) changes what a command word means
_INDIRECT_RE = _rx(r"\w[ \t]*\([ \t]*\)[ \t]*\{")
# commands that take file names or commands from their input or from a variable
_INDIRECT_WORDS = frozenset({"xargs", "parallel", "eval", "source", ".", "read", "mapfile", "readarray", "alias",
                             "function", "trap", "coproc", "exec", "unalias"})
_SAFE_CONSUMERS = frozenset({"cat", "head", "tail", "sort", "uniq", "wc", "tr", "cut", "column", "less", "more",
                             "tee", "nl", "fold", "rev", "paste", "sed", "awk"})
# files a note or an ignore line may be appended to (a file that might be RUN is not on this list)
_NOTE_FILE_RE = _rx(
    r"(?:^|/)(?:\.(?:git|docker|npm|eslint|prettier|vercel|helm|cf|gcloud)ignore|\.gitattributes|exclude|"
    r"[\w.\-]*\.(?:md|markdown|txt|rst|log|out|csv|ignore|notes?))$", re.I)
_SAFE_SINKS = frozenset({"/dev/null", "/dev/stderr", "/dev/stdout", "&1", "&2", "1", "2", "-"})
# text written into a file that looks like a command line reading a file (`cat .env`, `cp .env x`): it may be
# run later (`sh notes.txt`), so it is not "just text". Plain mentions (".env", "add .env to .gitignore") are.
_COMMANDISH_RE = _rx(
    r"(?:^|[\s;&|(`'\"])(?:cat|less|more|head|tail|grep|egrep|rg|sed|awk|source|cp|mv|curl|wget|python[\d.]*|node|perl|"
    r"ruby|php|xargs|base64|xxd|od|strings|tac|nl|cut|sort|uniq|tee|bat|scp|rsync|tar|zip|openssl|nano|vim?|emacs|"
    r"type|gc|Get-Content|\.)[ \t][^\n]{0,120}", re.I)
_ASSIGN_RE = _rx(r"[A-Za-z_]\w*\+?=")

_GIT_VALUE_OPTS = {"commit": {"-m", "--message"},
                   "log": {"--grep", "-S", "-G", "--author", "--committer", "--format", "--pretty"},
                   "shortlog": {"--grep", "-S", "-G", "--author", "--format"},
                   "rev-list": {"--grep", "-S", "-G", "--author", "--format"}}
_GH_VALUE_OPTS = {"--title", "-t", "--body", "-b", "--message", "-m", "--notes", "-n", "--comment", "--description", "-d"}
_GREP_VALUE_SHORT = frozenset("efmABCdD")
_GREP_VALUE_LONG = frozenset({"--regexp", "--file", "--max-count", "--after-context", "--before-context", "--context",
                              "--include", "--exclude", "--exclude-dir", "--exclude-from", "--directories", "--devices",
                              "--label", "--binary-files", "--color", "--colour"})
_RG_VALUE_SHORT = frozenset("egtTmABCjMrEf")
_RG_VALUE_LONG = frozenset({"--regexp", "--file", "--glob", "--iglob", "--type", "--type-not", "--max-count",
                            "--after-context", "--before-context", "--context", "--threads", "--max-columns",
                            "--replace", "--encoding", "--pre", "--type-add", "--ignore-file", "--max-depth",
                            "--max-filesize", "--sort", "--sortr", "--colors", "--path-separator"})
_SED_VALUE_SHORT = frozenset("efl")
_SED_VALUE_LONG = frozenset({"--expression", "--file", "--line-length"})

_SED_ADDR = r"(?:\d+|\$|/(?:[^/\\\n]|\\.)*/[IM]*)"
_SED_CMD = (r"[ \t]*(?:" + _SED_ADDR + r"(?:[ \t]*,[ \t]*" + _SED_ADDR + r")?)?[ \t]*!?[ \t]*"
            r"(?:[dpPDnNqQ=]|s(?P<d>[/|#,:])(?:(?!(?P=d))[^\\\n]|\\.)*(?P=d)(?:(?!(?P=d))[^\\\n]|\\.)*(?P=d)[gpiImM0-9]*)[ \t]*")
_SED_CMD_RE = _rx(_SED_CMD)


def _safe_sed_script(script: str) -> bool:
    """A sed script that only matches, substitutes, deletes or prints: no `e`
    (runs a command), `r`/`R`/`w`/`W` (reads or writes a file), no `e`/`w` flag."""
    pos = 0
    n = len(script)
    while pos < n:
        m = _SED_CMD_RE.match(script, pos)
        if not m or m.end() == pos:
            return False
        pos = m.end()
        if pos < n:
            if script[pos] not in ";\n":
                return False
            pos += 1
    return True


def _basename(w: _Word):
    if w.subst:
        return None
    return posixpath.basename(w.plain.replace("\\", "/")).lower() or None


def _split_opts(args: list, value_short, value_long) -> tuple:
    """(options, positionals): an option is (name, value word or None, whole word).
    `--` ends the options. A short cluster whose last letter takes a value uses
    the rest of the cluster, or the next word."""
    opts: list = []
    pos: list = []
    i = 0
    n = len(args)
    ended = False
    while i < n:
        w = args[i]
        p = w.plain
        i += 1
        if ended or not p.startswith("-") or p == "-":
            pos.append(w)
            continue
        if p == "--":
            ended = True
            continue
        if p.startswith("--"):
            name, eq, val = p.partition("=")
            if eq:
                opts.append((name, w, w))
            elif name in value_long and i < n:
                opts.append((name, args[i], w))
                i += 1
            else:
                opts.append((name, None, w))
            continue
        # a cluster of short options
        for k, ch in enumerate(p[1:], 1):
            if ch in value_short:
                if k + 1 < len(p):
                    opts.append(("-" + ch, w, w))        # value is the rest of this word
                elif i < n:
                    opts.append(("-" + ch, args[i], w))
                    i += 1
                else:
                    opts.append(("-" + ch, None, w))
                break
        else:
            opts.append((p, None, w))
    return opts, pos


def _note_target(w) -> bool:
    return (w is not None and not w.subst
            and (w.plain in _SAFE_SINKS or bool(_NOTE_FILE_RE.search(w.plain.replace("\\", "/")))))


def _exempt_for(cmd: _Cmd, nxt) -> list:
    """The words of one simple command that are text or names only looked up."""
    words = list(cmd.words)
    while words and not words[0].subst and _ASSIGN_RE.match(words[0].plain):
        words.pop(0)
    if not words:
        return []
    if _basename(words[0]) in _WRAPPERS:
        if len(words) < 2 or words[1].plain.startswith("-"):
            return []
        words.pop(0)
    name = _basename(words[0])
    if name is None:
        return []
    args = words[1:]
    out: list = []
    if name in ("echo", "printf", "write-output", "write-host", "print"):
        writes_file = False
        for op, target in cmd.redirs:
            if op in ("<", "<<", "<<-", "<<<", "<&", "<>"):
                return []
            if not _note_target(target):
                return []
            if target is not None and target.plain not in _SAFE_SINKS:
                writes_file = True
        if writes_file:
            args = [w for w in args if not _COMMANDISH_RE.search(w.plain)]
        if cmd.pipe_next:
            if nxt is None or _basename(nxt.words[0] if nxt.words else None) not in _SAFE_CONSUMERS:
                return []
            for w in nxt.words[1:]:
                if not w.plain.startswith("-") and not _note_target(w):
                    return []
            for op, target in nxt.redirs:
                if not _note_target(target):
                    return []
        return [w for w in args if not w.subst]
    if name == "git":
        i = 0
        while i < len(args):                      # git [-C dir] [-c k=v] [--no-pager] SUBCOMMAND
            p = args[i].plain
            if p in ("-C", "-c"):
                i += 2
            elif p.startswith("-"):
                i += 1
            else:
                break
        if i >= len(args) or args[i].subst:
            return []
        sub = args[i].plain
        rest = args[i + 1:]
        if sub in _GIT_VALUE_OPTS:
            values = _GIT_VALUE_OPTS[sub]
            opts, _pos = _split_opts(rest, frozenset(o[1] for o in values if len(o) == 2 and not o.startswith("--")),
                                     frozenset(o for o in values if o.startswith("--")))
            for oname, val, whole in opts:
                if oname in values and val is not None and not val.subst:
                    out.append(val)
            return out
        if sub == "check-ignore" or sub == "ls-files" or sub == "status":
            return [w for w in rest if not w.subst and not w.plain.startswith("-")]
        if sub == "rm":
            if any(w.plain in ("--cached", "--staged") for w in rest):
                return [w for w in rest if not w.subst and not w.plain.startswith("-")]
        return []
    if name == "gh":
        for k, w in enumerate(args):
            if w.plain in _GH_VALUE_OPTS and k + 1 < len(args) and not args[k + 1].subst:
                out.append(args[k + 1])
            elif "=" in w.plain and w.plain.split("=", 1)[0] in _GH_VALUE_OPTS and not w.subst:
                out.append(w)
        return out
    if name in ("grep", "egrep", "fgrep", "rg"):
        if name == "rg":
            opts, pos = _split_opts(args, _RG_VALUE_SHORT, _RG_VALUE_LONG)
        else:
            opts, pos = _split_opts(args, _GREP_VALUE_SHORT, _GREP_VALUE_LONG)
        pats = [v for oname, v, _w in opts if oname in ("-e", "--regexp") and v is not None]
        from_file = any(oname in ("-f", "--file") for oname, _v, _w in opts)
        if not pats and pos and not from_file:       # `grep -f pats .env`: no pattern word, the .env is the file
            pats = [pos[0]]
        return [w for w in pats if not w.subst]
    if name == "sed":
        opts, pos = _split_opts(args, _SED_VALUE_SHORT, _SED_VALUE_LONG)
        if any(o in ("-f", "--file") for o, _v, _w in opts):
            return []
        scripts = [v for oname, v, _w in opts if oname in ("-e", "--expression") and v is not None]
        if not scripts and pos:
            scripts = [pos[0]]
        good = []
        for w in scripts:
            if w.subst:
                continue
            body = w.plain
            if w in [v for oname, v, _x in opts if v is not None and v is _x]:   # `-es/x/y/`: the word holds the option too
                body = body[2:] if body.startswith("-e") else body
            if _safe_sed_script(body):
                good.append(w)
        return good
    if name in ("ls", "stat"):
        if cmd.pipe_next:
            return []
        return [w for w in args if not w.subst]
    if name in ("test", "[", "[["):
        return [w for w in args if not w.subst]
    return []


def _heredoc_text(cmd: _Cmd, text: str) -> list:
    """The (start, end) of here-document bodies that are only data: fed to cat, tee,
    git or gh, with the output going nowhere or to a note file."""
    if not cmd.heredocs:
        return []
    words = list(cmd.words)
    while words and not words[0].subst and _ASSIGN_RE.match(words[0].plain):
        words.pop(0)
    name = _basename(words[0]) if words else None
    if name not in ("cat", "tee", "git", "gh"):
        return []
    if cmd.pipe_next:
        return []
    for op, target in cmd.redirs:
        if op in (">", ">>", ">|", "&>", "&>>") and not _note_target(target):
            return []
    if name == "tee" and any(not w.plain.startswith("-") and not _note_target(w) for w in words[1:]):
        return []
    out = []
    writes_file = any(op in (">", ">>", ">|", "&>", "&>>") for op, _t in cmd.redirs) or name == "tee"
    for _d, s, e in cmd.heredocs:
        if writes_file and _COMMANDISH_RE.search(text[s:e]):
            continue
        out.append((s, e))
    return out


def blank_mentions(text: str) -> str:
    """`text` with the words that only mention a file name replaced by spaces
    (newlines kept). Unchanged when it is not understood or there is nothing to do."""
    if len(text) > MAX_LEN or _INDIRECT_RE.search(text):
        return text
    try:
        cmds = _lex(text)
    except (_Bail, RecursionError):
        return text
    for c in cmds:
        words = [w for w in c.words if not (not w.subst and _ASSIGN_RE.match(w.plain))]
        if any(_basename(w) in _INDIRECT_WORDS or w.plain in _INDIRECT_WORDS for w in words[:3]):
            return text
        if words and _basename(words[0]) is not None and _INTERPRETER_RE.fullmatch(_basename(words[0])):
            # a program fed by a pipe or a here-document runs what it is given
            if c.pipe_prev or any(op in ("<", "<<", "<<-", "<<<", "<&") for op, _t in c.redirs):
                return text
    spans: list = []
    for k, c in enumerate(cmds):
        nxt = cmds[k + 1] if c.pipe_next and k + 1 < len(cmds) else None
        spans.extend((w.s, w.e) for w in _exempt_for(c, nxt))
        spans.extend(_heredoc_text(c, text))
    if not spans:
        return text
    out = list(text)
    for s, e in spans:
        for j in range(s, e):
            if out[j] != "\n":
                out[j] = " "
    return "".join(out)


# ------------------------------------------------------------ the argument lists

_GUARD_WRAPPERS = frozenset({"sudo", "doas", "time", "nohup", "command", "builtin", "exec", "env", "nice", "stdbuf"})
_SHELLS = frozenset({"sh", "bash", "zsh", "dash", "ksh", "ash"})
# options of a wrapper that take a value (`env -u NAME git ...`, `sudo -u root git ...`)
_WRAPPER_VALUE_OPTS = {"env": ("-u", "-C", "-S", "--unset", "--chdir"),
                       "sudo": ("-u", "-g", "-h", "-p", "-C", "-D", "-R", "-T", "-U", "--user", "--group", "--host",
                                "--prompt", "--chdir", "--close-from", "--chroot", "--command-timeout"),
                       "doas": ("-u", "-C"), "nice": ("-n", "--adjustment"), "stdbuf": ("-i", "-o", "-e")}


def argvs(text: str, depth: int = 0):
    """The simple commands of `text` as lists of words (a word with `$(...)` or a
    variable in it is the single character \\x00). Wrappers (`sudo`, `time`, `env
    A=1`) are taken off the front, and `bash -c "..."` is read inside. None when
    the text is not understood."""
    if len(text) > MAX_LEN * 2 or depth > 2:
        return None
    try:
        cmds = _lex(text)
    except (_Bail, RecursionError):
        return None
    out: list = []
    for c in cmds:
        words = list(c.words)
        while words and not words[0].subst and (_ASSIGN_RE.match(words[0].plain)
                                                  or _basename(words[0]) in _GUARD_WRAPPERS):
            first = words.pop(0)
            if _basename(first) in _GUARD_WRAPPERS:
                takes = _WRAPPER_VALUE_OPTS.get(_basename(first), ())
                while words and not words[0].subst and words[0].plain.startswith("-"):
                    opt = words.pop(0).plain
                    if opt in takes and words:
                        words.pop(0)
        if not words:
            continue
        argv = ["\x00" if w.subst else w.plain for w in words]
        out.append(argv)
        if _basename(words[0]) in _SHELLS:
            for k in range(1, len(words) - 1):
                if words[k].plain.startswith("-") and "c" in words[k].plain[1:] and not words[k + 1].subst:
                    inner = argvs(words[k + 1].plain, depth + 1)
                    if inner:
                        out.extend(inner)
                    break
    return out


# ---- the same reading of a command, for scriptguard.py -------------------------------
Bail = _Bail
Word = _Word
basename = _basename
ASSIGN_RE = _ASSIGN_RE
WRAPPER_VALUE_OPTS = _WRAPPER_VALUE_OPTS


def lex(text: str, max_words: int = MAX_WORDS) -> list:
    return _lex(text, max_words, 1)


def skip_subst(text: str, i: int) -> int:
    return _skip_subst(text, i, 1)
