"""What a command would do with a key once it runs, read from the script it starts.

`bash deploy.sh`, `python scripts/sync.py` and `npm run release` are clean as
text. The key leaves from INSIDE the program they start. So before such a
command runs, the hook opens the script it names and looks for three plain
things; and it looks for the third one in the command itself as well:

  1. it prints a whole `.env` file (`cat .env`, or the same in Python);
  2. it prints a key out of a variable (`echo $OPENAI_API_KEY`), or every
     variable (`env`) while this computer's environment holds a key;
  3. it sends a key to a server that is not the key's own: `$GITHUB_TOKEN` to
     anything but GitHub, or a whole `.env` file to any remote server.

Using a key is normal work and is not touched: `source .env`, `load_dotenv()`,
`export $(grep -v '^#' .env | xargs)`, `echo "$T" | docker login
--password-stdin`, `curl -H "Authorization: Bearer $GITHUB_TOKEN"
https://api.github.com/user`, a script that reads five keys and calls five
vendors. keyhosts.py says which servers a key may go to; a variable with no
known owner (`API_KEY`) is never refused for where it goes.

Read: shell scripts, Python (its syntax tree), JavaScript / TypeScript (by
pattern), PowerShell and batch files (line by line), and `npm run` style scripts
in package.json; and the scripts THOSE start, a few steps deep. Installed
packages (node_modules, site-packages, /usr) are not opened.

What it does NOT see (plain list; no reading of text can fix the last three):
  * Ruby, Perl, PHP, Makefiles, compiled programs, a module a script imports;
  * a server's address that is worked out as the script runs;
  * a key in a variable with no known owner, sent anywhere;
  * a script that hides what it does, or is changed after it was read.
Against those, keep the key out of the script's reach: let stuntkey make the
call, or run the agent's commands in a sandbox that denies the file and the
variable (SECURITY.md says how).

Fails open on purpose: a script it cannot open or understand is not refused,
because that is most of the scripts in the world. Pure standard library.
"""
from __future__ import annotations

import contextlib
import os
import re
import stat
import time

from . import hookcmd, hooksec, keyhosts, scriptrules as rules, shelltext
from .hooksec import lazy_re as _rx

MAX_FILES = 12                 # scripts opened for one command
MAX_DEPTH = 4                  # a script that starts a script that starts ...
TIME_BUDGET = 1.5              # seconds for one command, well inside the hook's own allowance
MAX_BYTES = 200_000            # a bigger file is not a hand-written script

MAX_WORDS = 60_000             # in one shell script (hookcmd's own limit is for one command)
MAX_JSON = 1_000_000           # a package.json

# where installed programs live: not the project's own scripts
_PACKAGES_RE = _rx(r"(?:^|/)(?:node_modules|site-packages|dist-packages|\.venv|venv|\.tox|\.git)/", re.I)
_SYSTEM_RE = _rx(
    r"^/(?:usr|bin|sbin|opt|lib|lib64|snap|nix|System|Library|Applications)/|"
    r"^[A-Za-z]:/(?:Windows|Program Files(?: \(x86\))?)/", re.I)

_PYTHON_RE = _rx(r"(?:python[\d.]*|pypy[\d.]*|py)\Z", re.I)
_JS_RE = _rx(r"(?:node(?:js)?|bun|deno|tsx|ts-node)\Z", re.I)
_SHELLS = frozenset({"sh", "bash", "zsh", "dash", "ksh", "ash"})
_PWSH = frozenset({"pwsh", "powershell"})
_NPM = frozenset({"npm", "pnpm", "yarn", "bun"})
_KIND_BY_EXT = {".py": "python", ".sh": "shell", ".bash": "shell", ".zsh": "shell", ".js": "js", ".mjs": "js",
                ".cjs": "js", ".ts": "js", ".mts": "js", ".cts": "js", ".tsx": "js", ".jsx": "js",
                ".ps1": "lines", ".bat": "lines", ".cmd": "lines"}

_SCRIPT_DIR_RE = _rx(r"dirname\s+(?:--\s+)?\S*(?:\$0|\$\{?BASH_SOURCE)[^)]*\)*(?P<rest>(?:/[\w.\-]+)*)")
_URL_RE = _rx(r"(?<![a-z0-9+.\-])[a-z][a-z0-9+.\-]{0,20}://[^\s\"'`<>|;,)}\\]+", re.I)
# programs that hand out keys: `T=$(gh auth token)` fills T with one, `TOKEN=$(date +%s)` does not
_KEY_SOURCES = frozenset({"gh", "op", "security", "secret-tool", "aws", "vault", "pass", "gcloud", "bw", "doppler",
                          "az", "heroku", "infisical", "sops", "chamber", "lpass"})
# a line that opens a block which only decides whether, or how often, what is inside it runs
_CONTROL_RE = _rx(r"\s*(?:[})]\s*)?(?:(?:if|elseif|else|foreach|for|while|do|until|try|catch|finally|switch|function|"
                  r"filter)\b|[\w:-]+\s*\(\s*\))", re.I)
_PS_FUNCTION_RE = _rx(r"\s*(?:function|filter)\s+(?:\w+:)?([\w-]+)", re.I)
_PS_TAKEN_RE = _rx(r"\s*\$[\w:.]+\s*[+]?=|\s*return\b", re.I)         # `$x = ...`: not shown here
_PS_SHOWN_RE = _rx(r"\s*(?:Out-(?:Host|Default|String)|Format-\w+|Write-(?:Host|Output))\b", re.I)
_PS_IN_TEXT_RE = _rx(r"\bWrite-(?:Host|Output)\b[^|;\n]{0,200}?\(\s{0,9}([\w-]+)\s{0,9}\)", re.I)
# one line, several statements: `a; b`, `try { a } catch { b }`, `if (x) { a } else { b }`
_STATEMENT_RE = _rx(r";|\}\s*(?:catch|finally|else|elseif)\b[^{]*\{|\btry\s*\{", re.I)
# `if [ -z "$X" ]; then`, `if [[ -z ${X:-} ]]; then`, `if test -z "$X"; then`
_EMPTY_RE = _rx(r"if[ \t]+(?:\[\[?|test)[ \t]+-z[ \t]+\"?\$\{?([A-Za-z_]\w*)(?::-)?\}?\"?[ \t]*(?:\]\]?)?[ \t]*(?:;|\n)[ \t\n]*then\b")
_COMMENTS_ONLY_RE = _rx(r"(?:[\^$#*|()+?\s]|\\s|\[\[:(?:space|blank):\]\])*\Z")   # the pattern of `grep -v '^#' .env`
# PowerShell and batch: what is only looked at
_LOOKED_AT_RE = _rx(r"\[bool\]\s*\$env:\w+|\$env:\w+\.(?:Length|Substring|StartsWith)\b|"
                    r"\[string\]::IsNullOr(?:Empty|WhiteSpace)\(\s*\$env:\w+\s*\)|"
                    r"\bif\s+(?:/i\s+)?(?:not\s+)?(?:defined\s+\w+|\"[^\"]*\"\s*==\s*\"[^\"]*\"|\S+==\S*)", re.I)
_SHOW_FILE_RE = _rx(r"\s*(?:Get-Content|gc|cat|type)\s+(?:-(?:Path|Raw|LiteralPath)\s+)*[\"']?([\w.:/\\-]+)[\"']?"
                    r"\s*(?:-Raw\s*)?\Z", re.I)


def _called_and_shown(rows) -> set:
    """The PowerShell functions whose output goes to the screen: called as a statement of their own,
    or printed. Not those whose output goes into a variable, a file or another program."""
    out: set = set()
    for row in rows:
        if len(row) > 5000:
            continue
        out |= {m.lower() for m in _PS_IN_TEXT_RE.findall(row)}
        for statement in row.partition(" #")[0].split(";"):
            if _PS_TAKEN_RE.match(statement):
                continue
            for piece in re.split(r"[{}]", statement):
                head, pipe, to = piece.partition("|")
                words = head.split()
                if words and words[0] in ("&", "."):
                    del words[0]
                if words and not any(c in head for c in "=()>") and (not pipe or _PS_SHOWN_RE.match(to)):
                    out.add(words[0].lower())
    return out


class Finding(str):
    """The whole deny message."""


class _OutOfTime(Exception):
    """TIME_BUDGET is used up: what was not read is let through (see the module text)."""


class Walk:
    """One command and everything it starts. `environ`: the hook's own environment,
    which is the one Claude Code gives the commands too. `find_env_files`: hook.py's
    finder of real .env files in a text, handed in so that this module needs no hook."""

    def __init__(self, find_env_files, environ=None, home: str | None = None):
        self.find_env_files = find_env_files
        self.environ = os.environ if environ is None else environ
        self.extra = keyhosts.extra_hosts(home)
        self.seen: set = set()
        self.silent = 0                # above 0: what is printed here does not reach the chat
        self.pushed: list = []         # pushd's folders
        self._env_keys = None
        self.root = ""                 # the folder the command starts in: its files are the project's own
        self.virtual: dict = {}        # path -> text a here-document in this very command writes there
        self.until = time.monotonic() + TIME_BUDGET
        # What the program being read was started with. `given`: the names of variables it got
        # another value for, or does not get at all. `bare`: it gets none of the caller's variables.
        self.given: frozenset = frozenset()
        self.bare = 0
        self.fixed_line = 0            # above 0: the line, in the file being read, of the command that is checked

    def tick(self) -> None:
        if time.monotonic() > self.until:
            raise _OutOfTime

    def gets(self, name: str) -> bool:
        """Does the program being read get the environment's own value of this variable?"""
        return not self.bare and name not in self.given

    def env_file_in(self, text: str) -> bool:
        """Does this word or string name a real .env file (not a template, not `process.env`)?"""
        return ".env" in text.lower() and bool(self.find_env_files(text, idioms=True))

    # ------------------------------------------------------------ files

    def _installed(self, path: str) -> bool:
        """Not the project's own script: a package, or a program of the system. A project kept
        in /opt/app or /usr/src/app is a project: what is under the working folder counts as its own."""
        flat = path.replace("\\", "/")
        if _PACKAGES_RE.search(flat):
            return True
        root = self.root.replace("\\", "/").rstrip("/")
        own = root.count("/") >= 2 and root not in ("/usr/local", "/usr/bin") and flat.startswith(root + "/")
        return bool(_SYSTEM_RE.search(flat)) and not own

    def _read(self, path: str):
        """(text, kind by its name or first line) or None."""
        flat = path.replace("\\", "/")
        if path in self.virtual:
            text = self.virtual[path]
        else:
            if len(self.seen) >= MAX_FILES or self._installed(path):
                return None
            raw = _file_bytes(path, MAX_BYTES, self._installed)
            if raw is None or b"\0" in raw[:4096]:
                return None                    # a program, not a script
            text = raw.decode("utf-8-sig", "replace").replace("\r\n", "\n")
        kind = _KIND_BY_EXT.get(os.path.splitext(flat)[1].lower())
        if kind is None and text.startswith("#!"):
            first = text[:200].split("\n", 1)[0]
            words = re.split(r"[\s/]+", first[2:])
            for w in words:
                if w in _SHELLS:
                    kind = "shell"
                elif _PYTHON_RE.match(w):
                    kind = "python"
                elif _JS_RE.match(w):
                    kind = "js"
        return text, kind

    def file(self, name: str, cwd: str | None, kind: str | None, depth: int, run_cwd: str | None = None,
             variables: rules.Vars | None = None) -> None:
        """Read one script and check it. `kind` None: decided by its name or first line.
        `variables`: the shell's own, for a script it reads into itself (`source lib.sh`)."""
        with self._at(0):                              # the lines of that file are its own
            self._file(name, cwd, kind, depth, run_cwd, variables)

    @contextlib.contextmanager
    def _at(self, line: int):
        """What is read in here is written at this line of the file being read (0: at its own lines)."""
        before, self.fixed_line = self.fixed_line, line
        try:
            yield
        finally:
            self.fixed_line = before

    def at_line(self, line: int):
        """For a command that a script starts from one of its lines (`python -c`, `bash <<EOF`,
        subprocess.run): what that command does stands at this line of the script."""
        return self._at(self.fixed_line or line)

    def _file(self, name, cwd, kind, depth, run_cwd, variables) -> None:
        if depth > MAX_DEPTH or not name or len(name) > 400 or "$" in name or "\x00" in name:
            return
        path = _native(_home_path(name))
        if not os.path.isabs(path):
            if cwd is None:
                return
            path = os.path.join(cwd, path)
        path = os.path.normpath(path)
        key = (os.path.normcase(path), kind, self.silent > 0)
        if key in self.seen:
            return
        got = self._read(path)
        if got is None:
            return
        self.seen.add(key)
        self.tick()
        text, own_kind = got
        kind = kind or own_kind
        where = name.replace("\\", "/")
        if kind == "shell":
            self.shell(text, run_cwd if run_cwd is not None else cwd, where, depth, os.path.dirname(path), variables)
        elif kind == "python":
            from . import scriptcode
            scriptcode.python(self, text, where, run_cwd if run_cwd is not None else cwd, depth)
        elif kind == "js":
            from . import scriptcode
            scriptcode.javascript(self, text, where, run_cwd if run_cwd is not None else cwd, depth)
        elif kind == "lines":
            self.lines(text, where)

    def npm(self, script: str, cwd: str | None, depth: int) -> None:
        """`npm run <script>`: its line in package.json is a shell command."""
        if cwd is None or depth > MAX_DEPTH:
            return
        import json
        path = os.path.join(cwd, "package.json")
        key = (os.path.normcase(path), script, self.silent > 0)
        if key in self.seen or len(self.seen) >= MAX_FILES:
            return
        self.seen.add(key)
        raw = _file_bytes(path, MAX_JSON)
        try:
            data = json.loads(raw.decode("utf-8-sig", "replace")) if raw else None
        except (ValueError, RecursionError):
            return
        scripts = data.get("scripts") if isinstance(data, dict) else None
        if not isinstance(scripts, dict):
            return
        for name in ("pre" + script, script, "post" + script):
            line = scripts.get(name)
            if isinstance(line, str) and line.strip():
                with self._at(0):
                    self.shell(line, cwd, f"the package.json script \"{name}\"", depth + 1, cwd)

    # ------------------------------------------------------------ secrets

    def check_send(self, names, hosts, where: str, line: int) -> None:
        line = self.fixed_line or line
        for host in hosts:
            for name in names:
                whole = name in (rules.ENV_FILE, rules.ALL_VARS)
                # "A|B": one of these keys, which one is settled while the program runs. The server
                # is wrong only when none of them may go there.
                one_of = [name] if whole else rules.one_of(name)
                if not any(keyhosts.may_go(host, None if whole else n, self.extra) for n in one_of):
                    rules.refuse_send(one_of[0], host, where, line)

    def shown(self, name: str, where: str, line: int, loads_env: bool = False) -> None:
        """This secret would be printed: refuse, unless the output goes elsewhere. A name that
        only looks like a key's (DEMO_PASSWORD) counts when there is a key in it here: in the
        environment, or in the .env file that the script loads."""
        if self.silent:
            return
        line = self.fixed_line or line
        if rules.ONE_OF in name:
            for part in rules.one_of(name):            # whichever it is, it is printed
                self.shown(part, where, line, loads_env)
            return
        if name == rules.ENV_FILE:
            rules.refuse_print("a whole .env file, keys included", where, line)
        elif name == rules.ALL_VARS:
            if self.env_keys():
                rules.refuse_print("every environment variable, and there is a key among them", where, line)
        elif loads_env or name in keyhosts.OWNERS or name in self.env_keys():
            rules.refuse_print(f"the key in {name}", where, line)

    def env_keys(self) -> frozenset:
        """The names of the environment's variables that hold a key, by projectmask's rule."""
        if self._env_keys is None:
            from . import projectmask
            self._env_keys = frozenset(projectmask.env_names(self.environ))
        return self._env_keys

    # ------------------------------------------------------------ line by line

    def lines(self, text: str, where: str) -> None:
        """PowerShell, batch, and shell text that could not be taken apart. A statement that
        names a sender, a variable with a known owner and only addresses that are not the
        owner's. And, in a script, a line that shows a keys file or a key's variable."""
        text = _without_block_comments(text)
        text = re.sub(r"[`^\\][ \t]*\r?\n", " ", text)
        rows = text.splitlines()
        called = _called_and_shown(rows) if ".env" in text.lower() else ()
        blocks: list = []                      # for each open `{` or `(`: is it only an `if`, a loop, a `try`?
        for n, line in enumerate(rows, 1):
            if n % 200 == 0:
                self.tick()
            if len(line) > 5000 or re.match(r"\s*(?:@?rem\b|#|::|//)", line, re.I):
                continue
            shows = _SHOW_FILE_RE.match(line) if where and ".env" in line.lower() else None
            # inside `$x = & { ... }`, `@( ... )` or a function, and in front of a `|`, what comes out is taken
            if shows and all(blocks) and not (n < len(rows) and rows[n].lstrip().startswith("|")) and \
                    self.env_file_in(shows.group(1)):
                self.shown(rules.ENV_FILE, where, n)
            if "{" in line or "(" in line or "}" in line or ")" in line:
                control = bool(_CONTROL_RE.match(line))
                made = _PS_FUNCTION_RE.match(line)
                if made:                       # `Name` on a line of its own shows it; `$x = Name` takes it
                    control = made.group(1).lower() in called
                for m in re.finditer(r"[{}()]", re.sub(r"\"[^\"]*\"|'[^']*'", "", line)):
                    if m.group() in "{(":
                        blocks.append(control)
                    elif blocks:
                        blocks.pop()
                del blocks[:-200]
            if "://" not in line:
                continue
            line = _LOOKED_AT_RE.sub(" ", _without_conditions(line))
            for part in _STATEMENT_RE.split(line):
                if not hooksec.SENDER_RE.search(part):
                    continue
                names = [x for x in rules.names_in(part) if x in keyhosts.OWNERS and rules.key_named(x)]
                hosts = [h for h in (keyhosts.host_of(u) for u in _URL_RE.findall(part)) if h]
                for name in names if hosts else ():
                    if not any(keyhosts.may_go(h, name, self.extra) for h in hosts):
                        rules.refuse_send(name, hosts[0], where, n)

    # ------------------------------------------------------------ shell

    def shell(self, text: str, cwd: str | None, where: str = "", depth: int = 0, here: str | None = None,
              variables: rules.Vars | None = None) -> None:
        """Check a shell command (`where` empty) or a shell script. `here`: the script's own folder."""
        if depth > MAX_DEPTH:
            return
        self.tick()
        plain, functions, lists = shelltext.plain_functions(text)
        try:
            cmds = hookcmd.lex(plain, MAX_WORDS)
        except (hookcmd.Bail, RecursionError):
            self.lines(text, where)
            return
        v = variables
        if v is None:
            v = rules.Vars()
            v.given, v.bare = self.given, bool(self.bare)
        plan = shelltext.Layout(cmds, plain, functions)
        script = _Script(text, where, depth, here, lists, plan, cmds)
        frames: list = []
        first = 0
        for k, c in enumerate(cmds):
            if k % 50 == 0:
                self.tick()
            for what, block in plan.events.get(k, ()):
                self.tick()
                cwd = self._block(what, block, frames, v, cwd, script)
            if c.pipe_next and k + 1 < len(cmds):
                continue
            self.silent += plan.quiet[k]
            try:
                after = self._pipeline(script, first, k + 1, cwd, v)
            finally:
                self.silent -= plan.quiet[k]
            if k == first and c.sep != "&":            # `cd x &` and `cd x | y` move nobody else
                cwd = after
            first = k + 1

    def _block(self, what, block, frames, v: rules.Vars, cwd, script):
        """What the variables and the folder are when a block of a script begins, takes another
        way (`else`, the next label of a `case`) or ends. The folder after it is returned."""
        if block.kind == "{" and not block.function:
            return cwd
        if what == "open":
            asks = shelltext.strip_wrappers(script.cmds[block.start].words) if block.kind == "loop" else []
            if len(asks) > 2 and asks[0].plain == "getopts":
                v.forget(asks[2].plain)                # `while getopts "t:" X`: asked at least once, so X is set after it
            frame = _Frame(block, v.state(), cwd, v.local, v.lines_of)
            frames.append(frame)
            if block.function:
                v.local, v.lines_of = set(), None
            elif block.kind == "loop":
                v.lines_of = set() if self._reads_env_file(block, v, script) else v.lines_of
            for name in v.lines_of or () if block.kind in ("if", "case") else ():
                v.holds[name] = set()                  # behind an `if` it is only some of the lines
            empty = _EMPTY_RE.match(script.text, script.cmds[block.start].words[0].s) if block.kind == "if" and \
                script.cmds[block.start].words else None
            if empty:
                v.forget(empty.group(1))               # `if [ -z "$X" ]; then`: in there X holds nothing
            return cwd
        frame = next((f for f in reversed(frames) if f.block is block), None)
        if frame is None:
            return cwd
        if what != "close":
            frame.ways.append((v.state(), cwd))
            frame.all = frame.all or what == "else"
            v.back_to(frame.before)
            return frame.cwd
        del frames[frames.index(frame):]
        end = v.state()
        local, v.local, v.lines_of = v.local, frame.local, frame.lines_of
        if block.kind == "(" and not block.function:
            v.back_to(frame.before)                    # a shell of its own: nothing in it comes out
            return frame.cwd
        ways = [w for w, _c in frame.ways] + [end] + ([] if frame.all else [frame.before])
        v.text, v.holds = rules.merged(ways, v.own)
        for name in local or () if block.function else ():
            for now, before in ((v.text, frame.before[0]), (v.holds, frame.before[1])):
                now.pop(name, None)
                if name in before:
                    now[name] = before[name]
        if block.function:
            return frame.cwd
        went = {c for _w, c in frame.ways} | {cwd}
        went.discard(frame.cwd)
        return frame.cwd if not went else went.pop() if len(went) == 1 else None

    def _reads_env_file(self, block, v: rules.Vars, script) -> bool:
        """`while read x; do ... done < .env`, or `cat .env | while read x`."""
        cmds = script.cmds
        if block.end >= 0 and self._from_env_file(cmds[block.end], v):
            return True
        k = block.start - 1
        return cmds[block.start].pipe_prev and k >= 0 and script.plan.names[k] in shelltext.SHOWS and any(
            self.env_file_in(v.expand(w.plain)) for w in cmds[k].words[1:])

    def _from_env_file(self, c, v: rules.Vars) -> bool:
        return any(op == "<" and t is not None and self.env_file_in(v.expand(t.plain)) for op, t in c.redirs)

    def _captured(self, text: str, script, cwd, v: rules.Vars) -> None:
        """The inside of `$(...)`: it runs like any command, but what it prints is not shown."""
        self.silent += 1
        try:
            self.shell(text, cwd, script.where, script.depth, script.here, v.copy())
        finally:
            self.silent -= 1

    def _pipeline(self, script, first: int, end: int, cwd, v: rules.Vars):
        """The commands from `first` up to `end`, joined by `|`. The folder after them is returned."""
        stages = []
        group = script.cmds[first:end]
        for c in group:
            for w in [*c.words, *(t for _op, t in c.redirs if t is not None)]:
                if w.subst:
                    for inside in shelltext.substitutions(w.raw)[1]:
                        self._captured(inside, script, cwd, v)
            words = shelltext.strip_wrappers(c.words)
            n = 0
            while n < len(words) and hookcmd.ASSIGN_RE.match(words[n].raw):
                n += 1
            assigns, words = words[:n], words[n:]
            declares = bool(words) and shelltext.name_of(words[0]) in shelltext.DECLARES
            if declares:
                assigns += [w for w in words[1:] if hookcmd.ASSIGN_RE.match(w.raw)]
                if v.local is not None and words[0].plain in ("local", "declare", "typeset"):
                    for w in words[1:]:
                        name, eq, _value = w.plain.partition("=")
                        v.local.add(name)
                        if not eq:
                            v.forget(name)
                if any("$(" in w.raw and self.env_file_in(w.raw) for w in words[1:]):
                    v.loads_env = True
            if declares or not words:
                maybe = first > 0 and script.cmds[first - 1].sep in ("&&", "||")
                for w in assigns:
                    self._assign(w, v, script, maybe)
            words = shelltext.strip_wrappers(words)
            self._rebinds(words, v, c)
            stages.append((c, words))
        for c, _words in stages:
            for op, target in c.redirs:                # `cat > x.py <<'EOF'` then `python x.py`
                if op in (">", ">|") and target is not None and c.heredocs and cwd is not None:
                    _d, s, e = c.heredocs[0]
                    self.virtual[os.path.normpath(os.path.join(cwd, v.expand(target.plain)))] = script.text[s:e]
        plan = script.plan
        line = rules.line_of(script.text, group[0].words[0].s) if group[0].words and stages[0][1] else 0
        if script.where and not self.silent and plan.reach[first]:
            self._prints(stages[0], script, line, v, first > 0 and script.cmds[first - 1].sep in ("&&", "||"))
        self._sends(stages, script.text, script.where, line, v)
        for k, (c, words) in enumerate(stages, first):
            if words:
                hidden = not plan.reach[k]
                given = self._handed(c, words, v) if self._starts(words[0]) else frozenset()
                self.silent += hidden
                try:
                    with self.started_with(given, shelltext.clean_env(c.words)), \
                            self.at_line(line if script.where else 0):
                        cwd = self._follow(c, words, script, cwd, v)
                finally:
                    self.silent -= hidden
        return cwd

    @contextlib.contextmanager
    def started_with(self, given: frozenset, bare: bool):
        """While the program a command starts is read: it has another value for the variables
        `given`, or none at all; `bare`: it has none of the caller's variables."""
        before = self.given, self._env_keys
        self.given = self.given | given
        self.bare += bare
        if bare:
            self._env_keys = frozenset()
        try:
            yield
        finally:
            self.bare -= bare
            self.given, self._env_keys = before

    @staticmethod
    def _starts(first) -> bool:
        """Does this word start a program that is read, so that what it is given matters?"""
        low = shelltext.name_of(first).lower()
        return low in _SHELLS or low in _PWSH or low in _NPM or bool(_PYTHON_RE.match(low) or _JS_RE.match(low)) or \
            "/" in first.plain or "\\" in first.plain or os.path.splitext(first.plain)[1].lower() in _KIND_BY_EXT

    def _child(self, v: rules.Vars) -> rules.Vars:
        """The variables of a shell that this one starts (`bash -c`, `bash <<EOF`): this one's, but
        for those it was given another value for, or none of them when it was started bare."""
        if self.bare:
            new = rules.Vars()
            new.bare = True
            return new
        new = v.copy()
        new.given = self.given
        for name in self.given:
            if new.held(name):
                new.forget(name)
        return new

    def _handed(self, c, program, v: rules.Vars) -> frozenset:
        """The variables that the program this command starts gets another value for, or does not
        get: what the script set or took away before, a `NAME=value` in front of the program, and
        the same, or a name to leave out, behind a wrapper. `program`: the words from its name on."""
        self.tick()                                    # as many names as the script has set
        # only a value that is written out (`X=dummy`, `unset X`): after `read X` it may be the real key
        out = {n for n in v.text if not v.holds.get(n)}
        pairs = []
        # everything in front of the program's own name: assignments, wrappers and their options.
        # (Another wrapper's `-u name` names a user, not a variable: one name too many does no harm.)
        rest = c.words[:max(0, len(c.words) - len(program))][:40]
        i = 0
        while i < len(rest):
            a = rest[i].plain
            if a in ("-u", "--unset") and i + 1 < len(rest):
                out.add(rest[i + 1].plain)
                i += 1
            elif a.startswith("--unset="):
                out.add(a.partition("=")[2])
            elif a.startswith("-u") and len(a) > 2:
                out.add(a[2:])
            elif hookcmd.ASSIGN_RE.match(rest[i].raw):
                pairs.append(rest[i].raw)
            i += 1
        for raw in pairs:
            name, _, value = raw.partition("=")
            (out.discard if self._carried(value, v) else out.add)(name.rstrip("+"))
        return frozenset(out)

    def _assign(self, w, v: rules.Vars, script, maybe: bool = False) -> None:
        """NAME=value. `maybe`: only when what stands before the `&&` or `||` says so."""
        name, _, value = w.raw.partition("=")
        more = name.endswith("+")                      # NAME+=value
        name = name.rstrip("+")
        known, old, before = name in v.holds, v.held(name), v.text.get(name)
        listed = script.lists.get(w.s)
        held = self._carried(value if listed is None else listed, v)
        text = None
        d = _SCRIPT_DIR_RE.search(value)
        if d and script.here:
            text = os.path.normpath(script.here + (d.group("rest") or ""))
        elif "$(" not in value and "`" not in value and listed is None:
            text = v.expand(w.plain.partition("=")[2])   # `U=$U/in` still means the old U
            text = None if "$" in text else text
        elif not held and rules.key_named(name) and (name in keyhosts.OWNERS or self._gives_a_key(value)):
            held = {name}                              # GITHUB_TOKEN=$(gh auth token)
        if more:
            held, text = held | old, before + text if known and before is not None and text is not None else None
        if maybe and known:
            held, text = held | old, text if text == before else None
        v.forget(name, held)
        if text is not None:
            v.text[name] = text[:rules.TEXT_MAX]

    def _gives_a_key(self, value: str) -> bool:
        """Does `$(...)` here ask a password store, or take a line out of a .env file?"""
        if self.env_file_in(value):
            return True
        for text in shelltext.substitutions(value)[1]:
            try:
                if any(shelltext.program(c) in _KEY_SOURCES for c in hookcmd.lex(text)):
                    return True
            except (hookcmd.Bail, RecursionError):
                pass
        return False

    def _rebinds(self, words, v: rules.Vars, c) -> None:
        """`for T in a b`, `read T`, `unset T`, `printf -v T ...`: from here on T is something else."""
        if not words:
            return
        first = words[0].plain
        if first == "printf" and len(words) > 3 and words[1].plain == "-v":
            v.forget(words[2].plain, {x for w in words[3:] for x in self._carried(w.raw, v)})
            return
        plain = [w.plain for w in words[1:] if not w.plain.startswith("-")]
        if first in ("mapfile", "readarray"):          # each line of what it reads, in a list
            skip = {k + 1 for k, w in enumerate(words) if k and w.plain in ("-d", "-n", "-O", "-s", "-u", "-C", "-c")}
            named = [w.plain for k, w in enumerate(words) if k and k not in skip and not w.plain.startswith("-")]
            v.forget(named[-1] if named else "MAPFILE", {rules.ENV_FILE} if self._from_env_file(c, v) else None)
            return
        if first == "for" and len(words) > 3 and words[2].plain == "in":
            # a loop over the words of a keys file: each of them, one after another
            held = {x for w in words[3:] for x in self._carried(w.raw, v)}
            v.forget(words[1].plain, held)
            if rules.ENV_FILE in held:
                v.lines_of = (v.lines_of or set()) | {words[1].plain}
            return
        names = [w.plain for w in words[1:2]] if first in ("for", "select") else \
            plain if first in ("read", "unset") else plain[1:2] if first == "getopts" else \
            [n.partition("=")[0].rstrip("+-*/ ") for n in plain] if first == "let" else ()
        for n in names:
            v.forget(n)
            if first == "unset":
                v.text[n] = ""                         # known: it is empty from here on
        if first == "read" and v.lines_of is not None and len(names) == 1:
            v.holds[names[0]] = {rules.ENV_FILE}       # each line of the file, one after another
            v.lines_of.add(names[0])

    def _carried(self, raw: str, v: rules.Vars, depth: int = 0) -> set:
        """The secrets a word holds: its variables, and what comes out of a `$(...)` in it."""
        if "$" not in raw and "`" not in raw and "%" not in raw:
            return set()
        outside, inside = shelltext.substitutions(raw)
        out = rules.held_in(shelltext.unquoted_single(outside), v.held)
        if "${" + rules.PUT_IN in raw:                       # scriptcode wrote a value in: no quote keeps it out
            out |= {x for n in rules.names_in(raw) if n.startswith(rules.PUT_IN) for x in v.held(n)}
        for text in inside if depth < 5 else ():
            out |= self._comes_out(text, v, depth + 1)
        return out

    def _comes_out(self, text: str, v: rules.Vars, depth: int) -> set:
        """What `$(text)` stands for: the key only when every program on the way hands it on.
        The answer of `curl -H "...$TOKEN"` is not the token, and neither is `cut -c1-4` of it."""
        self.tick()
        try:
            cmds = hookcmd.lex(text)
        except (hookcmd.Bail, RecursionError):
            return set()
        out: set = set()
        flow: set = set()
        for c in cmds:
            words = shelltext.strip_wrappers(c.words)
            while words and hookcmd.ASSIGN_RE.match(words[0].raw):
                words = words[1:]
            name = shelltext.name_of(words[0]) if words else ""
            flow = self._stage(c, words, name, text, v, flow, shelltext.CAPTURED, depth) if name else \
                {rules.ENV_FILE} if self._from_env_file(c, v) else set()
            if not c.pipe_next:
                out |= flow
                flow = set()
        return out

    def _stage(self, c, words, name, text, v: rules.Vars, came: set, hand_on, depth: int = 0) -> set:
        """What comes out of one program of a pipe, `came` being what goes in."""
        if name in ("env", "printenv"):
            if len(words) == 1:
                return {rules.ALL_VARS} if self.env_keys() and not shelltext.clean_env(c.words) else set()
            return {x for w in words[1:] for x in v.held(w.plain)} if name == "printenv" else set()
        if name == "grep" and any(w.plain == "-v" for w in words) and all(
                w.plain.startswith("-") or _COMMENTS_ONLY_RE.match(w.plain) or self.env_file_in(v.expand(w.plain))
                for w in words[1:]):
            hand_on = {"grep"}                         # everything but the comments
        if name not in hand_on or shelltext.only_a_piece(name, words):
            return set()
        out = set(came)
        for w in words[1:]:
            out |= self._carried(w.raw, v, depth)
        if name in shelltext.SHOWS or name in ("gzip", "openssl", "tar", "zip", "grep"):
            if any(self.env_file_in(v.expand(w)) for w in _not_left_out(words[1:])) or self._from_env_file(c, v):
                out.add(rules.ENV_FILE)
        return out | self._fed(c, text, v, depth)

    def _fed(self, c, text, v: rules.Vars, depth: int = 0) -> set:
        """`<<< "$X"` and a here-document whose delimiter is not quoted."""
        out: set = set()
        for op, t in c.redirs:
            if op == "<<<" and t is not None:
                out |= self._carried(t.raw, v, depth)
        for _delim, s, e in c.heredocs:
            if s not in c.literal:
                out |= rules.held_in(text[s:e], v.held)
        return out

    # -- what is printed (scripts only: the command itself has the hook's older rules)

    def _prints(self, stage, script, line, v: rules.Vars, maybe: bool) -> None:
        c, words = stage
        if not words:
            return
        name = shelltext.name_of(words[0])
        rest = words[1:]
        where = script.where
        if shelltext.only_a_piece(name, words):
            return
        if name in shelltext.SHOWS:
            if name == "sort" and any(w.plain.startswith("--output") or (                 # -o x, -uo x
                    w.plain.startswith("-") and not w.plain.startswith("--") and "o" in w.plain) for w in rest):
                return
            if any(self.env_file_in(v.expand(w.plain)) for w in rest) or self._from_env_file(c, v):
                self.shown(rules.ENV_FILE, where, line)
            for n in sorted(self._fed(c, script.text, v)):
                self.shown(n, where, line, v.loads_env)
        elif words[0].plain in ("env", "printenv") and not rest:
            if not shelltext.clean_env(c.words):
                self.shown(rules.ALL_VARS, where, line)
        elif name in ("echo", "printf", "printenv"):
            # `echo ::add-mask::$T` is how GitHub Actions is told to HIDE a value
            if rest and ("::add-mask::" in rest[0].plain or (name == "printf" and rest[0].plain == "-v")):
                return
            names = {n for w in rest for n in (v.held(w.plain) if name == "printenv" else self._carried(w.raw, v))}
            if maybe and v.lines_of:
                names.discard(rules.ENV_FILE)          # `[[ $line == PORT* ]] && echo "$line"`
            for n in sorted(names):
                self.shown(n, where, line, v.loads_env)

    # -- what is sent

    def _sends(self, stages, text, where, line, v: rules.Vars) -> None:
        if not any(w and shelltext.name_of(w[0]) in rules.SENDERS for _c, w in stages):
            return
        flow: set = set()                              # what runs through the pipe so far
        for c, words in stages:
            name = shelltext.name_of(words[0]) if words else ""
            if name not in rules.SENDERS:
                flow = self._stage(c, words, name, text, v, flow, shelltext.HANDS_ON) if name else set()
                continue
            came = flow | self._fed(c, text, v)
            if self._from_env_file(c, v):
                came.add(rules.ENV_FILE)
            flow = set()                               # its answer is not what it sent
            for part in rules.requests(words):
                names = set(came)
                for w in rules.sent_words(name, part):
                    names |= self._carried(w.raw, v)
                if any(self.env_file_in(f) for f in rules.sent_files(name, part, v)):
                    names.add(rules.ENV_FILE)
                if rules.ALL_VARS in names and not self.env_keys():
                    names.discard(rules.ALL_VARS)
                if names:
                    self.check_send(sorted(names), rules.targets(part, v), where, line)

    # -- what is started

    def _follow(self, c, words, script, cwd, v: rules.Vars):
        first = words[0]
        low = shelltext.name_of(first).lower()
        args = [v.expand(w.plain) for w in words[1:]]
        depth = script.depth
        if low in ("cd", "pushd", "popd"):
            if low == "pushd":
                self.pushed.append(cwd)
            elif low == "popd":
                return self.pushed.pop() if self.pushed else None
            return self._cd(words[1:], args, cwd, script.here)
        if low in _SHELLS:
            self._run_shell(c, words, args, script, cwd, v)
        elif low in ("source", "."):
            if args and not self.env_file_in(args[0]):
                self.file(args[0], cwd, "shell", depth + 1, variables=v)     # what it sets, this script has
            elif args:
                v.loads_env = True
        elif low == "trap" and len(words) > 2 and not args[0].startswith("-"):
            # the command of a trap runs when the script ends, or at the signal
            self.shell(shelltext.inner_text(words[1]), cwd, script.where, depth + 1, None, v.copy())
        elif _PYTHON_RE.match(low):
            self._run_python(c, words, args, script, cwd)
        elif low in _PWSH:
            f = _after_option(args, ("-file", "-f")) or next((a for a in args if a.lower().endswith(".ps1")), None)
            if f:
                self.file(f, cwd, "lines", depth + 1)
        elif low in _NPM and self._run_npm(low, args, cwd, depth):
            pass
        elif _JS_RE.match(low):
            f = _first_file(args, ("-r", "--require", "--import", "--loader", "--experimental-loader", "-C",
                                   "--conditions", "--env-file", "--project", "-P"), skip=("run", "watch"),
                            stop=("-e", "--eval", "-p", "--print", "eval", "test", "install", "x"))
            code = next((k + 1 for k, a in enumerate(args[:-1]) if a in ("-e", "--eval", "eval")), 0)
            if code:
                self._code("js", shelltext.inner_text(words[code + 1]), script, cwd)
            elif f:
                self.file(f, cwd, "js", depth + 1)
        elif first.plain and ("/" in first.plain or "\\" in first.plain or
                              os.path.splitext(first.plain)[1].lower() in _KIND_BY_EXT):
            self.file(v.expand(first.plain), cwd, None, depth + 1)
        return cwd

    def _code(self, kind: str, text: str, script, cwd, v: rules.Vars | None = None) -> None:
        """A program written into the command itself: `python -c "..."`, `node -e`, `bash <<EOF`. What
        it prints is only asked about inside a script: for a command the hook has its older rules."""
        self.silent += not script.where
        try:
            if kind == "shell":
                self.shell(text, cwd, script.where, script.depth + 1, None, v)
            else:
                from . import scriptcode
                read = scriptcode.python if kind == "python" else scriptcode.javascript
                read(self, text, script.where, cwd, script.depth + 1)
        finally:
            self.silent -= not script.where

    @staticmethod
    def _here_document(c, script) -> str:
        return script.text[c.heredocs[0][1]:c.heredocs[0][2]] if c.heredocs else ""

    def _cd(self, words, args, cwd, here):
        if not args:
            return _home_path("~")
        d = _SCRIPT_DIR_RE.search(words[0].raw.replace('"', ""))
        if d and here:
            return os.path.normpath(here + (d.group("rest") or ""))
        if args[0].startswith("-") or "$" in args[0] or words[0].raw.startswith("`"):
            return None                        # `cd -`, `cd "$X"`: from here on the folder is not known
        path = _native(_home_path(args[0]))
        if os.path.isabs(path):
            return path
        return None if cwd is None else os.path.normpath(os.path.join(cwd, path))

    def _run_shell(self, c, words, args, script, cwd, v) -> None:
        depth = script.depth
        k = 0
        while k < len(args):
            a = args[k]
            if a.startswith("-") and not a.startswith("--") and "c" in a[1:]:
                if k + 1 < len(args):
                    # in '...' the new shell reads the names itself; in "..." this one has filled them in already
                    inner = self._child(v) if words[k + 2].raw.startswith("'") else v.copy()
                    self.shell(v.expand(shelltext.inner_text(words[k + 2])), cwd, script.where, depth + 1, None, inner)
                return
            if a in ("-o", "+o", "-O", "+O", "--rcfile", "--init-file"):
                k += 2
                continue
            if a[:1] in "-+" and len(a) > 1:
                k += 1
                continue
            self.file(a, cwd, "shell", depth + 1)
            return
        if c.heredocs:                              # bash <<'EOF'
            literal = c.heredocs[0][1] in c.literal     # <<'EOF': the new shell reads the names itself
            self._code("shell", self._here_document(c, script), script, cwd, self._child(v) if literal else v.copy())
        for op, t in c.redirs:                      # bash < run.sh
            if op == "<" and t is not None:
                self.file(v.expand(t.plain), cwd, "shell", depth + 1)

    def _run_python(self, c, words, args, script, cwd) -> None:
        depth = script.depth
        k = 0
        while k < len(args):
            a = args[k]
            if a == "-c" and k + 1 < len(args):
                self._code("python", shelltext.inner_text(words[k + 2]), script, cwd)
                return
            if a == "-":
                break
            if a.startswith("-c") and not a.startswith("--"):
                return
            if a == "-m" or (a.startswith("-") and not a.startswith("--") and a.endswith("m")):
                mod = args[k + 1] if k + 1 < len(args) else ""
                if re.fullmatch(r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*", mod):
                    base = mod.replace(".", "/")
                    self.file(base + ".py", cwd, "python", depth + 1)
                    self.file(base + "/__main__.py", cwd, "python", depth + 1)
                return
            if a in ("-W", "-X", "--check-hash-based-pycs"):
                k += 2
                continue
            if a.startswith("-"):
                k += 1
                continue
            self.file(a, cwd, "python", depth + 1)
            return
        if c.heredocs:                              # python - <<'EOF'
            self._code("python", self._here_document(c, script), script, cwd)

    def _run_npm(self, tool, args, cwd, depth) -> bool:
        plain, k = [], 0
        while k < len(args):
            a = args[k]
            opt, eq, value = a.partition("=")
            if opt in _NPM_ELSEWHERE:
                return True                    # another package of the project: which folder is not said
            if opt in _NPM_FOLDER:
                value = value if eq else args[k + 1] if k + 1 < len(args) else ""
                cwd = os.path.join(cwd, value) if cwd is not None and "$" not in value else None
                k += 0 if eq else 1
            elif not a.startswith("-"):
                plain.append(a)
            k += 1
        if not plain:
            return False
        if plain[0] in ("run", "run-script") and len(plain) > 1:
            if tool == "bun" and os.path.splitext(plain[1])[1]:
                return False
            self.npm(plain[1], cwd, depth)
            return True
        if plain[0] in ("test", "t", "tst", "start", "stop", "restart") and tool != "bun":
            self.npm({"t": "test", "tst": "test"}.get(plain[0], plain[0]), cwd, depth)
            return True
        if tool in ("yarn", "pnpm"):
            self.npm(plain[0], cwd, depth)
            return True
        return tool != "bun"


# ------------------------------------------------------------ small helpers


class _Script:
    """One shell text being read: what does not change on the way through it."""
    __slots__ = ("text", "where", "depth", "here", "lists", "plan", "cmds")

    def __init__(self, text, where, depth, here, lists, plan, cmds):
        self.text, self.where, self.depth, self.here = text, where, depth, here
        self.lists, self.plan, self.cmds = lists, plan, cmds


class _Frame:
    """What was known when a block began, and at the end of each way through it."""
    __slots__ = ("block", "before", "cwd", "local", "lines_of", "ways", "all")

    def __init__(self, block, before, cwd, local, lines_of):
        self.block, self.before, self.cwd, self.local, self.lines_of = block, before, cwd, local, lines_of
        self.ways: list = []
        self.all = False                   # there is an `else`: one of the ways was taken


def _not_left_out(words: list) -> list:
    """The words of `tar`/`zip` without the names it is told to leave out (`--exclude=.env`, `-x .env`)."""
    out, skip = [], False
    for w in words:
        if not skip and not w.plain.startswith("--exclude"):
            out.append(w.plain)
        skip = w.plain in ("--exclude", "-x", "-X")
    return out


def _without_block_comments(text: str) -> str:
    """PowerShell's `<# ... #>`, its lines kept empty so that the numbers stay right."""
    out, at = [], 0
    while True:
        a = text.find("<#", at)
        b = text.find("#>", a + 2) if a >= 0 else -1
        if b < 0:
            return "".join(out) + text[at:]
        out += (text[at:a], "\n" * text.count("\n", a, b))
        at = b + 2


def _without_conditions(line: str) -> str:
    """The line without what `if (...)` and `while (...)` only look at."""
    for m in list(re.finditer(r"\b(?:if|elseif|while)\s*\(", line, re.I))[:50]:
        depth, i = 1, m.end()
        while i < len(line) and depth:
            depth += (line[i] == "(") - (line[i] == ")")
            i += 1
        line = line[:m.end()] + " " * (i - m.end()) + line[i:]
    return line


def _native(path: str) -> str:
    """Git Bash spells C:\\Users as /c/Users."""
    m = re.match(r"/([A-Za-z])(/.*|\Z)", path) if os.name == "nt" else None
    return f"{m.group(1)}:{m.group(2) or '/'}" if m else path


def _home_path(path: str) -> str:
    try:
        return os.path.expanduser(path)
    except ValueError:                         # half an emoji after the `~`
        return path


def _file_bytes(path: str, limit: int, unwanted=None) -> bytes | None:
    """An ordinary file of at most `limit` bytes, or None. Never waits on a pipe or a
    device, and opens no network path (Windows would sign in to that server to look)."""
    if os.name == "nt" and path.replace("\\", "/").startswith("//"):
        return None
    try:
        real = os.path.realpath(path)
        if unwanted is not None and unwanted(real):
            return None
        fd = os.open(real, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0))
        with open(fd, "rb") as f:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
                return None
            raw = f.read(limit + 1)
    except (OSError, ValueError):
        return None
    return raw if len(raw) <= limit else None


_NPM_FOLDER = ("--prefix", "-C", "--dir", "--cwd")
_NPM_ELSEWHERE = ("--filter", "-F", "--workspace", "-w", "--workspaces", "-ws", "--recursive", "-r")
def _after_option(args: list, names: tuple) -> str | None:
    for k, a in enumerate(args[:-1]):
        if a.lower() in names:
            return args[k + 1]
    return None


def _first_file(args: list, value_opts: tuple, skip: tuple = (), stop: tuple = ()) -> str | None:
    k = 0
    while k < len(args):
        a = args[k]
        if a in stop:
            return None
        if a in value_opts:
            k += 2
            continue
        if a.startswith("-") or a in skip:
            k += 1
            continue
        return a
    return None


# ------------------------------------------------------------ the check

# nothing below can apply to a command without one of these, so most commands cost one search
_WORTH_RE = _rx(
    r"(?<![\w-])(?:python|pypy|py|node|deno|bun|tsx|ts-node|bash|sh|zsh|dash|ksh|source|pwsh|powershell|npm|pnpm|yarn|"
    r"npx|uv|poetry|pipenv|curl|wget|http|https|xh|curlie|nc|ncat|netcat|socat|telnet|iwr|irm|Invoke-WebRequest|"
    r"Invoke-RestMethod)(?![\w-])|(?:^|[\s;&|(])\.[ \t]|(?:^|[\s;&|('\"=])(?:[\w.~$-]*[/\\])[\w./\\-]+|"
    r"\.(?:sh|py|js|mjs|ts|ps1|bat|cmd)(?![\w])", re.I)


def check(text: str, cwd: str, find_env_files, powershell: bool = False, environ=None, home: str | None = None) -> Finding | None:
    """None, or the whole refusal for a shell command that would print a key or send it
    somewhere it does not belong, by itself or through a script it starts."""
    if not _WORTH_RE.search(text):
        return None
    walk = Walk(find_env_files, environ, home)
    walk.root = cwd if isinstance(cwd, str) else ""
    if powershell:
        # there a backslash is only a path's, and `& program` starts it
        text = re.sub(r"(?m)(^|[;|{(])[ \t]*&[ \t]*(?=[\w.'\"$~/\\])", r"\1 ", text.replace("\\", "/"))
    try:
        if powershell:
            walk.lines(text, "")
        walk.shell(text, cwd)
    except rules.Refuse as r:
        return Finding(r.reason)
    except (RecursionError, _OutOfTime):
        return None
    return None
