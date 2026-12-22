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
_URL_RE = _rx(r"[a-z][a-z0-9+.\-]*://[^\s\"'`<>|;,)}\\]+", re.I)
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

    def tick(self) -> None:
        if time.monotonic() > self.until:
            raise _OutOfTime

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
            text = raw.decode("utf-8-sig", "replace")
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

    def file(self, name: str, cwd: str | None, kind: str | None, depth: int, run_cwd: str | None = None) -> None:
        """Read one script and check it. `kind` None: decided by its name or first line."""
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
            self.shell(text, run_cwd if run_cwd is not None else cwd, where, depth, os.path.dirname(path))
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
                self.shell(line, cwd, f"the package.json script \"{name}\"", depth + 1, cwd)

    # ------------------------------------------------------------ secrets

    def check_send(self, names, hosts, where: str, line: int) -> None:
        for host in hosts:
            for name in names:
                whole = name in (rules.ENV_FILE, rules.ALL_VARS)
                if not keyhosts.may_go(host, None if whole else name, self.extra):
                    rules.refuse_send(name, host, where, line)

    def shown(self, name: str, where: str, line: int, loads_env: bool = False) -> None:
        """This secret would be printed: refuse, unless the output goes elsewhere. A name that
        only looks like a key's (DEMO_PASSWORD) counts when there is a key in it here: in the
        environment, or in the .env file that the script loads."""
        if self.silent:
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
        """PowerShell, batch, and shell text that could not be taken apart. One rule: a
        statement that names a sender, a variable with a known owner and only addresses
        that are not the owner's."""
        text = re.sub(r"<#.{0,20000}?#>", lambda m: "\n" * m.group().count("\n"), text, flags=re.S)
        text = re.sub(r"[`^\\][ \t]*\r?\n", " ", text)
        for n, line in enumerate(text.splitlines(), 1):
            if n % 200 == 0:
                self.tick()
            if "://" not in line or re.match(r"\s*(?:#|::|rem\b|//)", line, re.I) or len(line) > 5000:
                continue
            line = re.sub(r"\b(?:if|elseif|while)\s*\([^()]*\)", " ", line, flags=re.I)      # looked at, not sent
            for part in line.split(";"):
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
        plain, functions = shelltext.plain_functions(text)
        try:
            cmds = hookcmd.lex(plain, MAX_WORDS)
        except (hookcmd.Bail, RecursionError):
            self.lines(text, where)
            return
        v = variables or rules.Vars()
        quiet, labels = shelltext.quiet(cmds, functions)
        group: list = []
        came_from: list = []                       # the folder before each open "("
        for k, c in enumerate(cmds):
            if k % 50 == 0:
                self.tick()
            for p in c.parens:
                if p == "(":
                    came_from.append(cwd)
                elif p == ")" and came_from and k not in labels:
                    cwd = came_from.pop()
            group.append(c)
            if c.pipe_next and k + 1 < len(cmds):
                continue
            self.silent += quiet[k]
            try:
                cwd = self._pipeline(group, text, cwd, where, depth, here, v)
            finally:
                self.silent -= quiet[k]
            group = []

    def _captured(self, text: str, cwd, where, depth, here, v: rules.Vars) -> None:
        """The inside of `$(...)`: it runs like any command, but what it prints is not shown."""
        self.silent += 1
        try:
            self.shell(text, cwd, where, depth, here, v)
        finally:
            self.silent -= 1

    def _pipeline(self, group, text, cwd, where, depth, here, v: rules.Vars):
        stages = []
        line = rules.line_of(text, group[0].words[0].s) if group[0].words else 0
        for c in group:
            for w in [*c.words, *(t for _op, t in c.redirs if t is not None)]:
                if w.subst:
                    for inside in shelltext.substitutions(w.raw)[1]:
                        self._captured(inside, cwd, where, depth, here, v)
            words = shelltext.strip_wrappers(c.words)
            assigns = []
            while words and hookcmd.ASSIGN_RE.match(words[0].raw):
                assigns.append(words.pop(0))
            if words and hookcmd.basename(words[0]) in shelltext.DECLARES:
                assigns += [w for w in words[1:] if hookcmd.ASSIGN_RE.match(w.raw)]
                if any("$(" in w.raw and self.env_file_in(w.raw) for w in words[1:]):
                    v.loads_env = True
            if assigns and (not words or hookcmd.basename(words[0]) in shelltext.DECLARES):
                for w in assigns:
                    self._assign(w, v, here)
            words = shelltext.strip_wrappers(words)
            self._rebinds(words, v)
            stages.append((c, words))
        for c, words in stages:
            for op, target in c.redirs:                # `cat > x.py <<'EOF'` then `python x.py`
                if op in (">", ">|") and target is not None and c.heredocs and cwd is not None:
                    _d, s, e = c.heredocs[0]
                    self.virtual[os.path.normpath(os.path.join(cwd, v.expand(target.plain)))] = text[s:e]
        if where and not self.silent and shelltext.reaches_chat(group):
            self._prints(stages[0], where, line, v)
        self._sends(stages, text, where, line, v)
        for k, (c, words) in enumerate(stages):
            if words:
                hidden = not shelltext.reaches_chat(group[k:])
                self.silent += hidden
                try:
                    cwd = self._follow(c, words, cwd, where, depth, here, v)
                finally:
                    self.silent -= hidden
        return cwd

    def _assign(self, w, v: rules.Vars, here) -> None:
        name, _, value = w.raw.partition("=")
        name = name.rstrip("+")
        held = self._carried(value, v)
        before = v.text.pop(name, None)            # `U=$U/in` still means the old U
        d = _SCRIPT_DIR_RE.search(value)
        if d and here:
            v.text[name] = os.path.normpath(here + (d.group("rest") or ""))
        elif "$(" not in value and "`" not in value:
            if before is not None:
                v.text[name] = before
            plain = v.expand(w.plain.partition("=")[2])
            v.text.pop(name, None)
            if "$" not in plain:
                v.text[name] = plain
        elif not held and rules.key_named(name) and not self._reads_answer(value):
            held = {name}                          # GITHUB_TOKEN=$(gh auth token)
        v.holds[name] = held

    @staticmethod
    def _reads_answer(value: str) -> bool:
        return bool(re.match(r"\"?(?:\$\(|`)\s*(?:echo|printf)\b", value))

    @staticmethod
    def _rebinds(words, v: rules.Vars) -> None:
        """`for T in a b`, `read T`, `unset T`: from here on T is something else."""
        if not words:
            return
        first = words[0].plain
        names = [w.plain for w in words[1:2]] if first in ("for", "select") else \
            [w.plain for w in words[1:] if not w.plain.startswith("-")] if first in ("read", "unset") else ()
        for n in names:
            v.holds[n] = set()
            v.text.pop(n, None)

    @staticmethod
    def _held(name: str, v: rules.Vars) -> set:
        """The secrets a variable holds: what it was filled from, or itself."""
        if name in v.holds:
            return v.holds[name]
        return {name} if rules.key_named(name) else set()

    def _carried(self, raw: str, v: rules.Vars, depth: int = 0) -> set:
        """The secrets a word holds: its variables, and what comes out of a `$(...)` in it."""
        if "$" not in raw and "`" not in raw and "%" not in raw:
            return set()
        outside, inside = shelltext.substitutions(raw)
        out = {x for n in rules.names_in(shelltext.unquoted_single(outside)) for x in self._held(n, v)}
        for text in inside if depth < 5 else ():
            out |= self._comes_out(text, v, depth + 1)
        return out

    def _comes_out(self, text: str, v: rules.Vars, depth: int) -> set:
        """What `$(text)` stands for: the key only when every program on the way hands it on.
        The answer of `curl -H "...$TOKEN"` is not the token, and neither is `cut -c1-4` of it."""
        try:
            cmds = hookcmd.lex(text)
        except (hookcmd.Bail, RecursionError):
            return set()
        out: set = set()
        flow: set = set()
        for c in cmds:
            words = shelltext.strip_wrappers(c.words)
            while words and hookcmd.ASSIGN_RE.match(words[0].raw):
                words.pop(0)
            name = hookcmd.basename(words[0]) if words else ""
            flow = self._stage(c, words, name, text, v, flow, shelltext.CAPTURED, depth) if name else \
                {rules.ENV_FILE} if any(op == "<" and t is not None and self.env_file_in(t.plain) for op, t in c.redirs) \
                else set()
            if not c.pipe_next:
                out |= flow
                flow = set()
        return out

    def _stage(self, c, words, name, text, v: rules.Vars, came: set, hand_on, depth: int = 0) -> set:
        """What comes out of one program of a pipe, `came` being what goes in."""
        if name in ("env", "printenv"):
            if len(words) == 1:
                return {rules.ALL_VARS} if self.env_keys() else set()
            return {x for w in words[1:] for x in self._held(w.plain, v)} if name == "printenv" else set()
        if name not in hand_on or shelltext.only_a_piece(name, words):
            return set()
        out = set(came)
        for w in words[1:]:
            out |= self._carried(w.raw, v, depth)
        if name in shelltext.SHOWS or name in ("gzip", "openssl", "tar", "zip"):
            if any(self.env_file_in(v.expand(w.plain)) for w in words[1:]) or \
                    any(op == "<" and t is not None and self.env_file_in(v.expand(t.plain)) for op, t in c.redirs):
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
                for n in rules.names_in(text[s:e]):
                    out |= self._held(n, v)
        return out

    # -- what is printed (scripts only: the command itself has the hook's older rules)

    def _prints(self, stage, where, line, v: rules.Vars) -> None:
        c, words = stage
        if not words:
            return
        name = hookcmd.basename(words[0])
        rest = words[1:]
        if name in shelltext.SHOWS:
            if name == "sort" and any(w.plain.startswith("-o") or w.plain == "--output" for w in rest):
                return
            if any(self.env_file_in(v.expand(w.plain)) for w in rest) or \
                    any(op == "<" and t is not None and self.env_file_in(v.expand(t.plain)) for op, t in c.redirs):
                self.shown(rules.ENV_FILE, where, line)
        elif words[0].plain in ("env", "printenv") and not rest:
            self.shown(rules.ALL_VARS, where, line)
        elif name in ("echo", "printf", "printenv"):
            # `echo ::add-mask::$T` is how GitHub Actions is told to HIDE a value
            if rest and "::add-mask::" in rest[0].plain:
                return
            names = {n for w in rest for n in (self._held(w.plain, v) if name == "printenv" else self._carried(w.raw, v))}
            for n in sorted(names):
                self.shown(n, where, line, v.loads_env)

    # -- what is sent

    def _sends(self, stages, text, where, line, v: rules.Vars) -> None:
        if not any(w and hookcmd.basename(w[0]) in rules.SENDERS for _c, w in stages):
            return
        flow: set = set()                              # what runs through the pipe so far
        for c, words in stages:
            name = hookcmd.basename(words[0]) if words else ""
            if name not in rules.SENDERS:
                flow = self._stage(c, words, name, text, v, flow, shelltext.HANDS_ON) if name else set()
                continue
            names = flow | self._fed(c, text, v)
            flow = set()                               # its answer is not what it sent
            for w in rules.sent_words(name, words):
                names |= self._carried(w.raw, v)
                plain = v.expand(w.plain)
                if ("://" not in plain or "file://" in plain) and \
                        self.env_file_in(plain.replace("@", " ").replace("=", " ")):
                    names.add(rules.ENV_FILE)
            if any(op == "<" and t is not None and self.env_file_in(v.expand(t.plain)) for op, t in c.redirs):
                names.add(rules.ENV_FILE)
            if rules.ALL_VARS in names and not self.env_keys():
                names.discard(rules.ALL_VARS)
            if names:
                self.check_send(sorted(names), rules.targets(words, v), where, line)

    # -- what is started

    def _follow(self, c, words, cwd, where, depth, here, v: rules.Vars):
        first = words[0]
        name = hookcmd.basename(first)
        args = [v.expand(w.plain) for w in words[1:]]
        low = (name or "").lower()
        low = low[:-4] if low.endswith(".exe") else low
        if low in ("cd", "pushd", "popd"):
            if low == "pushd":
                self.pushed.append(cwd)
            elif low == "popd":
                return self.pushed.pop() if self.pushed else None
            return self._cd(words[1:], args, cwd, here)
        if low in _SHELLS:
            self._run_shell(c, args, cwd, where, depth, v)
        elif low in ("source", "."):
            if args and not self.env_file_in(args[0]):
                self.file(args[0], cwd, "shell", depth + 1)
            elif args:
                v.loads_env = True
        elif _PYTHON_RE.match(low):
            self._run_python(args, cwd, depth)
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
            if f:
                self.file(f, cwd, "js", depth + 1)
        elif first.plain and ("/" in first.plain or "\\" in first.plain or
                              os.path.splitext(first.plain)[1].lower() in _KIND_BY_EXT):
            self.file(v.expand(first.plain), cwd, None, depth + 1)
        return cwd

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

    def _run_shell(self, c, args, cwd, where, depth, v) -> None:
        k = 0
        while k < len(args):
            a = args[k]
            if a.startswith("-") and not a.startswith("--") and "c" in a[1:]:
                if k + 1 < len(args):
                    self.shell(args[k + 1], cwd, where, depth + 1, None, v)
                return
            if a in ("-o", "+o", "-O", "+O", "--rcfile", "--init-file"):
                k += 2
                continue
            if a[:1] in "-+" and len(a) > 1:
                k += 1
                continue
            self.file(a, cwd, "shell", depth + 1)
            return
        for op, t in c.redirs:                      # bash < run.sh
            if op == "<" and t is not None:
                self.file(v.expand(t.plain), cwd, "shell", depth + 1)

    def _run_python(self, args, cwd, depth) -> None:
        k = 0
        while k < len(args):
            a = args[k]
            if a in ("-c", "-") or (a.startswith("-c") and not a.startswith("--")):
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
