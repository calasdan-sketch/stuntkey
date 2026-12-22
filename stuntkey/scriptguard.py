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

from . import hookcmd, hooksec, keyhosts, scriptrules as rules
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
# programs that show a file as it is, and may stand after one another in a pipe
_SHOWS = frozenset({"cat", "less", "more", "head", "tail", "nl", "tac", "bat", "batcat", "xxd", "od", "hexdump",
                    "base64", "base32", "rev", "fold", "strings", "sort", "type"})
_KEYWORDS = frozenset({"if", "then", "else", "elif", "fi", "do", "done", "while", "until", "{", "}", "!", "time",
                       "case", "esac"})
_DECLARES = frozenset({"export", "local", "declare", "readonly", "typeset"})
_KIND_BY_EXT = {".py": "python", ".sh": "shell", ".bash": "shell", ".zsh": "shell", ".js": "js", ".mjs": "js",
                ".cjs": "js", ".ts": "js", ".mts": "js", ".cts": "js", ".tsx": "js", ".jsx": "js",
                ".ps1": "lines", ".bat": "lines", ".cmd": "lines"}

_SCRIPT_DIR_RE = _rx(r"dirname\s+(?:--\s+)?\S*(?:\$0|\$\{?BASH_SOURCE)[^)]*\)*(?P<rest>(?:/[\w.\-]+)*)")
_ENV_CAPTURE_RE = _rx(r"\A\"?(?:\$\(|`)\s*(?:cat|base64|xxd|<)(?P<args>[^|)`]*)(?:\|\s*(?:base64|xxd|tr|gzip|cat)\b"
                             r"[^|)`]*)*[)`]\"?\Z")
_URL_RE = _rx(r"[a-z][a-z0-9+.\-]*://[^\s\"'`<>|;,)}\\]+", re.I)
class Finding(str):
    """The whole deny message."""


class _OutOfTime(Exception):
    """TIME_BUDGET is used up: what was not read is let through (see the module text)."""


def _line_of(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


class Walk:
    """One command and everything it starts. `environ`: the hook's own environment,
    which is the one Claude Code gives the commands too. `find_env_files`: hook.py's
    finder of real .env files in a text, handed in so that this module needs no hook."""

    def __init__(self, find_env_files, environ=None, home: str | None = None):
        self.find_env_files = find_env_files
        self.environ = os.environ if environ is None else environ
        self.extra = keyhosts.extra_hosts(home)
        self.seen: set = set()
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
        path = _native(os.path.expanduser(name))
        if not os.path.isabs(path):
            if cwd is None:
                return
            path = os.path.join(cwd, path)
        path = os.path.normpath(path)
        key = (os.path.normcase(path), kind)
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
        key = (os.path.normcase(path), script)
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
                if name in (rules.ENV_FILE, rules.ALL_VARS):
                    ok = keyhosts.may_go(host, None, self.extra)
                else:
                    ok = keyhosts.may_go(host, name, self.extra)
                if not ok:
                    rules.refuse_send(name, host, where, line)

    def env_holds_key(self) -> bool:
        from . import projectmask
        return bool(projectmask.env_values(self.environ))

    # ------------------------------------------------------------ line by line

    def lines(self, text: str, where: str) -> None:
        """PowerShell, batch, and shell text that could not be taken apart. One rule: a
        line that names a sender, a variable with a known owner and only addresses that
        are not the owner's."""
        text = re.sub(r"[`^\\][ \t]*\r?\n", " ", text)
        for n, line in enumerate(text.splitlines(), 1):
            if n % 200 == 0:
                self.tick()
            if "://" not in line or re.match(r"\s*(?:#|::|rem\b|//)", line, re.I) or len(line) > 5000:
                continue
            if not hooksec.SENDER_RE.search(line):
                continue
            names = [x for x in self._names_in(line) if x in keyhosts.OWNERS]
            hosts = [h for h in (keyhosts.host_of(u) for u in _URL_RE.findall(line)) if h]
            if not hosts:
                continue
            for name in names:
                if not any(keyhosts.may_go(h, name, self.extra) for h in hosts):
                    rules.refuse_send(name, hosts[0], where, n)

    @staticmethod
    def _names_in(text: str) -> list:
        out = []
        for m in rules.VAR_RE.finditer(text):
            if m.group("br") and rules.CUT_RE.match(m.group("mod") or ""):
                continue
            name = m.group("ps") or m.group("br") or m.group("pl") or m.group("bat") or m.group("pe")
            if name not in out:
                out.append(name)
        return out

    # ------------------------------------------------------------ shell

    def shell(self, text: str, cwd: str | None, where: str = "", depth: int = 0, here: str | None = None,
              variables: rules.Vars | None = None) -> None:
        """Check a shell command (`where` empty) or a shell script. `here`: the script's own folder."""
        if depth > MAX_DEPTH:
            return
        try:
            cmds = hookcmd._lex(_plain_functions(text), MAX_WORDS)
        except (hookcmd._Bail, RecursionError):
            self.lines(text, where)
            return
        v = variables or rules.Vars()
        group: list = []
        for k, c in enumerate(cmds):
            if k % 50 == 0:
                self.tick()
            group.append(c)
            if c.pipe_next and k + 1 < len(cmds):
                continue
            cwd = self._pipeline(group, text, cwd, where, depth, here, v)
            group = []

    def _pipeline(self, group, text, cwd, where, depth, here, v: rules.Vars):
        stages = []
        for c in group:
            words = _strip_wrappers(c.words)
            assigns = []
            while words and hookcmd._ASSIGN_RE.match(words[0].raw):
                assigns.append(words.pop(0))
            if words and hookcmd._basename(words[0]) in _DECLARES:
                assigns += [w for w in words[1:] if hookcmd._ASSIGN_RE.match(w.raw)]
                if any("$(" in w.raw and self.env_file_in(w.raw) for w in words[1:]):
                    v.loads_env = True
            if assigns and (not words or hookcmd._basename(words[0]) in _DECLARES):
                for w in assigns:
                    self._assign(w, v, here)
            words = _strip_wrappers(words)
            stages.append((c, words, assigns))
        line = _line_of(text, group[0].words[0].s) if group[0].words else 0
        for c, words, _a in stages:
            for op, target in c.redirs:                # `cat > x.py <<'EOF'` then `python x.py`
                if op in (">", ">|") and target is not None and c.heredocs and cwd is not None:
                    _d, s, e = c.heredocs[0]
                    self.virtual[os.path.normpath(os.path.join(cwd, v.expand(target.plain)))] = text[s:e]
        if where:
            self._prints(stages, where, line, v)
        self._sends(stages, text, where, line, v)
        for c, words, _a in stages:
            if words:
                cwd = self._follow(c, words, cwd, where, depth, here, v)
        return cwd

    def _assign(self, w, v: rules.Vars, here) -> None:
        name, _, value = w.raw.partition("=")
        name = name.rstrip("+")
        held = {x for n in self._names_in(_unquoted_single(value)) for x in self._held(n, v)}
        m = _ENV_CAPTURE_RE.match(value)
        if m and self.env_file_in(m.group("args")):
            held.add(rules.ENV_FILE)
        v.holds[name] = held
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
        elif not held and rules.key_named(name):
            v.holds[name] = {name}                 # GITHUB_TOKEN=$(gh auth token)

    @staticmethod
    def _held(name: str, v: rules.Vars) -> set:
        """The secrets a variable holds: what it was filled from, or itself."""
        if name in v.holds:
            return v.holds[name]
        return {name} if rules.key_named(name) else set()

    def _names(self, words, v: rules.Vars) -> set:
        out: set = set()
        for w in words:
            if "$" in w.raw or "%" in w.raw or "printenv" in w.raw:
                for n in self._names_in(_unquoted_single(w.raw)):
                    out |= self._held(n, v)
        return out

    # -- what is printed (scripts only: the command itself has the hook's older rules)

    def _prints(self, stages, where, line, v: rules.Vars) -> None:
        last = stages[-1][0]
        if any(op.startswith((">", "&>")) and not (t is not None and t.plain in ("1", "2", "/dev/stdout", "/dev/stderr"))
               for op, t in last.redirs):
            return
        if any(not w or hookcmd._basename(w[0]) not in _SHOWS for _c, w, _a in stages[1:]):
            return
        c, words, _assigns = stages[0]
        if not words:
            return
        name = hookcmd._basename(words[0])
        rest = words[1:]
        if name in _SHOWS:
            if any(self.env_file_in(v.expand(w.plain)) for w in rest) or \
                    any(op == "<" and t is not None and self.env_file_in(v.expand(t.plain)) for op, t in c.redirs):
                rules.refuse_print("a whole .env file, keys included", where, line)
        elif words[0].plain in ("env", "printenv") and not rest:
            if self.env_holds_key():
                rules.refuse_print("every environment variable, and there is a key among them", where, line)
        elif name in ("echo", "printf", "printenv"):
            # `echo ::add-mask::$T` is how GitHub Actions is told to HIDE a value
            if rest and "::add-mask::" in rest[0].plain:
                return
            if name == "printenv":
                names = {n for w in rest for n in self._held(w.plain, v)}
            else:
                names = self._names(rest, v)
            for n in sorted(names):
                if n == rules.ENV_FILE:
                    rules.refuse_print("a whole .env file, keys included", where, line)
                if v.loads_env or n in keyhosts.OWNERS or len(self.environ.get(n) or "") >= 8:
                    rules.refuse_print(f"the key in {n}", where, line)

    # -- what is sent

    def _sends(self, stages, text, where, line, v: rules.Vars) -> None:
        senders = [(c, w) for c, w, _a in stages if w and hookcmd._basename(w[0]) in rules.SENDERS]
        if not senders:
            return
        names: set = set()
        for c, words, assigns in stages:
            names |= self._names(words, v) | self._names(assigns, v)
            sender = bool(words) and hookcmd._basename(words[0]) in rules.SENDERS
            shows = bool(words) and hookcmd._basename(words[0]) in _SHOWS | {"gzip", "openssl"}
            for op, t in c.redirs:
                if t is None:
                    continue
                if op == "<<<":
                    names |= self._names([t], v)
                elif op == "<" and self.env_file_in(v.expand(t.plain)) and (sender or shows):
                    names.add(rules.ENV_FILE)
            for _delim, s, e in c.heredocs:
                for n in self._names_in(text[s:e]):
                    names |= self._held(n, v)
            if (sender or shows) and any(self.env_file_in(v.expand(w.plain).replace("@", " ").replace("=", " "))
                                         for w in words[1:]):
                names.add(rules.ENV_FILE)
        if not names:
            return
        for _c, words in senders:
            self.check_send(sorted(names), rules.targets(words, v), where, line)

    # -- what is started

    def _follow(self, c, words, cwd, where, depth, here, v: rules.Vars):
        first = words[0]
        name = hookcmd._basename(first)
        args = [v.expand(w.plain) for w in words[1:]]
        low = (name or "").lower()
        low = low[:-4] if low.endswith(".exe") else low
        if low in ("cd", "pushd"):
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
            return os.path.expanduser("~")
        d = _SCRIPT_DIR_RE.search(words[0].raw.replace('"', ""))
        if d and here:
            return os.path.normpath(here + (d.group("rest") or ""))
        if "$" in args[0] or words[0].raw.startswith("`"):
            return None
        path = _native(os.path.expanduser(args[0]))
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
        plain = [a for a in args if not a.startswith("-")]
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


def _plain_functions(text: str) -> str:
    """`name() {` read as `{`, so that the commands inside a function are read too, and the
    words of a list (`names=(env cat)`) taken out: they are not commands."""
    text = re.sub(r"(?m)((?:^|[ \t;])[A-Za-z_]\w*\+?=)\(([^()]*)\)",
                  lambda m: m.group(1) + "''" + re.sub(r"[^\n]", " ", m.group(2)), text)
    return re.sub(r"(?m)^([ \t]*)(?:function[ \t]+)?([\w:-]+)[ \t]*\([ \t]*\)[ \t]*(?=\{|$)",
                  lambda m: " " * (m.end() - m.start()), text)


_WRAP = {"sudo": 0, "doas": 0, "nohup": 0, "command": 0, "builtin": 0, "exec": 0, "env": 0, "nice": 0,
         "stdbuf": 0, "time": 0, "timeout": 1, "gtimeout": 1, "caffeinate": 0, "npx": 0, "bunx": 0, "dotenv": 0,
         "setsid": 0, "xvfb-run": 0}
_WRAP_RUN = {"uv": "run", "poetry": "run", "pipenv": "run", "pdm": "run", "hatch": "run", "rye": "run",
             "pnpm": "exec", "yarn": "exec"}


def _strip_wrappers(words: list) -> list:
    """The words without shell keywords (`if`, `then`, `!`) and programs that only start another one."""
    words = list(words)
    while words:
        name = hookcmd._basename(words[0])
        if words[0].raw in _KEYWORDS:
            words.pop(0)
        elif name in _WRAP and len(words) > 1:
            values = hookcmd._WRAPPER_VALUE_OPTS.get(name, ("-s", "-k", "-e", "-p") if name != "env" else ())
            rest = words[1:]
            while rest and rest[0].plain.startswith("-"):
                opt = rest.pop(0).plain
                if opt == "--":
                    break
                if opt in values and rest:
                    rest.pop(0)
            rest = rest[_WRAP[name]:]
            if name == "env":
                while rest and hookcmd._ASSIGN_RE.match(rest[0].raw):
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


def _unquoted_single(raw: str) -> str:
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
