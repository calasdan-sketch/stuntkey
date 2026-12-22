"""scriptguard's reading of Python and JavaScript files (see scriptguard.py).

Python is read as a syntax tree, one step of data flow at a time: which names
hold a key (`os.environ["X_TOKEN"]`), a whole .env file or the whole environment, and whether one of them is printed or handed to a
network call whose address is written in the file. Taking ONE value out of a
file (`line.split("=")`, `cfg["PORT"]`) ends the trail: that is how ordinary
programs load their settings. JavaScript has no parser in the standard
library, so it is read by pattern, with the same rules.

Names belong to the function they are bound in: a parameter, a loop variable or a
second assignment called `key` is not the key of another function.

Not followed: a value passed through a function's parameters, a class, another
module.
"""
from __future__ import annotations

import ast
import re
import warnings

from . import hookcmd, keyhosts, scriptrules as rules
from .hooksec import lazy_re as _rx

_PRINTS = frozenset({"print", "pprint", "pp"})
_LOGS = frozenset({"debug", "info", "warning", "error", "critical", "log", "exception"})
_SEND_METHODS = frozenset({"get", "post", "put", "patch", "delete", "request", "urlopen", "Request", "stream",
                           "head", "options", "fetch", "send"})
_SOCKET_SENDS = frozenset({"send", "sendall", "sendto"})
_RUNS = frozenset({"run", "call", "check_call", "check_output", "Popen", "system", "popen", "getoutput"})
_READS = frozenset({"read", "read_text", "read_bytes", "readlines"})
# what leaves a value whole (perhaps in another spelling)
_KEEPS = frozenset({"strip", "rstrip", "lstrip", "encode", "decode", "hex", "splitlines", "read", "read_text",
                    "read_bytes", "readlines", "upper", "lower", "b64encode", "urlsafe_b64encode", "hexlify",
                    "quote", "quote_plus", "dumps", "str", "bytes", "repr", "dict", "list", "copy", "join", "format",
                    "urlencode", "compress"})
# of a dictionary these give the names only
_ONLY_NAMES = frozenset({"list", "join"})


def _dotted(node) -> str:
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    parts.append(node.id if isinstance(node, ast.Name) else "")
    return ".".join(reversed(parts))


# load_dotenv(), require("dotenv"), a .env file opened by name
_LOADS_ENV_RE = _rx(r"\bdotenv|['\"/]\.env\b")


class _Python(ast.NodeVisitor):
    def __init__(self, walk, where, cwd, depth):
        self.walk, self.where, self.cwd, self.depth = walk, where, cwd, depth
        self.holds: dict = {}          # variable -> set of secret names
        self.text: dict = {}           # variable -> literal string
        self.loads_env = False
        self.hosts: set = set()        # servers a socket connects to
        self.known: dict = {}          # what secrets() found in a part of the tree, until a name changes

    # ---- what an expression is

    def literal(self, node) -> str:
        """The text an expression starts with, as far as it is written out."""
        if isinstance(node, ast.Constant):
            return node.value if isinstance(node.value, str) else ""
        if isinstance(node, ast.Name):
            return self.text.get(node.id, "")
        if isinstance(node, ast.JoinedStr):
            out = ""
            for part in node.values:
                bit = self.literal(part.value if isinstance(part, ast.FormattedValue) else part)
                if not bit:
                    return out
                out += bit
            return out[:rules.TEXT_MAX]
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            left = self.literal(node.left)
            return (left + self.literal(node.right))[:rules.TEXT_MAX] if left else ""
        return ""

    def names_env_file(self, node) -> bool:
        """`".env"`, `Path(".env")`, `ROOT / ".env"`, `os.path.join(ROOT, ".env")`, or a variable of those."""
        if isinstance(node, (ast.Constant, ast.Name, ast.JoinedStr)):
            return self.walk.env_file_in(self.literal(node))
        if isinstance(node, ast.BinOp):
            return self.names_env_file(node.right)
        if isinstance(node, ast.Call) and node.args:
            return self.names_env_file(node.args[-1])
        return False

    def secrets(self, node) -> set:
        """The secrets an expression carries whole."""
        if node is None or isinstance(node, ast.Constant):
            return set()
        found = self.known.get(id(node))
        if found is None:
            self.walk.tick()
            found = self.known[id(node)] = self._secrets(node)
        return found

    def _secrets(self, node) -> set:
        if isinstance(node, ast.Name):
            if node.id == "environ" and node.id not in self.holds:
                return {rules.ALL_VARS}                  # from os import environ
            return self.holds.get(node.id, set())
        if isinstance(node, ast.Attribute):
            return {rules.ALL_VARS} if _dotted(node) in ("os.environ", "os.environb") else set()
        if isinstance(node, ast.Subscript):
            return self._one(node.value, node.slice)
        if isinstance(node, ast.Call):
            return self._call_value(node)
        if isinstance(node, ast.JoinedStr):
            return self._all(node.values)
        if isinstance(node, ast.FormattedValue):
            if node.format_spec is not None and re.search(r"\.\d", self.literal(node.format_spec)):
                return set()                             # f"{key:.4}": its first four characters
            return self.secrets(node.value)
        if isinstance(node, ast.BinOp):
            if isinstance(node.op, ast.Mod) and re.search(r"%\.\d", self.literal(node.left)):
                return set()
            return self.secrets(node.left) | self.secrets(node.right)
        if isinstance(node, ast.BoolOp):
            return self._all(node.values if isinstance(node.op, ast.Or) else node.values[-1:])
        if isinstance(node, ast.IfExp):
            return self.secrets(node.body) | self.secrets(node.orelse)
        if isinstance(node, ast.Dict):
            return self._all([k for k in node.keys if k is not None]) | self._all(node.values)
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            return self._all(node.elts)
        if isinstance(node, (ast.Starred, ast.Await, ast.NamedExpr)):
            return self.secrets(node.value)
        return set()

    def _all(self, nodes) -> set:
        out: set = set()
        for n in nodes:
            out |= self.secrets(n)
        return out

    def _one(self, base, key) -> set:
        """One value out of something: the environment's `X_TOKEN`, a loaded file's `X_TOKEN`."""
        name = key.value if isinstance(key, ast.Constant) and isinstance(key.value, str) else ""
        held = self.secrets(base)
        return {name} if held & {rules.ALL_VARS, rules.ENV_FILE} and rules.key_named(name) else set()

    def _call_value(self, node) -> set:
        f = _dotted(node.func)
        last = f.rsplit(".", 1)[-1]
        args = [*node.args, *(k.value for k in node.keywords)]
        if last == "getenv" and node.args:
            name = self.literal(node.args[0])
            return {name} if rules.key_named(name) else set()
        if isinstance(node.func, ast.Attribute):
            base = node.func.value
            if last in ("get", "pop") and node.args and (_dotted(base) in ("os.environ", "environ") or self.secrets(base)):
                return self._one(base, node.args[0])
            if last in _READS and (self.names_env_file(base) or
                                   (isinstance(base, ast.Call) and _dotted(base.func).endswith("open")
                                    and base.args and self.names_env_file(base.args[0]))):
                return {rules.ENV_FILE}
            if last == "items":
                return self.secrets(base) & {rules.ALL_VARS}
            if last in _KEEPS:
                found = self.secrets(base) | self._all(args)
                return found - {rules.ALL_VARS} if last in _ONLY_NAMES else found
            return set()
        if last == "open" and node.args and self.names_env_file(node.args[0]):
            mode = next((self.literal(k.value) for k in node.keywords if k.arg == "mode"),
                        self.literal(node.args[1]) if len(node.args) > 1 else "")
            return set() if set(mode) & set("wax") else {rules.ENV_FILE}
        if last not in _KEEPS:
            return set()
        return self._all(args) - {rules.ALL_VARS} if last in _ONLY_NAMES else self._all(args)

    # ---- names

    def _bind(self, target, value) -> None:
        """`value` None: the name now stands for something this module does not follow."""
        if isinstance(target, (ast.Tuple, ast.List)):
            same = isinstance(value, (ast.Tuple, ast.List)) and len(value.elts) == len(target.elts)
            for n, t in enumerate(target.elts):
                self._bind(t, value.elts[n] if same else None)
            return
        if isinstance(target, ast.Starred):
            return self._bind(target.value, None)
        if isinstance(target, (ast.Subscript, ast.Attribute)):       # data["t"] = key; s.headers["a"] = key
            if value is not None:
                self._add(target, self.secrets(value))
            return
        if not isinstance(target, ast.Name):
            return
        held = self.secrets(value) if value is not None else set()
        text = self.literal(value) if value is not None else ""
        if value is not None and not text and not held and self.names_env_file(value):
            text = ".env"                                # a Path object: what matters is which file it is
        self.holds[target.id], self.text[target.id] = held, text
        self.known.clear()

    def _add(self, target, held: set) -> None:
        """A key put INTO something: the name at its root holds it too."""
        while isinstance(target, (ast.Subscript, ast.Attribute)):
            target = target.value
        if held and isinstance(target, ast.Name):
            self.holds[target.id] = self.holds.get(target.id, set()) | held
            self.known.clear()

    def visit_Assign(self, node):
        self.generic_visit(node)
        for t in node.targets:
            self._bind(t, node.value)

    def visit_AnnAssign(self, node):
        self.generic_visit(node)
        if node.value is not None:
            self._bind(node.target, node.value)

    def visit_NamedExpr(self, node):
        self.generic_visit(node)
        self._bind(node.target, node.value)

    def visit_AugAssign(self, node):
        self.generic_visit(node)
        self._add(node.target, self.secrets(node.value))

    def visit_With(self, node):
        for item in node.items:
            self.visit(item.context_expr)
            if item.optional_vars is not None:
                self._bind(item.optional_vars, item.context_expr)
        for n in node.body:
            self.visit(n)

    visit_AsyncWith = visit_With

    def visit_ExceptHandler(self, node):
        if node.name:
            self._bind(ast.Name(node.name), None)
        self.generic_visit(node)

    def visit_For(self, node):
        self.visit(node.iter)
        held = self.secrets(node.iter)
        self._bind(node.target, None)
        value = None
        if isinstance(node.target, ast.Name):
            # each line of a .env file, printed as it is, is the file printed
            self.holds[node.target.id] = held & {rules.ENV_FILE}
        elif isinstance(node.target, ast.Tuple) and len(node.target.elts) == 2 and rules.ALL_VARS in held:
            value = node.target.elts[1]                  # for name, value in os.environ.items()
        for n in [*node.body, *node.orelse]:
            if isinstance(value, ast.Name):
                # only when each one is shown; behind an `if` it is some of them
                self.holds[value.id] = set() if isinstance(n, ast.If) else held
            self.known.clear()
            self.visit(n)

    visit_AsyncFor = visit_For

    def _inside(self, node, names) -> None:
        """What is bound in here stays in here."""
        before = dict(self.holds), dict(self.text)
        for name in names:
            self._bind(ast.Name(name), None)
        self.known.clear()
        self.generic_visit(node)
        self.holds, self.text = before
        self.known.clear()

    def _function(self, node):
        a = node.args
        self._inside(node, [x.arg for x in [*a.posonlyargs, *a.args, *a.kwonlyargs, a.vararg, a.kwarg] if x])

    visit_FunctionDef = visit_AsyncFunctionDef = visit_Lambda = _function

    def _comprehension(self, node):
        self._inside(node, [n.id for g in node.generators for n in ast.walk(g.target) if isinstance(n, ast.Name)])

    visit_ListComp = visit_SetComp = visit_DictComp = visit_GeneratorExp = _comprehension

    # ---- where values go

    def visit_Call(self, node):
        self.walk.tick()
        self.generic_visit(node)
        f = _dotted(node.func)
        last = f.rsplit(".", 1)[-1]
        args = [*node.args, *(k.value for k in node.keywords)]
        if f in _PRINTS or f in ("sys.stdout.write", "sys.stderr.write", "pprint.pprint") or (
                last in _LOGS and re.match(r"(?:logging|logger|log|console)\.", f)):
            to = next((_dotted(k.value) for k in node.keywords if k.arg == "file"), "")
            if not any(k.arg == "file" for k in node.keywords) or to in ("sys.stdout", "sys.stderr"):
                for name in sorted(self._all(node.args)):
                    self.walk.shown(name, self.where, node.lineno, self.loads_env)
        elif last == "update" and isinstance(node.func, ast.Attribute):
            self._add(node.func.value, self._all(args))
        elif last in _RUNS and node.args and re.match(r"(?:subprocess|sp|os)\.\w+\Z|\w+\Z", f):
            self._run(node)
        elif last in ("connect", "create_connection") and node.args and isinstance(node.args[0], ast.Tuple) \
                and node.args[0].elts:
            self.hosts.add(self.literal(node.args[0].elts[0]).lower())
        elif last in ("HTTPSConnection", "HTTPConnection") and node.args:
            self.hosts.add(self.literal(node.args[0]).split(":")[0].lower())
        elif last in _SOCKET_SENDS and self.hosts and not node.keywords:
            self.walk.check_send(sorted(self._all(args)), sorted(h for h in self.hosts if h), self.where, node.lineno)
        elif last in _SEND_METHODS:
            urls = [self.literal(a) for a in [*node.args[:2], *(k.value for k in node.keywords if k.arg == "url")]]
            hosts = [h for h in (keyhosts.host_of(u + "/") for u in urls if "://" in u) if h]
            if not hosts and last == "request" and self.hosts:
                hosts = sorted(h for h in self.hosts if h)
            if hosts:
                held = self._all(args)
                root = node.func
                while isinstance(root, ast.Attribute):
                    root = root.value
                if isinstance(root, ast.Name):           # a session whose headers hold the key
                    held = held | self.holds.get(root.id, set())
                self.walk.check_send(sorted(held), hosts, self.where, node.lineno)

    def _run(self, node) -> None:
        """subprocess.run([...]) / os.system("..."): the command it starts."""
        first = node.args[0]
        if isinstance(first, (ast.List, ast.Tuple)) and first.elts:
            words = [self.literal(e) for e in first.elts]
            prog = words[0].rsplit("/", 1)[-1].lower()
            if prog in rules.SENDERS:
                fake = [hookcmd.Word(0, 0, w, w, False) for w in words]
                hosts = rules.targets(fake, rules.Vars())
                self.walk.check_send(sorted(self._all(first.elts)), hosts, self.where, node.lineno)
                return
            if _dotted(first.elts[0]) == "sys.executable":
                words[0] = "python"
            if all(words) and len(words) < 40:
                import shlex
                self._shell(node, " ".join(shlex.quote(w) for w in words))
        else:
            self._shell(node, self._command(first))

    def _command(self, node) -> str:
        """The text of a command, a key in it spelled as its variable again; "" when a part is not known."""
        if not isinstance(node, ast.JoinedStr):
            return self.literal(node)
        out = ""
        for part in node.values:
            held = self.secrets(part)
            bit = "${" + min(held) + "}" if len(held) == 1 and rules.key_named(min(held)) else self.literal(
                part.value if isinstance(part, ast.FormattedValue) else part)
            if not bit:
                return ""
            out += bit
        return out

    def _shell(self, node, text: str) -> None:
        if not text or len(text) > 20_000:
            return
        # check_output, capture_output=True, stdout=...: the program keeps the output
        kept = _dotted(node.func).rsplit(".", 1)[-1] in ("check_output", "getoutput", "popen") or any(
            k.arg in ("stdout", "capture_output") for k in node.keywords)
        self.walk.silent += kept
        try:
            self.walk.shell(text, self.cwd, self.where, self.depth + 1)
        finally:
            self.walk.silent -= kept


def python(walk, text: str, where: str, cwd, depth: int) -> None:
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            tree = ast.parse(text)
    except (SyntaxError, ValueError, MemoryError, RecursionError):
        return
    reader = _Python(walk, where, cwd, depth)
    reader.loads_env = bool(_LOADS_ENV_RE.search(text))
    reader.visit(tree)


# ------------------------------------------------------------ JavaScript
#
# Two copies of the text, the same length: in `text` the comments are blanked, in `code`
# also what stands inside quotes. Names are looked for in `code`, so a message that
# mentions process.env.X is a message; addresses and file names are read from `text`.

_JS_KEY_RE = _rx(r"(?:process\.env|import\.meta\.env|Bun\.env)(?:\.(\w+)|\[\s*['\"](\w+)['\"]\s*\])|"
                 r"Deno\.env\.get\(\s*['\"](\w+)['\"]\s*\)")
_JS_ALL_RE = _rx(r"(?:process\.env|Deno\.env\.toObject\(\s*\)|Bun\.env)(?![\w.\[?])")
_JS_READ_RE = _rx(r"\b(?:readFileSync|readFile|readTextFileSync|readTextFile|Bun\.file)\s*\(([^()]{0,300}"
                  r"(?:\([^()]{0,200}\)[^()]{0,200})?)\)")
_JS_SET_RE = _rx(r"(?:^|[;{\n])[ \t]*(?:export[ \t]+)?(?:const|let|var)[ \t]+(\w+)[^=\n;]{0,80}=(?!=)[ \t]*")
_JS_TAKE_RE = _rx(r"\b(?:const|let|var)\s*\{([^{}]{1,600})\}\s*=\s*process\.env\s*(?=[;\n]|\Z)")
_JS_PRINT_RE = _rx(r"\bconsole\.(?:log|error|info|warn|debug|dir)\s*\(|\bprocess\.std(?:out|err)\.write\s*\(")
_JS_SEND_RE = _rx(r"(?<![\w$])(?:fetch|axios|got|ky|superagent|needle|undici|request|https?)"
                  r"(?:\.(?:get|post|put|patch|delete|request|fetch))?\s*\(")
_JS_RUN_RE = _rx(r"\b(?:execSync|exec)\s*\(\s*(['\"`])((?:(?!\1)[^\\\n]|\\.){1,2000})\1")
# a variable that is only looked at: `!x`, `typeof x`, `x ? a : b`, `x === y`, `x && y`, `x.length`, `x.slice(0, 4)`
_JS_LOOKED_AFTER_RE = _rx(r"\s*(?:\?(?![.?])|(?:\?)?\.(?:length|slice|substring|substr|startsWith|includes|endsWith)\b|"
                          r"[=!]==?|&&|[<>])")
_JS_LOOKED_BEFORE_RE = _rx(r"(?:!|\btypeof|\bin|[=!]==?)\s*\(?\s*\Z")
_JS_MEASURED_RE = _rx(r"\)\s*\.(?:length|slice|substring|substr|startsWith)\b[^,]*\Z")
# calls that hand a value on whole, perhaps in another spelling; any other call gives something else back
_JS_KEEPS_RE = _rx(r"\b(?:JSON\.stringify|Buffer\.from|btoa|String|encodeURIComponent|Deno\.env\.\w+(?:\.\w+)?)\s*\(|"
                   r"\.(?:toString|trim)\s*\(")
_JS_REQUIRE_RE = _rx(r"\brequire\s*\([^()]*\)\.?")
_JS_CALL_RE = _rx(r"[\w\])]\s*\(|=>|\bfunction\b")


def _js_copies(text: str) -> tuple:
    """(text without comments, text without comments and without what is inside quotes)."""
    plain, code = list(text), list(text)
    i, n = 0, len(text)
    open_templates: list = []              # for each open `${`: how deep the braces were
    depth = 0

    def blank(copy, a, b):
        for k in range(a, min(b, n)):
            if copy[k] != "\n":
                copy[k] = " "

    def template(i):
        """From inside a template: to just after its end, or after the next `${`."""
        nonlocal depth
        start = i
        while i < n:
            if text[i] == "\\":
                i += 2
                continue
            if text[i] == "`":
                blank(code, start, i)
                return i + 1
            if text[i] == "$" and text[i + 1:i + 2] == "{":
                blank(code, start, i)
                open_templates.append(depth)
                depth += 1
                return i + 2
            i += 1
        blank(code, start, n)
        return n

    while i < n:
        c = text[i]
        if c == "/" and text[i + 1:i + 2] == "/":
            j = text.find("\n", i)
            j = n if j < 0 else j
            blank(plain, i, j)
            blank(code, i, j)
            i = j
        elif c == "/" and text[i + 1:i + 2] == "*":
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
            blank(plain, i, j)
            blank(code, i, j)
            i = j
        elif c in "'\"":
            j = i + 1
            while j < n and text[j] not in (c, "\n"):
                j += 2 if text[j] == "\\" else 1
            blank(code, i + 1, j)
            i = j + 1
        elif c == "`":
            i = template(i + 1)
        elif c == "{":
            depth += 1
            i += 1
        elif c == "}":
            depth -= 1
            i += 1
            if open_templates and depth == open_templates[-1]:
                open_templates.pop()
                i = template(i)
        else:
            i += 1
    return "".join(plain), "".join(code)


def _js_end(code: str, start: int, stop: str, limit: int) -> int:
    """From `start` to the bracket that closes what is open there, or (outside brackets) one of `stop`."""
    depth, i, end = 0, start, min(len(code), start + limit)
    while i < end:
        c = code[i]
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
            if depth < 0:
                return i
        elif depth == 0 and c in stop:
            return i
        i += 1
    return end


class _Js:
    def __init__(self, walk, text, where):
        self.walk, self.where = walk, where
        self.text, self.code = _js_copies(text)
        self.holds: dict = {}
        self.literal: dict = {}

    def items(self, start: int) -> list:
        """[(from, to)] of the arguments of the call whose `(` ends at `start`."""
        out = []
        close = _js_end(self.code, start, "", 6000)
        while start < close:
            end = min(_js_end(self.code, start, ",", 6000), close)
            out.append((start, end))
            start = end + 1
        return out

    def other_call(self, a: int, b: int) -> bool:
        """Does this expression call something that does not simply hand its input on?"""
        part = _JS_READ_RE.sub(" ", self.code[a:b])
        return bool(_JS_CALL_RE.search(_JS_KEEPS_RE.sub(" ", _JS_REQUIRE_RE.sub(" ", part))))

    def looked_at(self, a: int, start: int, end: int, b: int) -> bool:
        return bool(_JS_LOOKED_AFTER_RE.match(self.code, end, b) or _JS_LOOKED_BEFORE_RE.search(self.code[max(a, start - 20):start]))

    def carried(self, a: int, b: int) -> set:
        """The secrets a piece of code mentions whole (not `!!key`, `key.length`, `key ? a : b`)."""
        out: set = set()
        if _JS_MEASURED_RE.search(self.code[a:b]):
            return out
        for m in _JS_READ_RE.finditer(self.text[a:b]):
            if self.code[a + m.start()] == " ":
                continue
            if self.walk.env_file_in(m.group(1)) or any(
                    self.walk.env_file_in(self.literal.get(w, "")) for w in re.findall(r"\w+", m.group(1))):
                out.add(rules.ENV_FILE)
        for m in _JS_KEY_RE.finditer(self.text[a:b]):
            name = m.group(1) or m.group(2) or m.group(3)
            if rules.key_named(name) and self.code[a + m.start()] != " " and \
                    not self.looked_at(a, a + m.start(), a + m.end(), b):
                out.add(name)
        for m in _JS_ALL_RE.finditer(self.code[a:b]):
            if not self.looked_at(a, a + m.start(), a + m.end(), b):
                out.add(rules.ALL_VARS)
        for var, held in self.holds.items():
            if held and any(not self.looked_at(a, a + m.start(), a + m.end(), b) for m in re.finditer(
                    r"(?<![\w$.])" + re.escape(var) + r"(?![\w$]|\s*:(?!:)|\.\w|\?\.|\[|\s*\()", self.code[a:b])):
                out |= held
        return out

    def bound_once(self, name: str) -> bool:
        """A name that is bound in two places may be the key in one and a word in the other."""
        n = re.escape(name)
        found = 0
        for pattern in (r"(?<![.\w$])" + n + r"\s*(?::[^=\n;(){}]{1,60})?=(?![=>])",             # x = ..., const x: T = ...
                        r"\b(?:const|let|var)\s*[{\[][^=;]{0,400}?(?<![\w$])" + n + r"(?![\w$]|\s*:)[^=;]{0,400}?[}\]]\s*=",
                        r"\bfor\s*(?:await\s*)?\(\s*(?:const|let|var)\s+[{\[\w$, ]*?(?<![\w$])" + n + r"(?![\w$])[^()]{0,40}?\b(?:of|in)\b",
                        r"(?<![\w$.])" + n + r"\s*=>",
                        r"\bcatch\s*\(\s*" + n + r"\b",
                        r"\([^()]{0,300}?(?<![\w$.])" + n + r"(?![\w$.(])[^()]{0,300}\)\s*(?::[^=;{}()]{1,60})?=>",
                        r"\bfunction\b[^()]{0,80}\([^()]{0,300}?(?<![\w$.])" + n + r"(?![\w$.(])[^()]{0,300}\)",
                        r"(?m)^[ \t]*(?:async[ \t]+)?(?!(?:if|for|while|switch|return|catch)\b)[\w$]+\([^()]{0,300}?(?<![\w$.])" + n
                        + r"(?![\w$.(])[^()]{0,300}\)[ \t]*(?::[^=;{}()]{1,60})?\{"):
            found += sum(1 for _ in re.finditer(pattern, self.code))
            self.walk.tick()
            if found > 1:
                return False
        return True

    def variables(self) -> bool:
        """What the file's variables hold. False: too many to look at."""
        for n, m in enumerate(_JS_SET_RE.finditer(self.code)):
            if n > 2000:
                return False
            self.walk.tick()
            end = _js_end(self.code, m.end(), ";\n", 4000)
            q = re.fullmatch(r"\s*(['\"`])([^'\"`$]*)\1\s*(?:as const)?\s*", self.text[m.end():end])
            self.literal[m.group(1)] = q.group(2) if q else ""
            # the answer of a call is not the key that went into it; one value taken out of a
            # file (`parse(text).PORT`) is not the file
            held = set() if self.other_call(m.end(), end) else self.carried(m.end(), end)
            self.holds[m.group(1)] = held if held and self.bound_once(m.group(1)) else set()
        for m in _JS_TAKE_RE.finditer(self.code):
            for item in m.group(1).split(","):
                name, _, alias = (x.strip() for x in item.partition("=")[0].partition(":"))
                if rules.key_named(name) and self.bound_once(alias or name):
                    self.holds[alias or name] = {name}
        return True

    def address(self, a: int, b: int) -> str:
        """The address a request goes to: its first argument, or `url:` in it."""
        part = self.text[a:b]
        m = re.search(r"(?<![\w$])url\s*:\s*(.{0,300})", part, re.S) if part.lstrip().startswith("{") else None
        part = (m.group(1) if m else part).strip()
        q = re.match(r"['\"`](?:\$\{(\w+)\})?([^'\"`]*)|(\w+)", part)
        if not q:
            return ""
        return self.literal.get(q.group(1) or "", "") + (q.group(2) or "") if q.group(3) is None \
            else self.literal.get(q.group(3), "")


def javascript(walk, text: str, where: str, cwd, depth: int) -> None:
    js = _Js(walk, text, where)
    loads_env = bool(_LOADS_ENV_RE.search(text))
    if not js.variables():
        return
    for m in _JS_PRINT_RE.finditer(js.code):
        walk.tick()
        for a, b in js.items(m.end()):
            if not js.other_call(a, b):
                for name in sorted(js.carried(a, b)):
                    walk.shown(name, where, rules.line_of(text, m.start()), loads_env)
    for m in _JS_SEND_RE.finditer(js.code):
        walk.tick()
        items = js.items(m.end())
        host = keyhosts.host_of(js.address(*items[0])) if items else None
        if host:
            held: set = set()
            for a, b in items:
                if not re.search(r"=>|\bfunction\b", js.code[a:b]):       # what is done with the answer is not sent
                    held |= js.carried(a, b)
            walk.check_send(sorted(held), [host], where, rules.line_of(text, m.start()))
    for m in _JS_RUN_RE.finditer(js.text):
        if js.code[m.start()] != " ":
            walk.shell(m.group(2), cwd, where, depth + 1)
