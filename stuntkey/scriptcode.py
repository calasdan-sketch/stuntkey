"""scriptguard's reading of Python and JavaScript files (see scriptguard.py).

Python is read as a syntax tree, one step of data flow at a time: which names
hold a key (`os.environ["X_TOKEN"]`), a whole .env file or the whole environment, and whether one of them is printed or handed to a
network call whose address is written in the file. Taking ONE value out of a
file (`line.split("=")`, `cfg["PORT"]`) ends the trail: that is how ordinary
programs load their settings. JavaScript has no parser in the standard
library, so it is read by pattern, with the same rules.

Not followed: a value passed through a function's parameters, an attribute, a
class, another module.
"""
from __future__ import annotations

import ast
import re
import warnings

from . import hookcmd, keyhosts, scriptrules as rules
from .hooksec import lazy_re as _rx

_PRINTS = frozenset({"print", "pprint", "pp"})
_LOGS = frozenset({"debug", "info", "warning", "error", "critical", "log", "exception", "write", "writelines"})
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


def _dotted(node) -> str:
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    parts.append(node.id if isinstance(node, ast.Name) else "")
    return ".".join(reversed(parts))


class _Python(ast.NodeVisitor):
    def __init__(self, walk, where, cwd, depth):
        self.walk, self.where, self.cwd, self.depth = walk, where, cwd, depth
        self.holds: dict = {}          # variable -> set of secret names
        self.text: dict = {}           # variable -> literal string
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
            return self.secrets(node.value)
        if isinstance(node, ast.BinOp):
            return self.secrets(node.left) | self.secrets(node.right)
        if isinstance(node, ast.BoolOp):
            return self._all(node.values)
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
        held = self.secrets(base) if not isinstance(base, ast.Name) or base.id != "environ" else {rules.ALL_VARS}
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
            if last in _KEEPS:
                return self.secrets(base) | self._all(args)
            return set()
        if last == "open" and node.args and self.names_env_file(node.args[0]):
            mode = self.literal(node.args[1]) if len(node.args) > 1 else ""
            return set() if set(mode) & set("wax") else {rules.ENV_FILE}
        return self._all(args) if last in _KEEPS else set()

    # ---- names

    def _bind(self, target, value) -> None:
        if not isinstance(target, ast.Name):
            return
        self.holds[target.id] = self.secrets(value)
        self.known.clear()
        self.text[target.id] = self.literal(value)
        if not self.text[target.id] and self.names_env_file(value) and not self.holds[target.id]:
            self.text[target.id] = ".env"             # a Path object: what matters is which file it is

    def visit_Assign(self, node):
        self.generic_visit(node)
        for t in node.targets:
            self._bind(t, node.value)

    def visit_AnnAssign(self, node):
        self.generic_visit(node)
        if node.value is not None:
            self._bind(node.target, node.value)

    def visit_With(self, node):
        for item in node.items:
            self.visit(item.context_expr)
            if item.optional_vars is not None:
                self._bind(item.optional_vars, item.context_expr)
        for n in node.body:
            self.visit(n)

    visit_AsyncWith = visit_With

    def visit_For(self, node):
        self.visit(node.iter)
        # each line of a .env file, printed as it is, is the file printed
        if isinstance(node.target, ast.Name):
            held = self.secrets(node.iter)
            self.holds[node.target.id] = held & {rules.ENV_FILE}
            self.known.clear()
        for n in [*node.body, *node.orelse]:
            self.visit(n)

    # ---- where values go

    def visit_Call(self, node):
        self.walk.tick()
        self.generic_visit(node)
        f = _dotted(node.func)
        last = f.rsplit(".", 1)[-1]
        args = [*node.args, *(k.value for k in node.keywords)]
        if f in _PRINTS or f in ("sys.stdout.write", "sys.stderr.write", "pprint.pprint") or (
                last in _LOGS and re.match(r"(?:logging|logger|log|console)\.", f)):
            self._printed([a for a in node.args], node.lineno)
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
                self.walk.check_send(sorted(self._all(args)), hosts, self.where, node.lineno)

    def _printed(self, args, line) -> None:
        for name in sorted(self._all(args)):
            if name == rules.ENV_FILE:
                rules.refuse_print("a whole .env file, keys included", self.where, line)
            elif name == rules.ALL_VARS:
                if self.walk.env_holds_key():
                    rules.refuse_print("every environment variable, and there is a key among them", self.where, line)
            else:
                rules.refuse_print(f"the key in {name}", self.where, line)

    def _run(self, node) -> None:
        """subprocess.run([...]) / os.system("..."): the command it starts."""
        first = node.args[0]
        if isinstance(first, (ast.List, ast.Tuple)) and first.elts:
            words = [self.literal(e) for e in first.elts]
            prog = words[0].rsplit("/", 1)[-1].lower()
            if prog in rules.SENDERS:
                fake = [hookcmd._Word(0, 0, w, w, False) for w in words]
                hosts = rules.targets(fake, rules.Vars())
                self.walk.check_send(sorted(self._all(first.elts)), hosts, self.where, node.lineno)
                return
            if _dotted(first.elts[0]) == "sys.executable":
                words[0] = "python"
            if all(words) and len(words) < 40:
                import shlex
                self.walk.shell(" ".join(shlex.quote(w) for w in words), self.cwd, self.where, self.depth + 1)
        else:
            text = self.literal(first)
            if text and len(text) < 20_000:
                self.walk.shell(text, self.cwd, self.where, self.depth + 1)


def python(walk, text: str, where: str, cwd, depth: int) -> None:
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            tree = ast.parse(text)
    except (SyntaxError, ValueError, MemoryError, RecursionError):
        return
    _Python(walk, where, cwd, depth).visit(tree)


# ------------------------------------------------------------ JavaScript

_JS_KEY_RE = _rx(r"(?:process\.env|import\.meta\.env|Bun\.env)(?:\.(\w+)|\[\s*['\"](\w+)['\"]\s*\])|"
                        r"Deno\.env\.get\(\s*['\"](\w+)['\"]")
_JS_ALL_RE = _rx(r"(?:process\.env|Deno\.env\.toObject\(\s*\)|Bun\.env)(?![\w.\[?])")
_JS_READ_RE = _rx(r"\b(?:readFileSync|readFile|readTextFileSync|readTextFile|Bun\.file)\s*\(([^()]{0,300}"
                         r"(?:\([^()]{0,200}\)[^()]{0,200})?)\)")
_JS_SET_RE = _rx(r"(?:^|[;{\n])[ \t]*(?:export[ \t]+)?(?:const|let|var)[ \t]+(\w+)[^=\n;]{0,80}=(?!=)[ \t]*")
_JS_PRINT_RE = _rx(r"\bconsole\.(?:log|error|info|warn|debug|dir)\s*\(|\bprocess\.std(?:out|err)\.write\s*\(")
_JS_SEND_RE = _rx(r"(?<![\w$])(?:fetch|axios|got|ky|superagent|needle|undici|request|https?)"
                         r"(?:\.(?:get|post|put|patch|delete|request|fetch))?\s*\(")
_JS_RUN_RE = _rx(r"\b(?:execSync|exec)\s*\(\s*(['\"`])((?:(?!\1)[^\\\n]|\\.){1,2000})\1")
_JS_COMMENT_RE = _rx(r"(?m)^[ \t]*(?://|\*|/\*).*$")
# a variable that is only looked at: `!!x`, `x ? "set" : "missing"`, `x.length`, `x.slice(0, 4)`; and plain strings
_JS_LOOKED = r"\s*(?:\?(?![.?])|(?:\?)?\.(?:length|slice|substring|substr|startsWith)\b|[=!]==?|&&)"
_JS_LOOKED_RE = _rx(_JS_LOOKED)
_JS_LOOK_RE = _rx(r"!!?\s*\(?\s*[\w.]+|\b[\w.]+" + _JS_LOOKED + r"|typeof\s+[\w.]+|'[^'\n]*'|\"[^\"\n]*\"")


# calls that hand a value on whole, perhaps in another spelling; any other call gives something else back
_JS_KEEPS_RE = _rx(r"\b(?:JSON\.stringify|Buffer\.from|btoa|String|encodeURIComponent|Deno\.env\.\w+(?:\.\w+)?)\s*\(|"
                          r"\.(?:toString|trim)\s*\(")
_JS_CALL_RE = _rx(r"[\w\])]\s*\(|=>|\bfunction\b|`[^`$]*\Z")


def _js_other_call(part: str) -> bool:
    """Does this expression call something that does not simply hand its input on?"""
    part = re.sub(r"\brequire\s*\(\s*['\"][^'\"]*['\"]\s*\)\.?", " ", part)
    return bool(_JS_CALL_RE.search(_JS_KEEPS_RE.sub(" ", _JS_READ_RE.sub(" ", part))))


def _js_items(args: str) -> list:
    """The arguments of a call, split at the commas outside brackets and quotes."""
    out, depth, quote, start, i = [], 0, "", 0, 0
    while i < len(args):
        c = args[i]
        if quote:
            if c == "\\":
                i += 1
            elif c == quote:
                quote = ""
        elif c in "'\"`":
            quote = c
        elif c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        elif c == "," and depth == 0:
            out.append(args[start:i])
            start = i + 1
        i += 1
    return [*out, args[start:]]


def _in_string(text: str, pos: int) -> bool:
    """Is this place inside a quoted string of its line (code that is only text here)?"""
    before = re.sub(r"\\.", "", text[text.rfind("\n", 0, pos) + 1:pos])
    before = re.sub(r"'[^']*'|\"[^\"]*\"|`[^`]*`", "", before)
    return any(q in before for q in "'\"")


def _js_args(text: str, start: int, limit: int = 6000) -> str:
    """The text between the bracket that ends at `start` and its partner."""
    depth, i, end = 1, start, min(len(text), start + limit)
    quote = ""
    while i < end:
        c = text[i]
        if quote:
            if c == "\\":
                i += 1
            elif c == quote:
                quote = ""
        elif c in "'\"`":
            quote = c
        elif c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
            if depth == 0:
                return text[start:i]
        i += 1
    return text[start:end]


def _js_value(text: str, start: int) -> str:
    """The right side of an assignment: up to a `;` or a line end outside brackets."""
    depth, i, end = 0, start, min(len(text), start + 4000)
    quote = ""
    while i < end:
        c = text[i]
        if quote:
            if c == "\\":
                i += 1
            elif c == quote:
                quote = ""
        elif c in "'\"`":
            quote = c
        elif c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        elif c in ";\n" and depth <= 0:
            break
        i += 1
    return text[start:i]


def javascript(walk, text: str, where: str, cwd, depth: int) -> None:
    text = _JS_COMMENT_RE.sub("", text)
    holds: dict = {}
    literal: dict = {}

    def carried(part: str) -> set:
        """The secrets a piece of code mentions whole (not `!!key`, `key.length`, `key ? a : b`)."""
        out = set()
        for m in _JS_READ_RE.finditer(part):
            if walk.env_file_in(m.group(1)) or any(walk.env_file_in(literal.get(w, "")) for w in re.findall(r"\w+", m.group(1))):
                out.add(rules.ENV_FILE)
        for m in _JS_KEY_RE.finditer(part):
            name = m.group(1) or m.group(2) or m.group(3)
            if rules.key_named(name) and not _JS_LOOKED_RE.match(part, m.end()) and not part[:m.start()].rstrip().endswith("!"):
                out.add(name)
        bare = _JS_LOOK_RE.sub(" ", part)
        if _JS_ALL_RE.search(bare):
            out.add(rules.ALL_VARS)
        for var, held in holds.items():
            if held and re.search(r"(?<![\w$.'\"-])" + re.escape(var) + r"(?![\w$]|\s*:|\.\w|\?\.|\[)", bare):
                out |= held
        return out

    for n, m in enumerate(_JS_SET_RE.finditer(text)):
        if n > 2000:
            return
        walk.tick()
        value = _js_value(text, m.end())
        q = re.fullmatch(r"\s*(['\"`])([^'\"`$]*)\1\s*(?:as const)?\s*", value)
        literal[m.group(1)] = q.group(2) if q else ""
        # the answer of a call is not the key that went into it; one value taken out of a
        # file (`parse(text).PORT`) is not the file
        held = set() if _js_other_call(value) else carried(value)
        holds[m.group(1)] = held

    for m in _JS_PRINT_RE.finditer(text):
        walk.tick()
        if _in_string(text, m.start()):
            continue
        shown: set = set()
        for item in _js_items(_js_args(text, m.end())):
            if not _js_other_call(item):
                shown |= carried(item)
        for name in sorted(shown):
            line = _line(text, m.start())
            if name == rules.ENV_FILE:
                rules.refuse_print("a whole .env file, keys included", where, line)
            elif name == rules.ALL_VARS:
                if walk.env_holds_key():
                    rules.refuse_print("every environment variable, and there is a key among them", where, line)
            else:
                rules.refuse_print(f"the key in {name}", where, line)

    for m in _JS_SEND_RE.finditer(text):
        walk.tick()
        if _in_string(text, m.start()):
            continue
        args = _js_args(text, m.end())
        first = re.match(r"\s*(?:(['\"`])([^'\"`]*)|(\w+))", args)
        if not first:
            continue
        host = keyhosts.host_of(first.group(2) or literal.get(first.group(3) or "", "") or "")
        if host:
            walk.check_send(sorted(carried(args)), [host], where, _line(text, m.start()))

    for m in _JS_RUN_RE.finditer(text):
        walk.shell(m.group(2), cwd, where, depth + 1)


def _line(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1
