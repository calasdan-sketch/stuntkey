"""scriptguard's reading of Python and JavaScript files (see scriptguard.py).

Python is read as a syntax tree, one step of data flow at a time: which names
hold a key (`os.environ["X_TOKEN"]`), a whole .env file or the whole environment,
and whether one of them is printed or handed to a network call whose address is
written in the file. Taking ONE value out of a file (`line.split("=")`,
`cfg["PORT"]`) ends the trail: that is how ordinary programs load their settings.
JavaScript has no parser in the standard library, so it is read by pattern, with
the same rules.

Names belong to the function they are bound in: a parameter, a loop variable or a
second assignment called `key` is not the key of another function. Where the
program goes one of several ways (`if`, `try`), a name may hold what it held on any
of them, and an address that is not the same on all of them is not known.

Not followed: a value passed through a function's parameters, another module.
"""
from __future__ import annotations

import ast
import bisect
import re
import warnings

from . import keyhosts, scriptrules as rules
from .hooksec import lazy_re as _rx

_PRINTS = frozenset({"print", "pprint", "pp"})
_LOGS = frozenset({"debug", "info", "warning", "error", "critical", "log", "exception"})
_SEND_METHODS = frozenset({"get", "post", "put", "patch", "delete", "request", "urlopen", "Request", "stream",
                           "head", "options", "fetch", "send"})
_SOCKET_SENDS = frozenset({"send", "sendall", "sendto"})
_CONNECTIONS = frozenset({"HTTPSConnection", "HTTPConnection"})
# objects that make requests, and what they were made with goes along with each one
_CLIENTS = frozenset({"Client", "AsyncClient", "Session", "ClientSession"})
_CLIENT_PARTS = frozenset({"headers", "auth", "cookies", "params"})
_RUNS = frozenset({"run", "call", "check_call", "check_output", "Popen", "system", "popen", "getoutput"})
_READS = frozenset({"read", "read_text", "read_bytes", "readlines"})
# what leaves a value whole (perhaps in another spelling): of the thing before the dot, and of what is handed in
_KEEP_ITSELF = frozenset({"strip", "rstrip", "lstrip", "encode", "decode", "hex", "splitlines", "read", "read_text",
                          "read_bytes", "readlines", "upper", "lower", "copy", "format"})
_KEEP_INPUT = frozenset({"b64encode", "urlsafe_b64encode", "hexlify", "quote", "quote_plus", "dumps", "str", "bytes",
                         "repr", "dict", "list", "tuple", "set", "sorted", "join", "format", "urlencode", "compress",
                         "deepcopy", "copy"})
# of a dictionary these give the names only
_ONLY_NAMES = frozenset({"list", "join", "tuple", "set", "sorted"})
_PUTS = frozenset({"append", "add", "extend", "insert", "setdefault", "update", "add_header", "add_unredirected_header"})
_LEAVES = (ast.Return, ast.Raise, ast.Continue, ast.Break)
# a name in a dictionary that a key is kept under
_KEY_ENTRY_RE = _rx(r"auth|token|key|secret|passw|credential", re.I)
_CUT = "\0"                    # at the end of a literal text: the program adds something here


def _dotted(node) -> str:
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    parts.append(node.id if isinstance(node, ast.Name) else "")
    return ".".join(reversed(parts))


def _place(node) -> str:
    """The name a value is kept under: `x` for x, x.y and x["y"]; `self.x` for what a method keeps."""
    parts = []
    while isinstance(node, (ast.Attribute, ast.Subscript)):
        if isinstance(node, ast.Attribute):
            parts.append(node.attr)
        node = node.value
    if not isinstance(node, ast.Name):
        return ""
    return f"{node.id}.{parts[-1]}" if node.id in ("self", "cls") and parts else node.id


def _fixed(node) -> str:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else ""


# load_dotenv(), require("dotenv"), a .env file opened by name
_LOADS_ENV_RE = _rx(r"\bdotenv|['\"/]\.env\b")


class _State:
    """What the names of a program stand for at one point of it."""
    __slots__ = ("text", "holds", "entries", "client", "host", "given")

    def __init__(self):
        self.text: dict = {}           # name -> literal string (ends in _CUT when more is added to it)
        self.holds: dict = {}          # name -> set of secret names
        self.entries: dict = {}        # name of a dictionary -> {entry: its secrets}, or None: not known
        self.client: dict = {}         # name of a session or client -> what goes along with its requests
        self.host: dict = {}           # name of a socket or connection -> its server
        self.given: dict = {}          # name of a dictionary -> the entries the program put its own value in

    def copy(self) -> "_State":
        new = _State()
        for part in self.__slots__:
            setattr(new, part, dict(getattr(self, part)))
        return new

    def forget(self, name: str) -> None:
        self.holds[name] = set()
        if name in self.client:                # what was set on the headers of an earlier `s`
            for slot in [n for n in self.entries if n.startswith(name + ".")]:
                del self.entries[slot]
        for part in (self.text, self.entries, self.client, self.host, self.given):
            part.pop(name, None)

    @staticmethod
    def joined(states: list) -> "_State":
        """After a place where the program went one of several ways (see scriptrules.merged)."""
        new = _State()
        new.text, new.holds = rules.merged([(s.text, s.holds) for s in states], lambda _n: set())
        for s in states:
            for name, held in s.client.items():
                new.client[name] = new.client.get(name, set()) | held
        for part in ("entries", "host"):
            for name in {n for s in states for n in getattr(s, part)}:
                said = [getattr(s, part).get(name) for s in states if name in s.holds]
                if all(x == said[0] for x in said[1:]):
                    getattr(new, part)[name] = said[0]
                elif part == "entries":
                    new.entries[name] = None
        for name in {n for s in states for n in s.given}:
            new.given[name] = frozenset.intersection(*(s.given.get(name, frozenset()) for s in states))
        return new


class _Python(ast.NodeVisitor):
    def __init__(self, walk, where, cwd, depth):
        self.walk, self.where, self.cwd, self.depth = walk, where, cwd, depth
        self.now = _State()
        self.own: set = set()          # variables of the environment that the program sets itself
        self.loads_env = False
        self.known: dict = {}          # what secrets() found in a part of the tree, until a name changes
        self.masked: set = set()       # inside a loop: the names it masked entry by entry (`safe[k] = "***"`)
        self.names_of: dict = {}       # inside a loop over the environment's names: its variable -> what each stands in

    # ---- what an expression is

    def start(self, node) -> str:
        """The text an expression starts with, as far as it is written out; _CUT where it stops being so."""
        if isinstance(node, ast.Constant):
            return node.value if isinstance(node.value, str) else _CUT
        if isinstance(node, (ast.Name, ast.Attribute)):
            return self.now.text.get(_place(node) if isinstance(node, ast.Name) or
                                     _dotted(node).count(".") == 1 else "", _CUT) or _CUT
        if isinstance(node, ast.JoinedStr):
            out: list = []
            size = 0
            for part in node.values:
                bit = self.start(part.value if isinstance(part, ast.FormattedValue) else part)
                out.append(bit)
                size += len(bit)
                if bit.endswith(_CUT) or size > rules.TEXT_MAX:
                    break
            return "".join(out)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            left = self.start(node.left)
            return left if left.endswith(_CUT) or len(left) > rules.TEXT_MAX else left + self.start(node.right)
        if isinstance(node, ast.Call) and node.args and _dotted(node.func).rsplit(".", 1)[-1] == "Request":
            return self.start(node.args[0])              # urllib's Request(url): the address it was made with
        return _CUT

    def literal(self, node) -> str:
        return self.start(node).partition(_CUT)[0]

    def server(self, node) -> str | None:
        """The server an address names, or None when the text does not say all of it."""
        text, cut, _more = self.start(node).partition(_CUT)
        if "://" not in text or (cut and not re.search(r"://[^/?#]*[/?#]", text)):
            return None
        return keyhosts.host_of(text)

    def names_env_file(self, node) -> bool:
        """`".env"`, `Path(".env")`, `ROOT / ".env"`, `os.path.join(ROOT, ".env")`, or a variable of those."""
        if isinstance(node, (ast.Constant, ast.Name, ast.JoinedStr, ast.Attribute)):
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
            if node.id == "environ" and node.id not in self.now.holds:
                return {rules.ALL_VARS}                  # from os import environ
            return self.now.holds.get(node.id, set())
        if isinstance(node, ast.Attribute):
            name = _dotted(node)
            return {rules.ALL_VARS} if name in ("os.environ", "os.environb") else \
                self.now.holds.get(name, set()) if name.startswith(("self.", "cls.")) else set()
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
            if isinstance(node.op, ast.BitOr):
                entries = self.entries(node)
                if entries is not None:                  # two dictionaries: the right one's entries count
                    return {x for held in entries.values() for x in held}
            return self.secrets(node.left) | self.secrets(node.right)
        if isinstance(node, ast.BoolOp):                 # `a or b` is one of them, `a and b` is b
            return rules.either([self.secrets(v) for v in node.values]) if isinstance(node.op, ast.Or) else \
                self.secrets(node.values[-1])
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
            return self._made_of(node)
        if isinstance(node, ast.IfExp):
            out = rules.either([self.secrets(node.body), self.secrets(node.orelse)])
            # `"***" if "KEY" in name else value`: not all of them any more
            masked = isinstance(node.body, ast.Constant) or isinstance(node.orelse, ast.Constant)
            return out - {rules.ALL_VARS, rules.ENV_FILE} if masked else out
        if isinstance(node, ast.Dict):
            entries = self.entries(node)
            return self._all([k for k in node.keys if k is not None]) | (
                self._all(node.values) if entries is None else {x for held in entries.values() for x in held})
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

    def _made_of(self, node) -> set:
        """What a comprehension is made of when it goes over every value of the environment, or
        every line of a keys file, and keeps each one. Behind an `if` it is only some of them."""
        before, known = self.now, self.known
        self.now, self.known = before.copy(), {}
        try:
            for g in node.generators:
                held = self.secrets(g.iter) & {rules.ALL_VARS, rules.ENV_FILE}
                for n in ast.walk(g.target):
                    if isinstance(n, ast.Name):
                        self.now.forget(n.id)
                value = self._each(g.target, g.iter, held)
                if value is not None and not g.ifs:
                    self.now.holds[value.id] = held
            return self._all([node.key, node.value] if isinstance(node, ast.DictComp) else [node.elt])
        finally:
            self.now, self.known = before, known

    def _each(self, target, iterable, held: set):
        """The name that holds each value of what a loop goes over: the second of a pair of name
        and value, or the one name of a loop over lines or values. None: it holds the names only,
        or nothing of it."""
        if not held:
            return None
        if isinstance(target, ast.Name):
            return None if self.is_dictionary(iterable) else target
        if isinstance(target, ast.Tuple) and len(target.elts) == 2 and self._pairs(iterable) and \
                isinstance(target.elts[1], ast.Name):
            return target.elts[1]
        return None

    def entries(self, node, depth: int = 0) -> dict | None:
        """{entry: its secrets} of a dictionary that is written out (or copied from one that is), else None."""
        if depth > 20:
            return None
        if isinstance(node, (ast.Name, ast.Attribute)):
            return self.now.entries.get(_place(node))
        if isinstance(node, ast.Dict):
            out: dict = {}
            for key, value in zip(node.keys, node.values):
                if key is None:                          # {**cfg, "token": "***"}
                    more = self.entries(value, depth + 1)
                    if more is None:
                        return None
                    out.update(more)
                elif isinstance(key, ast.Constant):
                    out[key.value] = self.secrets(value)
                else:
                    return None
            return out
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):       # cfg | {"token": "***"}
            left, right = self.entries(node.left, depth + 1), self.entries(node.right, depth + 1)
            return None if left is None or right is None else {**left, **right}
        if isinstance(node, ast.Call):
            last = _dotted(node.func).rsplit(".", 1)[-1]
            if last == "copy" and isinstance(node.func, ast.Attribute) and not node.args:
                return self.entries(node.func.value, depth + 1)
            if last in ("dict", "copy", "deepcopy") and len(node.args) < 2 and all(k.arg for k in node.keywords):
                base = self.entries(node.args[0], depth + 1) if node.args else {}
                return None if base is None else {**base, **{k.arg: self.secrets(k.value) for k in node.keywords}}
        return None

    def _own_values(self, node, depth: int = 0) -> frozenset:
        """The entries of a dictionary, as far as it is written out, that hold a value of the
        program's own and not what the environment has under that name."""
        if depth > 20:
            return frozenset()
        if isinstance(node, (ast.Name, ast.Attribute)):
            return self.now.given.get(_place(node), frozenset())
        out: set = set()
        if isinstance(node, ast.Dict):
            for key, value in zip(node.keys, node.values):
                if key is None:
                    out |= self._own_values(value, depth + 1)
                elif _fixed(key):
                    (out.discard if self.secrets(value) else out.add)(_fixed(key))
        elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
            out = self._own_values(node.left, depth + 1) | self._own_values(node.right, depth + 1)
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Attribute) and node.func.attr == "copy" and not node.args:
                return self._own_values(node.func.value, depth + 1)
            if node.args:
                out |= self._own_values(node.args[0], depth + 1)
            out |= {k.arg for k in node.keywords if k.arg and not self.secrets(k.value)}
        return frozenset(out)

    def is_dictionary(self, node) -> bool:
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
            return self.is_dictionary(node.left) and self.is_dictionary(node.right)
        if isinstance(node, ast.Call):
            return _dotted(node.func).rsplit(".", 1)[-1] in ("dict", "dotenv_values") or (
                isinstance(node.func, ast.Attribute) and node.func.attr == "copy" and self.is_dictionary(node.func.value))
        return isinstance(node, ast.Dict) or _dotted(node) in ("os.environ", "os.environb", "environ") or (
            isinstance(node, (ast.Name, ast.Attribute)) and _place(node) in self.now.entries)

    def _named(self, name: str) -> set:
        """The key in this variable of the environment, unless the program put its own value there."""
        return {name} if rules.key_named(name) and name not in self.own and self.walk.gets(name) else set()

    def _one(self, base, key) -> set:
        """One value out of something: the environment's `X_TOKEN`, a loaded file's `X_TOKEN`, cfg["token"]."""
        name = _fixed(key)
        entries = self.entries(base) if name else None
        if entries is not None:
            return entries.get(name, set())
        if isinstance(key, ast.Name) and key.id in self.names_of:
            return self.secrets(base) & self.names_of[key.id]      # each name in turn: every value
        return self._named(name) if name and self.secrets(base) & {rules.ALL_VARS, rules.ENV_FILE} else set()

    def _call_value(self, node) -> set:
        f = _dotted(node.func)
        last = f.rsplit(".", 1)[-1]
        args = [*node.args, *(k.value for k in node.keywords)]
        if last == "getenv" and node.args:
            if isinstance(node.args[0], ast.Name) and node.args[0].id in self.names_of:
                return self.names_of[node.args[0].id] & {rules.ALL_VARS}
            return self._named(self.literal(node.args[0]))
        if last == "dotenv_values":
            return {rules.ENV_FILE} if not node.args or self.names_env_file(node.args[0]) else set()
        if last == "open" and node.args and not isinstance(node.func, ast.Attribute) and self.names_env_file(node.args[0]):
            mode = next((self.literal(k.value) for k in node.keywords if k.arg == "mode"),
                        self.literal(node.args[1]) if len(node.args) > 1 else "")
            return set() if set(mode) & set("wax") else {rules.ENV_FILE}
        out: set = set()
        if isinstance(node.func, ast.Attribute):
            base = node.func.value
            if last in ("get", "pop") and node.args and (self.secrets(base) or self.is_dictionary(base)):
                return self._one(base, node.args[0])
            if last in _READS and (self.names_env_file(base) or
                                   (isinstance(base, ast.Call) and _dotted(base.func).endswith("open")
                                    and base.args and self.names_env_file(base.args[0]))):
                return {rules.ENV_FILE}
            if last in ("items", "values"):
                return set() if self.entries(base) is None and not self.secrets(base) & {rules.ALL_VARS, rules.ENV_FILE} \
                    else self.secrets(base)
            if last in _KEEP_ITSELF:
                out |= self.secrets(base)
        if last in _KEEP_INPUT:
            for a in args:
                # list(cfg) and ", ".join(os.environ) are the names in it
                if not (last in _ONLY_NAMES and self.is_dictionary(a)):
                    out |= self.secrets(a)
        return out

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
        if isinstance(target, ast.Subscript) and _dotted(target.value) in ("os.environ", "environ"):
            if isinstance(value, ast.Constant):
                self.own.add(_fixed(target.slice))       # os.environ["X"] = "test"
                self.known.clear()
            return
        name = _place(target)
        if isinstance(target, ast.Subscript):            # data["t"] = key; s.headers["a"] = key
            if name and value is not None:
                entry = _fixed(target.slice)
                if not entry and isinstance(value, ast.Constant) and isinstance(value.value, str) and \
                        _dotted(target.value) == name and not isinstance(target.slice, ast.Constant):
                    # safe[k] = "***" under a name that is worked out: the loop that masks a copy
                    self._take_out(target.value, target.slice)
                else:
                    self._put(target.value, entry, self.secrets(value))
            return
        if isinstance(target, ast.Attribute) and name != _dotted(target):
            if name and value is not None:               # s.headers = {...}
                if name in self.now.client and target.attr in _CLIENT_PARTS and _dotted(target).count(".") == 1:
                    self._set_part(name, _dotted(target), value)
                else:
                    self._put(target, "", self.secrets(value))
            return
        if not name:
            return
        made = _State()
        if value is not None:
            made.holds[name] = self.secrets(value)
            text = self.start(value)
            if text == _CUT and not made.holds[name] and self.names_env_file(value):
                text = ".env"                            # a Path object: what matters is which file it is
            made.text[name] = text
            if self.is_dictionary(value):
                made.entries[name] = self.entries(value)
                made.given[name] = self._own_values(value)
            if self.host(value):
                made.host[name] = self.host(value)
            client = self.client(value)
            if client is not None:
                made.client[name] = client
        self.now.forget(name)
        for part in _State.__slots__:
            getattr(self.now, part).update(getattr(made, part))
        self.known.clear()

    def _put(self, target, entry: str, held: set) -> None:
        """Something is put INTO a value: the name it is kept under holds it too."""
        name = _place(target)
        if not name:
            return
        self.walk.tick()                                 # a dictionary's entries are copied for each one put in
        if entry and _dotted(target) == name:
            was = self.now.given.get(name, frozenset())
            self.now.given[name] = was - {entry} if held else was | {entry}
        parts = _dotted(target).split(".")
        if name in self.now.client and set(parts[1:]) & _CLIENT_PARTS:
            before = self.now.client[name]
            if entry:                                    # the same header set again: what it held before is gone
                slot = _dotted(target)
                known = self.now.entries.get(slot) or {}
                before = before - known.get(entry, set())
                self.now.entries[slot] = {**known, entry: held}
                self.now.holds.setdefault(slot, set())
            self.now.client[name] = before | held if held or not self._replaces(entry) else set()
        elif self.now.entries.get(name) is not None and entry and _dotted(target) == name:
            self.now.entries[name] = {**self.now.entries[name], entry: held}
            self.now.holds[name] = {x for h in self.now.entries[name].values() for x in h}
        else:
            before = self.now.holds.get(name, set())
            self.now.holds[name] = before | held if held or not self._replaces(entry) else set()
            if held and name in self.now.entries:
                self.now.entries[name] = None
        self.known.clear()

    def _set_part(self, name: str, slot: str, value) -> None:
        """s.headers = {...}: what was put into the old headers one by one is gone. What the
        session was made with is not known to have been there, so it stays."""
        known = self.now.entries.get(slot) or {}
        was = {x for held in known.values() for x in held}
        self.now.client[name] = (self.now.client[name] - was) | self.secrets(value)
        self.now.entries[slot] = self.entries(value) or {}
        self.now.holds.setdefault(slot, set())
        self.known.clear()

    @staticmethod
    def _replaces(entry: str) -> bool:
        """`safe["token"] = "***"`: the entry a key would be under is something else now."""
        return bool(entry and _KEY_ENTRY_RE.search(entry))

    def _take_out(self, target, key) -> None:
        """del cfg["token"], cfg.pop("token"), s.headers.clear()"""
        name, entry = _place(target), _fixed(key) if key is not None else "key"
        if name and entry and key is not None and _dotted(target) == name:
            self.now.given[name] = self.now.given.get(name, frozenset()) | {entry}
        if name and _dotted(target) == name and (key is None or (not entry and not isinstance(key, ast.Constant))):
            # cfg.clear(): nothing is in it any more. `del cfg[k]`, `cfg.pop(k)` with a name that is
            # worked out: which entry goes is not known, and taking entries out is how a copy is made safe.
            self.now.holds[name] = set()
            if self.now.entries.get(name) is not None:
                self.now.entries[name] = {} if key is None else {k: set() for k in self.now.entries[name]}
            if key is not None:
                self.masked.add(name)                    # for the loop this stands in (see visit_For)
            self.known.clear()
        elif self.now.entries.get(name) is not None and _dotted(target) == name and key is not None:
            self.now.entries[name] = {k: h for k, h in self.now.entries[name].items() if k != entry}
            self.now.holds[name] = {x for h in self.now.entries[name].values() for x in h}
            self.known.clear()
        elif name:
            self._put(target, entry, set())

    def host(self, node) -> str:
        """The server a socket or connection is joined to."""
        if isinstance(node, (ast.Name, ast.Attribute)):
            return self.now.host.get(_place(node), "")
        if not isinstance(node, ast.Call) or not node.args:
            return ""
        last, first = _dotted(node.func).rsplit(".", 1)[-1], node.args[0]
        if last == "wrap_socket":
            return self.host(first)
        if last == "create_connection" and isinstance(first, ast.Tuple) and first.elts:
            first = first.elts[0]
        elif last not in _CONNECTIONS:
            return ""
        text = self.start(first)
        return "" if _CUT in text else text.split(":")[0].lower()

    def client(self, node) -> set | None:
        """What goes along with every request of a session or client, or None when it is none."""
        if isinstance(node, (ast.Name, ast.Attribute)):
            return self.now.client.get(_place(node))
        if isinstance(node, ast.Call) and _dotted(node.func).rsplit(".", 1)[-1] in _CLIENTS:
            return self._all([k.value for k in node.keywords if k.arg in _CLIENT_PARTS])
        return None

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
        held, name = self.secrets(node.value), _place(node.target)
        text = self.now.text.get(name, _CUT)
        more = self.entries(node.value) if isinstance(node.op, ast.BitOr) else None
        if more is not None and self.now.entries.get(name) is not None and _dotted(node.target) == name:
            for entry, part in more.items():             # cfg |= {"token": "***"}: entries by name
                self._put(node.target, str(entry), part)
            return
        self._put(node.target, "", held)
        if isinstance(node.target, ast.Name):
            self.now.holds.setdefault(name, set())
            self.now.text[name] = text if text.endswith(_CUT) else (text + self.start(node.value))[:rules.TEXT_MAX]

    def visit_Delete(self, node):
        for t in node.targets:
            if isinstance(t, ast.Subscript):
                self._take_out(t.value, t.slice)
            else:
                self._bind(t, None)

    def visit_With(self, node):
        kept = 0
        for item in node.items:
            call = item.context_expr
            self.visit(call)
            if item.optional_vars is not None:
                self._bind(item.optional_vars, call)
            # with redirect_stdout(buffer): what is printed in here goes there, not to the screen
            kept += isinstance(call, ast.Call) and bool(call.args) and \
                _dotted(call.func).rsplit(".", 1)[-1] == "redirect_stdout" and \
                _dotted(call.args[0]) not in ("sys.stdout", "sys.stderr")
        self.walk.silent += kept
        try:
            self._body(node.body)
        finally:
            self.walk.silent -= kept

    visit_AsyncWith = visit_With

    # ---- the ways a program can go

    def _body(self, nodes) -> None:
        for n in nodes:
            self.visit(n)

    def _ways(self, bodies: list, also_before: bool, empty: str = "") -> None:
        """Each of these may be what happens; a way that ends in `return` is not seen after it.
        `empty`: a name that holds nothing on the first way (`if not token:`)."""
        before, ends = self.now, []
        for body in bodies:
            self.walk.tick()                             # each way copies what every name holds
            self.now = before.copy()
            if empty and body is bodies[0] and self.now.holds.get(empty):
                self.now.holds[empty] = set()
            self.known.clear()
            self._body(body)
            if not (body and isinstance(body[-1], _LEAVES)):
                ends.append(self.now)
        if also_before or not ends:
            ends.append(before)
        self.walk.tick()
        self.now = ends[0] if len(ends) == 1 else _State.joined(ends)
        self.known.clear()

    def visit_If(self, node):
        self.visit(node.test)
        t = node.test
        empty = isinstance(t, ast.UnaryOp) and isinstance(t.op, ast.Not) and isinstance(t.operand, ast.Name)
        self._ways([node.body, node.orelse], False, t.operand.id if empty else "")

    def visit_Module(self, node):
        """Top to bottom; then once more each function that reads a name of the module which only
        got its value further down (`def main(): ...` above the line that fills `TOKEN`)."""
        self._body(node.body)
        bound: set = set()
        again: list = []
        for n in reversed(node.body):
            self.walk.tick()
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                if bound and any(isinstance(x, ast.Name) and x.id in bound for x in ast.walk(n)):
                    again.append(n)
            else:
                bound |= {x.id for x in ast.walk(n) if isinstance(x, ast.Name) and isinstance(x.ctx, ast.Store)}
        for n in reversed(again):
            self.visit(n)

    def visit_While(self, node):
        self.visit(node.test)
        self._ways([[*node.body, *node.orelse]], True)

    def visit_Try(self, node):
        self.walk.tick()
        before = self.now.copy()
        self._body(node.body)
        # a handler may start anywhere on the way through the body
        after, self.now = self.now, _State.joined([before, self.now])
        handled = []
        for h in node.handlers:
            state, self.now = self.now, self.now.copy()
            self.known.clear()
            if h.name:
                self.now.forget(h.name)
            self._body(h.body)
            if not isinstance(h.body[-1], _LEAVES):
                handled.append(self.now)
            self.now = state
        self.now = after
        self.known.clear()
        self._body(node.orelse)
        self.now = _State.joined([self.now, *handled]) if handled else self.now
        self.known.clear()
        self._body(node.finalbody)

    visit_TryStar = visit_Try

    def visit_Match(self, node):
        self.visit(node.subject)
        self._ways([case.body for case in node.cases], True)

    def visit_For(self, node):
        self.walk.tick()
        self.visit(node.iter)
        # each line of a keys file, printed as it is, is the file printed, and each value of the
        # environment is all of it; the names in a dictionary are not, until each one is looked up
        held = self.secrets(node.iter) & {rules.ALL_VARS, rules.ENV_FILE}
        names = self._names_from(node.iter) if isinstance(node.target, ast.Name) else set()
        key = node.target.id if names else ""
        self._bind(node.target, None)
        value = self._each(node.target, node.iter, held)
        before = self.now.copy()
        if value is not None:
            self.now.holds[value.id] = held
        outer, self.masked = self.masked, set()
        hidden = self.names_of.pop(key, None)            # a loop around this one with the same variable
        if key:
            self.names_of[key] = names
        for n in [*node.body, *node.orelse]:
            # only when each one is shown: behind an `if` it is some of them
            asks = isinstance(n, ast.If)
            some = asks and value is not None and self.now.holds.get(value.id)
            each = self.names_of.pop(key, None) if asks else None
            if some:
                self.now.holds[value.id] = set()
            self.known.clear()
            self.visit(n)
            if asks and not isinstance(n.body[-1], _LEAVES):
                if some:
                    self.now.holds[value.id] = self.now.holds.get(value.id) or some
                if each:
                    self.names_of[key] = each
        self.names_of.pop(key, None)
        if hidden is not None:
            self.names_of[key] = hidden
        self.now = _State.joined([before, self.now])
        for name in self.masked:                         # masked entry by entry in the loop: after it, all of it is
            self.now.holds[name] = set()
            if self.now.entries.get(name) is not None:
                self.now.entries[name] = {k: set() for k in self.now.entries[name]}
        self.masked |= outer
        self.known.clear()

    visit_AsyncFor = visit_For

    def _names_from(self, node) -> set:
        """What a loop over NAMES goes through, when that is the environment or a loaded keys file
        (perhaps put in order first): looking each name up in it gives every value."""
        while isinstance(node, ast.Call) and node.args and _dotted(node.func) in ("sorted", "list", "tuple", "set", "reversed"):
            node = node.args[0]
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "keys":
            node = node.func.value
        return self.secrets(node) & {rules.ALL_VARS, rules.ENV_FILE} if self.is_dictionary(node) else set()

    def _pairs(self, node) -> bool:
        while isinstance(node, ast.Call) and _dotted(node.func) in ("sorted", "list", "tuple", "reversed") and node.args:
            node = node.args[0]
        return isinstance(node, ast.Call) and _dotted(node.func).endswith("items") or isinstance(node, ast.Call) and \
            isinstance(node.func, ast.Attribute) and node.func.attr == "items"

    def _inside(self, node, names) -> None:
        """What is bound in here stays in here, but for what a method keeps in `self`."""
        self.walk.tick()
        before = self.now
        self.now = before.copy()
        for name in names:
            self.now.forget(name)
        self.known.clear()
        self.generic_visit(node)
        after, self.now = self.now, before
        kept = [n for n in after.holds if n.startswith(("self.", "cls."))]
        if kept:
            mine = _State()
            for part in _State.__slots__:
                getattr(mine, part).update({n: getattr(after, part)[n] for n in kept if n in getattr(after, part)})
            self.now = _State.joined([before, mine])
        self.known.clear()

    def _own_setting(self, node) -> None:
        """A test gives the environment values of its own (monkeypatch.setenv, patch.dict, an
        update with a dictionary that is written out): from here on those names hold them."""
        f = _dotted(node.func)
        last, args = f.rsplit(".", 1)[-1], node.args
        dicts, words, names = [], [], []

        def environment(n) -> bool:
            return _dotted(n) in ("os.environ", "environ") or _fixed(n) == "os.environ"

        if last in ("setenv", "delenv") and args:
            if last == "delenv" or (len(args) > 1 and not self.secrets(args[1])):
                names.append(self.literal(args[0]))
        elif last == "setitem" and len(args) == 3 and environment(args[0]) and not self.secrets(args[2]):
            names.append(self.literal(args[1]))
        elif last == "update" and isinstance(node.func, ast.Attribute) and environment(node.func.value):
            dicts, words = args[:1], node.keywords
        elif f.endswith("patch.dict") and args and environment(args[0]):
            dicts, words = args[1:2], [k for k in node.keywords if k.arg != "clear"]
        for d in dicts:
            names += [name for name, held in (self.entries(d) or {}).items() if not held]
        names += [k.arg for k in words if k.arg and not self.secrets(k.value)]
        if any(names):
            self.own.update(n for n in names if isinstance(n, str) and n)
            self.known.clear()

    def _function(self, node):
        for d in getattr(node, "decorator_list", ()):    # @patch.dict(os.environ, {...}) holds for the body
            if isinstance(d, ast.Call):
                self._own_setting(d)
        a = node.args
        self._inside(node, [x.arg for x in [*a.posonlyargs, *a.args, *a.kwonlyargs, a.vararg, a.kwarg] if x])

    visit_FunctionDef = visit_AsyncFunctionDef = visit_Lambda = _function

    def visit_ClassDef(self, node):
        before = self.now.copy()
        self.generic_visit(node)
        self.now = before                                # another class has another `self`
        self.known.clear()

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
        base = node.func.value if isinstance(node.func, ast.Attribute) else None
        if last in ("setenv", "delenv", "setitem", "update", "dict"):
            self._own_setting(node)
        if f in _PRINTS or f in ("sys.stdout.write", "sys.stderr.write", "pprint.pprint") or (
                last in _LOGS and re.match(r"(?:logging|logger|log|console)\.", f)):
            to = next((_dotted(k.value) for k in node.keywords if k.arg in ("file", "stream")), "")
            if (not any(k.arg in ("file", "stream") for k in node.keywords) or to in ("sys.stdout", "sys.stderr")) and \
                    not any(self.literal(a).startswith("::add-mask::") for a in node.args):
                for name in sorted(self._all(node.args)):
                    self.walk.shown(name, self.where, node.lineno, self.loads_env)
        elif last in _PUTS and base is not None and args:
            entry = _fixed(node.args[0]) if last == "setdefault" and node.args else ""
            more = self.entries(node.args[0]) if last == "update" and node.args else None
            if last == "update" and (more is not None or not node.args) and all(k.arg for k in node.keywords):
                # cfg.update(token="***"): entries by name, like a dictionary written out
                more = {**(more or {}), **{k.arg: self.secrets(k.value) for k in node.keywords}}
            if more is not None:
                for entry, held in more.items():
                    self._put(base, str(entry), held)
            else:
                self._put(base, entry, self._all(args))
        elif last in ("pop", "clear") and base is not None and _place(base):
            self._take_out(base, node.args[0] if node.args else None)
        elif last in _RUNS and node.args and re.match(r"(?:subprocess|sp|os)\.\w+\Z|\w+\Z", f):
            self._run(node)
        elif last == "connect" and base is not None and _place(base) and node.args and \
                isinstance(node.args[0], ast.Tuple) and node.args[0].elts:
            text = self.start(node.args[0].elts[0])
            self.now.host[_place(base)] = "" if _CUT in text else text.lower()
            self.now.holds.setdefault(_place(base), set())
        elif base is not None and self.host(base) and (last in _SOCKET_SENDS or last in ("request", "putheader")):
            self.walk.check_send(sorted(self._all(args)), [self.host(base)], self.where, node.lineno)
        elif last in _SEND_METHODS:
            urls = [*node.args[:2], *(k.value for k in node.keywords if k.arg == "url")]
            hosts = [h for h in map(self.server, urls) if h]
            if hosts:
                held = self._all(args)
                if base is not None:                     # a session whose headers hold the key
                    held = held | (self.client(base) or set())
                self.walk.check_send(sorted(held), hosts, self.where, node.lineno)

    def _run(self, node) -> None:
        """subprocess.run([...]) / os.system("..."): the command it starts, spelled as a shell would have it."""
        import shlex
        v = rules.Vars()
        first = node.args[0]
        if isinstance(first, (ast.List, ast.Tuple)):
            if not first.elts or len(first.elts) > 60:
                return
            words = []
            for k, e in enumerate(first.elts):
                bit = "python" if k == 0 and _dotted(e) == "sys.executable" else self._command(e, v)
                words.append('"$_"' if not bit else '"' + bit.replace('"', '\\"') + '"' if "${" in bit else shlex.quote(bit))
            text = " ".join(words)
        else:
            text = self._command(first, v)
        given = next((k.value for k in node.keywords if k.arg == "input"), None)
        if text and given is not None and self.secrets(given):
            text += " <<< " + self._put_in(self.secrets(given), v)
        if not text or len(text) > 20_000:
            return
        # check_output, capture_output=True, stdout=...: the program keeps the output
        kept = _dotted(node.func).rsplit(".", 1)[-1] in ("check_output", "getoutput", "popen") or any(
            k.arg in ("stdout", "capture_output") for k in node.keywords)
        # a dictionary handed over as the program's variables: it has other values for some of them,
        # or (written out without the environment in it) only these entries
        handed = next((k.value for k in node.keywords if k.arg == "env"), None)
        given, bare = frozenset(), False
        if handed is not None and not (isinstance(handed, ast.Constant) and handed.value is None):
            given = self._own_values(handed)
            bare = self.entries(handed) is not None and not self.secrets(handed)
        given |= frozenset(self.own)                     # what the program set in its own environment goes along
        self.walk.silent += kept
        try:
            with self.walk.started_with(given, bare), self.walk.at_line(node.lineno):
                v.given, v.bare = self.walk.given, bool(self.walk.bare)
                self.walk.shell(text, self.cwd, self.where, self.depth + 1, None, v)
        finally:
            self.walk.silent -= kept

    @staticmethod
    def _put_in(held: set, v: rules.Vars) -> str:
        name = f"{rules.PUT_IN}{len(v.holds)}"
        v.holds[name] = set(held)
        return "${" + name + "}"

    def _command(self, node, v: rules.Vars) -> str:
        """The text of a command (or of one word of it), what the program puts in spelled as a
        variable; "" when nothing of it is known."""
        parts = node.values if isinstance(node, ast.JoinedStr) else [node]
        while isinstance(parts[0], ast.BinOp) and isinstance(parts[0].op, ast.Add) and len(parts) < 40:
            parts = [parts[0].left, parts[0].right, *parts[1:]]
        out: list = []
        for part in parts[:200]:
            inner = part.value if isinstance(part, ast.FormattedValue) else part
            held = self.secrets(part)
            text, cut, _more = self.start(inner).partition(_CUT)
            out.append(self._put_in(held, v) if held else text + ("${_}" if cut else ""))
        return "" if out == ["${_}"] else "".join(out)


def python(walk, text: str, where: str, cwd, depth: int) -> None:
    if depth > 5:
        return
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
_JS_ALL_RE = _rx(r"(?:process\.env|Deno\.env\.toObject\(\s*\)|Bun\.env)"
                  r"(?![\w.\[?]|(?:\s{1,9}as\s{1,9}\w+)?\s{0,9}\)[\s)]{0,9}\??[.\[])")          # (process.env as any).X
_JS_READ_RE = _rx(r"\b(?:readFileSync|readFile|readTextFileSync|readTextFile|Bun\.file)\s*\(([^()]{0,300}"
                  r"(?:\([^()]{0,200}\)[^()]{0,200})?)\)")
# where a name gets a value or a new meaning. Each looks at one place once; which name it is comes out of it
_JS_LET_RE = _rx(r"\b(?:const|let|var)[ \t]+([\w$]+)[ \t]*(?::[^=\n;]{0,80})?=(?![=>])[ \t]*")
_JS_SET_RE = _rx(r"(?<![.\w$])([A-Za-z_$][\w$]*)[ \t]*=(?![=>])[ \t]*")
_JS_PUT_RE = _rx(r"(?<![.\w$])([A-Za-z_$][\w$]*)(?:\.([\w$]+)|\[(['\"])\s*\3\])[ \t]*=(?![=>])[ \t]*")
_JS_DROP_RE = _rx(r"\bdelete[ \t]+([A-Za-z_$][\w$]*)(?:\.([\w$]+)|\[(['\"])\s*\3\])")
_JS_TAKE_RE = _rx(r"\b(?:const|let|var)\s{0,20}([{\[][^=;]{1,600}[}\]])\s{0,20}=\s{0,20}(process\.env\s{0,20}(?=[;\n]|\Z))?")
_JS_EACH_RE = _rx(r"\bfor\s{0,9}(?:await\s{0,9})?\(\s{0,9}(?:const|let|var)\s([^;()]{1,200}?)\s(?:of|in)\s")
# `<T>`, `<T extends Map<K, V>>` between a function's name and its `(`
_JS_GENERIC = r"(?:<(?:[^<>(){};]|<[^<>(){};]{0,100}>){0,200}>)"
_JS_NOT_A_NAME = r"(?!(?:if|for|while|switch|return|catch|function|with|new|typeof|await|throw|do|case|delete|void|yield)\b)"
# a method behind a `{`, `,` or `;` on the same line (`{ show(token) { ... } }`), and one with
# <generics> at the start of a line. Whether it is a method is settled by the body that must follow.
_JS_METHOD_RE = _rx(r"(?<=[{,;])[ \t]{0,99}(?:async[ \t]+)?" + _JS_NOT_A_NAME + r"[\w$]+" + _JS_GENERIC + r"?\(|"
                    r"(?m:^)[ \t]{0,99}(?:(?:async|static|public|private|protected|override)[ \t]+){0,3}"
                    + _JS_NOT_A_NAME + r"[\w$]+" + _JS_GENERIC + r"\(")
# a value goes on in the next line when that line starts like this, or this one ends like that
_JS_GOES_ON_RE = _rx(r"[ \t]*(?:\?|:|&&|\|\||\.(?![.\d])|\+(?!\+)|\*|%)")
_JS_OPEN_END_RE = _rx(r"(?:&&|\|\||\?\?|=>|[?:=*%]|(?<!\+)\+)[ \t]*\Z")
_JS_PARAMS_RE = _rx(r"\bfunction\b[ \t*]{0,9}[\w$]{0,99}[ \t]{0,9}" + _JS_GENERIC + r"?\(|\bcatch[ \t]{0,9}\(|"
                    r"(?m:^)[ \t]{0,99}(?:(?:async|static|public|private|protected|get|set)[ \t]+){0,3}"
                    r"(?!(?:if|for|while|switch|return|catch|function)\b)[\w$]+\(")
_JS_NAME_RE = _rx(r"[A-Za-z_$][\w$]*")
_JS_USE_RE = _rx(r"(?<![\w$.])([A-Za-z_$][\w$]*)(?![\w$]|\s{0,9}:(?!:)|\.\w|\?\.|\[|\s{0,9}\()")
_JS_ONLY_IF_RE = _rx(r"(?:\b(?:if|else)\b[^;{}]{0,200}|&&|\|\||\?)\s*\Z")
_JS_PRINT_RE = _rx(r"\bconsole\.(?:log|error|info|warn|debug|dir|table)\s*\(|\bprocess\.std(?:out|err)\.write\s*\(")
# `let key;`: the name is there from here on, filled or not
_JS_BARE_RE = _rx(r"\b(?:let|var)[ \t]+([\w$]+)[ \t]*(?::[^=\n;,]{0,80})?(?=;|\n|\Z)")
# headers.set("Authorization", key), params.append("token", key): put into what the name stands for
_JS_ADD_RE = _rx(r"(?<![.\w$])([A-Za-z_$][\w$]*)\.(?:set|append)\s{0,9}\(")
# config.token, opts.apiKey: one entry of an object, by a name a key is kept under
_JS_PART_RE = _rx(r"(?<![\w$.])([A-Za-z_$][\w$]*)\.([A-Za-z_$][\w$]*)(?![\w$]|\s{0,9}\()")
_JS_KEY_PART_RE = _rx(r"(?<!public)(?:token|key|secret|passw(?:or)?d|credentials?|auth(?:orization)?)\Z", re.I)
# what stands between two values of which the program takes one: `a || b`, `a ?? b`, `x ? a : b`
_JS_OR_RE = _rx(r"\s*(?:\|\||\?\?|:)\s*")
_ENV_NAME = "\0name"           # held by a loop's variable that is each NAME of the environment in turn
# what a loop goes over when it is the whole environment: its pairs, its values or its names
_JS_ENV_LIST = r"(?:Object\.(entries|values|keys)\(\s*process\.env\s*\)|process\.env)"
_JS_ENV_LIST_RE = _rx(r"\s*" + _JS_ENV_LIST + r"\s*\Z")
_JS_ENV_EACH_RE = _rx(_JS_ENV_LIST + r"\s*\.\s*(?:forEach|map|flatMap)\s*\(\s*\Z")
# the environment looked up under a name that is a variable
_JS_BY_NAME_RE = _rx(r"(?:process\.env|Bun\.env)\[\s*([A-Za-z_$][\w$]*)\s*\]")
# a test's own values for the environment: one name, or an object written out
_JS_OWN_RE = _rx(r"process\.env(?:\.(\w+)|\[\s*['\"](\w+)['\"]\s*\])\s*=\s*['\"`\d]|\bstubEnv\(\s*['\"](\w+)['\"]|"
                 r"\bdelete\s+process\.env\.(\w+)")
_JS_OWN_MANY_RE = _rx(r"(?:Object\.assign\(\s*process\.env\s*,|process\.env\s*=)\s*\{([^{}]{0,2000})\}")
_JS_SEND_RE = _rx(r"(?<![\w$])(?:fetch|axios|got|ky|superagent|needle|undici|request|https?)"
                  r"(?:\.(?:get|post|put|patch|delete|request|fetch))?\s*\(")
_JS_RUN_RE = _rx(r"\b(?:execSync|exec)\s{0,9}\(\s{0,99}(['\"`])((?:(?!\1)[^\\\n]|\\.){1,2000})\1")
# a variable that is only looked at: `!x`, `typeof x`, `x ? a : b`, `x === y`, `x && y`, `x.length`, `x[0]`
_JS_LOOKED_AFTER_RE = _rx(r"\s*(?:\?(?![.?])|(?:\?)?\.(?:length|slice|substring|substr|startsWith|includes|endsWith|at|"
                          r"charAt|indexOf|match|test|split|replace|replaceAll)\b|(?:\?\.)?\[|[=!]==?|&&|[<>])")
_JS_LOOKED_BEFORE_RE = _rx(r"(?:!|\btypeof|\bin|[=!]==?)\s*\(?\s*\Z")
_JS_MEASURED_RE = _rx(r"\)\s*\.(?:length|slice|substring|substr|startsWith)\b[^,]*\Z")
# calls that hand a value on whole, perhaps in another spelling; any other call gives something else back
# (JSON.stringify with a list of the entries to show is one of those)
_JS_KEEPS_RE = _rx(r"\bJSON\.stringify\s*\((?!\s*[\w$.]+\s*,(?!\s*(?:null\b|undefined\b|\d)))|"
                   r"\b(?:Buffer\.from|btoa|String|encodeURIComponent|Deno\.env\.\w+(?:\.\w+)?)\s*\(|"
                   # the whole environment as a list, unless it is only counted or one of them is taken
                   r"\bObject\.(?:entries|values)\s*\((?=\s*process\.env\s*\))"
                   r"(?!\s*process\.env\s*\)[\s\])]{0,9}(?:\??\.\s{0,9}length\b|(?:\?\.)?\[))|"
                   r"\.(?:toString|trim)\s*\(")
_JS_REQUIRE_RE = _rx(r"\brequire\s*\([^()]*\)\.?")
_JS_CALL_RE = _rx(r"[\w\])]\s*\(|=>|\bfunction\b")
_JS_MARK_RE = _rx(r"[/'\"`{}]")
_JS_PATTERN_RE = _rx(r"/(?![/*])(?:[^\\/\[\n]|\\.|\[(?:[^\]\\\n]|\\.){0,200}\]){1,500}/")
_JS_BEFORE_PATTERN = frozenset({"return", "typeof", "case", "in", "of", "delete", "void", "throw", "new", "else", "do"})


def _js_pattern(text: str, i: int):
    """The end of the /pattern/ that starts at `i`, or None when this `/` divides (or closes a tag)."""
    before = text[max(0, i - 200):i].rstrip()
    if before and not (before[-1] in "(,=:[!&|?{;+-*%~^" or before.endswith("=>")):
        word = re.search(r"[\w$]+\Z", before[-12:])
        if not word or word.group() not in _JS_BEFORE_PATTERN:
            return None
    m = _JS_PATTERN_RE.match(text, i)
    return m.end() if m else None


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
        mark = _JS_MARK_RE.search(text, i)
        if not mark:
            break
        i = mark.start()
        c = text[i]
        if c == "/" and text[i + 1:i + 2] in ("/", "*"):
            line = text[i + 1] == "/"
            j = text.find("\n" if line else "*/", i + 2)
            j = n if j < 0 else j if line else j + 2
            blank(plain, i, j)
            blank(code, i, j)
            i = j
        elif c == "/":
            j = _js_pattern(text, i)
            if j:
                blank(code, i + 1, j - 1)
            i = j or i + 1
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
        else:
            depth -= 1
            i += 1
            if open_templates and depth == open_templates[-1]:
                open_templates.pop()
                i = template(i)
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


class _Bound:
    """One place where a name gets a value: from `at` on, up to `end`, it holds this."""
    __slots__ = ("at", "end", "held", "text")

    def __init__(self, at, end, held=frozenset(), text=None):
        self.at, self.end, self.held, self.text = at, end, set(held), text      # text None: not known


class _Js:
    def __init__(self, walk, text, where):
        self.walk, self.where = walk, where
        self.text, self.code = _js_copies(text)
        self.bound: dict = {}                  # name -> [_Bound], in the order of the text
        # the variables of the environment that the program (a test, mostly) gives its own value
        self.own = {name for m in _JS_OWN_RE.finditer(self.text) for name in m.groups() if name}
        for m in _JS_OWN_MANY_RE.finditer(self.text):
            self.own |= set(re.findall(r"(?<![\w$.])([A-Za-z_]\w*)['\"]?\s*:\s*['\"`\d]", m.group(1)))
        # for every brace: where it is, and the end of the block that is the innermost one after it
        self.braces: list = []
        self.ends: list = []
        closing: dict = {}
        stack: list = []
        marks = [(m.start(), m.group()) for m in re.finditer(r"[{}]", self.code)]
        for at, c in marks:
            if c == "{":
                stack.append(at)
            elif stack:
                closing[stack.pop()] = at
        stack = []
        for at, c in marks:
            if c == "{":
                stack.append(closing.get(at, len(text)))
            elif stack:
                stack.pop()
            self.braces.append(at)
            self.ends.append(stack[-1] if stack else len(text))
        self.closing = closing

    def block_end(self, at: int) -> int:
        """The end of the innermost block around this place."""
        k = bisect.bisect_right(self.braces, at) - 1
        return self.ends[k] if k >= 0 else len(self.text)

    def body_brace(self, at: int) -> int:
        """The `{` that opens the body of the function whose `)` (or `=>`) ends just before `at`,
        past a return type (`): Promise<{ ok: boolean }> {`). -1: what follows is not a body."""
        code, end = self.code, min(len(self.code), at + 400)
        k = at
        while k < end and code[k] in " \t\r\n":
            k += 1
        if k >= end or code[k] not in "{:":
            return -1
        if code[k] == "{":
            return k
        k += 1
        depth, fresh = 0, True                 # fresh: a type starts here, so a `{` is an object type
        while k < end:
            c = code[k]
            if c == "=" and code[k + 1:k + 2] == ">":          # `=>` inside a function type
                k, fresh = k + 2, True
                continue
            if c in "<([":
                depth, fresh = depth + 1, True
            elif c in ">)]":
                depth, fresh = depth - 1, False
                if depth < 0:
                    return -1
            elif c == "{":
                if depth == 0 and not fresh:
                    return k
                k, fresh = self.closing.get(k, end), False
            elif c in "|&,:?":
                fresh = True
            elif c in ";=}":
                return -1
            elif c == "\n" and depth == 0 and not fresh:       # the type is complete: `{` next, or no body
                return k + 1 + len(code[k + 1:end]) - len(code[k + 1:end].lstrip()) \
                    if code[k + 1:end].lstrip()[:1] == "{" else -1
            elif not c.isspace():
                fresh = False
            k += 1
        return -1

    def body_end(self, at: int) -> int:
        """The end of the function whose body starts here (`{ ... }`, or one expression)."""
        brace = self.body_brace(at)
        if brace >= 0:
            return self.closing.get(brace, len(self.text))
        m = re.compile(r"\s{0,99}").match(self.code, at)
        return _js_end(self.code, m.end(), ",;\n", 4000)

    def value_end(self, start: int) -> int:
        """Where the value that starts here ends: at a `,` or `;` outside brackets, or at the end of
        a line that the next one does not carry on (`.replace(...)`, `? a : b`, `&& ...`)."""
        code, last = self.code, min(len(self.code), start + 4000)
        end = _js_end(code, start, ",;\n", 4000)
        while end < last and code[end] == "\n":
            if not _JS_GOES_ON_RE.match(code, end + 1) and not _JS_OPEN_END_RE.search(code[max(start, end - 12):end]):
                break
            end = _js_end(code, end + 1, ",;\n", last - end)
        return end

    def lookup(self, name: str, at: int):
        """What the name stands for at this place: the nearest binding before it whose block is
        still open. Used before it is written (inside a function): the only binding there is."""
        places = self.bound.get(name, ())
        k = bisect.bisect_right([b.at for b in places], at) if len(places) < 50 else self._after(places, at)
        for b in reversed(places[max(0, k - 200):k]):
            if b.end >= at:
                return b
        return places[0] if len(places) == 1 and places[0].at > at and places[0].end >= len(self.text) else None

    @staticmethod
    def _after(places, at: int) -> int:
        low, high = 0, len(places)
        while low < high:
            mid = (low + high) // 2
            low, high = (mid + 1, high) if places[mid].at <= at else (low, mid)
        return low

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

    def chosen(self, a: int, b: int):
        """`x || y ? "set" : "not set"`: only what stands after the `?` comes out. None: a yes or no comes out."""
        part = self.code[a:b]
        if "?" not in part and "==" not in part:
            return a
        depth, asks = 0, False
        for k, c in enumerate(part):
            if c in "([{":
                depth += 1
            elif c in ")]}":
                depth -= 1
            elif depth == 0 and c == "?" and part[k + 1:k + 2] not in ("?", ".") and part[k - 1:k] != "?":
                return a + k + 1
            elif depth == 0 and c == "=" and part[k - 1:k] in ("=", "!") and part[k - 1:k + 1] != "=>":
                asks = True
        return None if asks else a

    def carried(self, a: int, b: int) -> set:
        """The secrets a piece of code mentions whole (not `!!key`, `key.length`, `key ? a : b`)."""
        out: set = set()
        a = self.chosen(a, b)
        if a is None or _JS_MEASURED_RE.search(self.code[a:b]):
            return out
        for m in _JS_READ_RE.finditer(self.text[a:b]):
            if self.code[a + m.start()] == " ":
                continue
            if self.walk.env_file_in(m.group(1)) or any(
                    self.walk.env_file_in(self.literal(w, a + m.start())) for w in re.findall(r"\w+", m.group(1))):
                out.add(rules.ENV_FILE)
        named: list = []                       # (from, to, the keys that stand there)
        for m in _JS_KEY_RE.finditer(self.text[a:b]):
            name = m.group(1) or m.group(2) or m.group(3)
            if rules.key_named(name) and name not in self.own and self.walk.gets(name) and \
                    self.code[a + m.start()] != " " and not self.looked_at(a, a + m.start(), a + m.end(), b):
                named.append((a + m.start(), a + m.end(), {name}))
        for m in _JS_ALL_RE.finditer(self.code[a:b]):
            if not self.looked_at(a, a + m.start(), a + m.end(), b):
                out.add(rules.ALL_VARS)
        for m in _JS_BY_NAME_RE.finditer(self.code[a:b]):
            found = self.lookup(m.group(1), a + m.start())
            if found and _ENV_NAME in found.held:        # each name in turn: every value
                out.add(rules.ALL_VARS)
        for m in _JS_USE_RE.finditer(self.code[a:b]):
            found = self.lookup(m.group(1), a + m.start()) if m.group(1) in self.bound else None
            if found and found.held - {_ENV_NAME} and not self.looked_at(a, a + m.start(1), a + m.end(1), b):
                named.append((a + m.start(1), a + m.end(1), found.held))
        for m in _JS_PART_RE.finditer(self.code[a:b]):
            found = self.lookup(m.group(1), a + m.start()) if m.group(1) in self.bound else None
            if found and found.held - {_ENV_NAME} and _JS_KEY_PART_RE.search(m.group(2)) and \
                    not self.looked_at(a, a + m.start(), a + m.end(), b):
                named.append((a + m.start(), a + m.end(), found.held))
        named.sort(key=lambda x: x[0])
        chain: list = []
        for k, (_start, end, held) in enumerate(named):
            chain.append(held)
            if k + 1 == len(named) or not _JS_OR_RE.fullmatch(self.code, end, named[k + 1][0]):
                out |= rules.either(chain) if len(chain) > 1 else chain[0]       # `a || b`: one of them
                chain = []
        return out

    def literal(self, name: str, at: int) -> str:
        found = self.lookup(name, at)
        return found.text or "" if found else ""

    def _add(self, name: str, new: _Bound) -> None:
        self.bound.setdefault(name, []).append(new)

    def variables(self) -> bool:
        """What the file's variables hold, in the order of the text. False: too many to look at."""
        code, found = self.code, []
        lets: set = set()
        for m in _JS_LET_RE.finditer(code):
            lets.add(m.start(1))
            found.append((m.start(1), "let", m))
        for m in _JS_SET_RE.finditer(code):
            if m.start(1) not in lets:
                found.append((m.start(1), "set", m))
        for kind, pattern in (("put", _JS_PUT_RE), ("drop", _JS_DROP_RE), ("take", _JS_TAKE_RE), ("each", _JS_EACH_RE),
                              ("params", _JS_PARAMS_RE), ("params", _JS_METHOD_RE), ("add", _JS_ADD_RE)):
            found += [(m.start(), kind, m) for m in pattern.finditer(code)]
        found += [(m.start(1), "bare", m) for m in _JS_BARE_RE.finditer(code)]
        at = code.find("=>")
        while at >= 0:
            found.append((at, "arrow", None))
            at = code.find("=>", at + 2)
        if len(found) > 20_000:
            return False
        for at, kind, m in sorted(found, key=lambda x: x[0]):
            self.walk.tick()
            if kind in ("let", "set"):
                self._value(m.group(1), at, m.end(), kind == "let")
            elif kind in ("put", "drop"):
                self._entry(kind, at, m)
            elif kind == "take":
                self._taken(at, m)
            elif kind == "each":
                close = _js_end(code, m.end(), "", 2000)
                end = self.body_end(close + 1)
                self._other(m.group(1), at, end)
                whole = _JS_ENV_LIST_RE.match(code, m.end(), close)
                if whole:
                    self._env_loop(whole.group(1) or "keys", m.group(1), close, end)
            elif kind == "bare":
                self._add(m.group(1), _Bound(at, self.block_end(at)))
            elif kind == "add":
                before = self.lookup(m.group(1), at)
                held: set = set()
                for x, y in self.items(m.end()) if before is not None else ():
                    if not self.other_call(x, y):
                        held |= self.carried(x, y)
                if held:
                    self._add(m.group(1), _Bound(at, before.end, before.held | held))
            elif kind == "params":
                close = _js_end(code, m.end(), "", 1000)
                if code[close:close + 1] == ")" and self.body_brace(close + 1) >= 0:
                    self._other(code[m.end():close], m.end(), self.body_end(close + 1))
            else:
                self._arrow(at)
        return True

    def _other(self, names: str, at: int, end: int) -> None:
        """A parameter or a loop's variable: something this module does not follow."""
        for m in list(_JS_NAME_RE.finditer(names))[:60]:
            self._add(m.group(), _Bound(at, end))

    def _arrow(self, at: int) -> None:
        before = self.code[max(0, at - 600):at]
        m = re.search(r"\)\s{0,20}(?::[^=;{}()]{1,80})?\Z", before[-120:])
        end = len(before) - len(before[-120:]) + m.start() if m else self._typed_close(before)
        if end >= 0:
            k = end
            depth = 0
            while k >= 0:
                depth += (before[k] == ")") - (before[k] == "(")
                if not depth:
                    break
                k -= 1
            names, start = before[k + 1:end], at - len(before) + max(k, 0)
        else:
            m = re.search(r"([A-Za-z_$][\w$]*)\s{0,20}\Z", before[-80:])
            if not m:
                return
            names, start = m.group(1), at - len(before[-80:]) + m.start(1)
        end = self.body_end(at + 2)
        self._insert(names, start, end)
        whole = _JS_ENV_EACH_RE.search(self.code, max(0, start - 120), start)
        if whole:                                        # Object.entries(process.env).forEach(([name, value]) => ...)
            self._env_loop(whole.group(1) or "keys", names, at + 2, end)

    def _env_loop(self, what: str, names: str, at: int, end: int) -> None:
        """A loop over the whole environment: its variable holds each value in turn (or, over the
        names, each name), up to the first `if` in the loop: behind that it is some of them."""
        found = _JS_NAME_RE.findall(names)
        k = 1 if what == "entries" else 0
        if len(found) <= k:
            return
        stop = _rx(r"\bif\s*\(|\?|\bfilter\b|\bcontinue\b").search(self.code, at, end)
        held = {_ENV_NAME} if what == "keys" else {rules.ALL_VARS}
        places = self.bound.setdefault(found[k], [])
        for new in [_Bound(at, stop.start() if stop else end, held)] + ([_Bound(stop.start(), end)] if stop else []):
            n = len(places)
            while n and places[n - 1].at > new.at:
                n -= 1
            places.insert(n, new)

    @staticmethod
    def _typed_close(before: str) -> int:
        """The `)` that ends an arrow's parameters when a return type with brackets of its own stands
        between it and the `=>` (`): Promise<{ ok: boolean }> =>`); -1 when there is none."""
        tail = before[-300:]
        for m in reversed(list(re.finditer(r"\)\s{0,20}:", tail))):
            kind = tail[m.end():].replace("=>", "  ")
            depth = 0
            for c in kind:
                depth += (c in "<({[") - (c in ">)}]")
                if depth < 0 or c in ";=":
                    break
            else:
                if depth == 0 and kind.strip():
                    return len(before) - len(tail) + m.start()
        return -1

    def _insert(self, names: str, at: int, end: int) -> None:
        """Like _other, for a place a little before the ones already looked at (`(a = 1) =>`)."""
        for m in list(_JS_NAME_RE.finditer(names))[:60]:
            places = self.bound.setdefault(m.group(), [])
            k = len(places)
            while k and places[k - 1].at > at:
                k -= 1
            places.insert(k, _Bound(at, end))

    def _value(self, name: str, at: int, start: int, new: bool) -> None:
        end = self.value_end(start)
        q = re.fullmatch(r"\s*(['\"`])([^'\"`$]*)\1\s*(?:as const)?\s*,?\s*", self.text[start:end])
        text = q.group(2) if q else None
        # the answer of a call is not the key that went into it; one value taken out of a
        # file (`parse(text).PORT`) is not the file
        held = set() if self.other_call(start, end) else self.carried(start, end)
        block = self.block_end(at)
        before = None if new else self.lookup(name, at)
        if before is None:
            self._add(name, _Bound(at, block, held, text))
            return
        if before.end != block or _JS_ONLY_IF_RE.search(self.code[max(0, at - 220):at]):
            # `let url = A; if (x) { url = B }`: from here on it is one or the other
            held, text = rules.either([held, before.held]), text if text == before.text else None
        self._add(name, _Bound(at, before.end, held, text))

    def _entry(self, kind: str, at: int, m) -> None:
        """headers["x"] = key; safe.token = "***"; delete cfg.token"""
        name = m.group(1)
        before = self.lookup(name, at)
        if before is None or name in ("process", "module", "exports", "this"):
            return
        entry = m.group(2) or self.text[m.start():m.end()]
        held: set = set()
        if kind == "put":
            end = self.value_end(m.end())
            held = set() if self.other_call(m.end(), end) else self.carried(m.end(), end)
        if held:
            self._add(name, _Bound(at, before.end, before.held | held))
        elif before.held and _KEY_ENTRY_RE.search(entry):
            self._add(name, _Bound(at, before.end))

    def _taken(self, at: int, m) -> None:
        end = self.block_end(at)
        for item in m.group(1)[1:-1].split(","):
            name, _, alias = (x.strip(" \t\n.{}[]") for x in item.partition("=")[0].partition(":"))
            bound = alias or name
            if _JS_NAME_RE.fullmatch(bound):
                mine = m.group(2) and rules.key_named(name) and name not in self.own and self.walk.gets(name)
                self._add(bound, _Bound(at, end, {name} if mine else ()))

    def address(self, a: int, b: int) -> str:
        """The address a request goes to: its first argument, or `url:` in it; "" when the text does
        not say all of the server's name."""
        part = self.text[a:b]
        m = re.search(r"(?<![\w$])url\s*:\s*(.{0,300})", part, re.S) if part.lstrip().startswith("{") else None
        part = (m.group(1) if m else part).strip()
        q = re.match(r"(['\"`])(?:\$\{(\w+)\})?([^'\"`]*)\1?|(\w+)", part)
        if not q:
            return ""
        text = self.literal(q.group(4), a) if q.group(4) else \
            (self.literal(q.group(2), a) if q.group(2) else "") + q.group(3)
        more = part[q.end():].lstrip()
        if more.startswith("+"):                         # "https://eu." + region + ".example.com"
            text += "/" if re.match(r"\+\s*['\"`]/", more) else "$"
        return text


def javascript(walk, text: str, where: str, cwd, depth: int) -> None:
    if depth > 5:
        return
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
        if js.code[m.start()] == " ":
            continue
        # the program gets the output; the chat only when it is told to hand it on, or prints it at once
        after = js.code[m.end():_js_end(js.code, m.end(), "", 2000)]
        heard = "stdio" in after and "inherit" in js.text[m.end():m.end() + len(after)] or \
            _rx(r"\bconsole\.\w+\((?:String\()?\s*\Z").search(js.code[max(0, m.start() - 40):m.start()])
        walk.silent += not heard
        try:
            with walk.started_with(frozenset(js.own), False), walk.at_line(rules.line_of(text, m.start())):
                walk.shell(m.group(2), cwd, where, depth + 1)
        finally:
            walk.silent -= not heard
