"""A precompiled-regex table: starting the hook without compiling ~180 patterns.

Python compiles every regular expression the first time it is used, in every
new process. The Claude Code hook starts a new process for every tool call and
compiled ~180 patterns each time: about 35 ms of a ~100 ms call.

This module ships the OUTPUT of that compilation (the engine's own byte code
for each pattern) in `recache-<major><minor>.bin` next to the code, and hands
it back when the same pattern text and flags are compiled again. Nothing about
matching changes: the pattern object is built by the same `_sre.compile` the
standard library calls, from the same code list it would have produced.

Safety rules:
* A table is used only when it was made by the same Python (version, engine
  magic and opcode table). Anything else - another Python, a missing or damaged
  file, a pattern not in the table, a debug flag - compiles the normal way.
* A pattern that is edited in the source simply misses the table (the key is the
  pattern text) and compiles normally; tests/test_r19_speed.py fails until
  `python scripts/gen_recache.py` is run again, and checks every entry against
  a fresh compile, so a stale or wrong table cannot pass the test run.
* The file lives next to the .py files and is trusted exactly as they are (an
  attacker who can change it can change hook.py).
* `STUNTKEY_NO_RECACHE=1` turns it off.

Only the hook's own start-up installs it (see cli.main); no other program or
test run is affected.
"""

from __future__ import annotations

import marshal
import os
import sys

_FILE = "recache-%d%d.bin" % sys.version_info[:2]
_state: dict = {"table": None, "installed": False, "hits": 0, "misses": []}


def _engine():
    """(module with compile(), _sre) for this Python, or None."""
    try:
        import _sre
        try:
            from re import _compiler as comp          # 3.11 and later
        except ImportError:
            import sre_compile as comp                # 3.10
        return comp, _sre
    except ImportError:
        return None


def fingerprint() -> tuple:
    """What must be equal for stored code to be valid: the Python line, the
    engine's magic and word size, and its whole opcode table."""
    import _sre
    try:
        from re import _constants as const            # 3.11 and later
    except ImportError:
        import sre_constants as const                 # 3.10
    ops = tuple((str(x), int(x)) for x in
                (*const.OPCODES, *const.ATCODES, *const.CHCODES))
    return (tuple(sys.version_info[:2]), sys.implementation.name,
            int(_sre.MAGIC), int(_sre.CODESIZE), ops)


def table_path() -> str:
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), _FILE)


def load_table(path: str | None = None):
    """The {(pattern, flags): (flags, code, groups, groupindex, indexgroup)}
    dict, or None when there is no usable table for this Python."""
    try:
        with open(path or table_path(), "rb") as f:
            blob = marshal.loads(f.read())
        if blob.get("fingerprint") != fingerprint():
            return None
        table = blob["table"]
        return table if isinstance(table, dict) else None
    except (OSError, ValueError, EOFError, TypeError, AttributeError, KeyError, ImportError):
        return None


def install() -> bool:
    """Make the standard library's compile() consult the table first. Safe to
    call twice; False when there is nothing to install."""
    if _state["installed"]:
        return True
    if os.environ.get("STUNTKEY_NO_RECACHE"):
        return False
    eng = _engine()
    if eng is None:
        return False
    comp, _sre = eng
    table = load_table()
    if not table:
        return False
    orig = comp.compile
    build = _sre.compile
    misses = _state["misses"]

    def compile(p, flags=0):
        if p.__class__ is str:
            e = table.get((p, flags if flags.__class__ is int else int(flags)))
            if e is not None:
                try:
                    _state["hits"] += 1
                    return build(p, *e)
                except Exception:       # never let the table break a compile
                    pass
            else:
                misses.append(p)
        return orig(p, flags)

    _state["table"], _state["installed"] = table, True
    _state["orig"], _state["comp"] = orig, comp
    comp.compile = compile
    return True


def uninstall() -> None:
    """Put the standard compile back (for tests)."""
    if _state["installed"]:
        _state["comp"].compile = _state["orig"]
        _state.update(table=None, installed=False, hits=0)
        _state["misses"].clear()


def entry_for(comp, p: str, flags: int):
    """What the table stores for one pattern: the same steps as the standard
    compile(), stopping short of building the pattern object."""
    parsed = comp._parser.parse(p, flags) if hasattr(comp, "_parser") else \
        __import__("sre_parse").parse(p, flags)
    code = comp._code(parsed, flags)
    groupindex = dict(parsed.state.groupdict)
    indexgroup = [None] * parsed.state.groups
    for k, i in groupindex.items():
        indexgroup[i] = k
    return (int(flags | parsed.state.flags), [int(c) for c in code],
            parsed.state.groups - 1, {k: int(v) for k, v in groupindex.items()},
            tuple(indexgroup))
