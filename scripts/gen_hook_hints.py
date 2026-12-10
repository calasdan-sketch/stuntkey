#!/usr/bin/env python3
"""Derive and write the `hint=` of the hook's lazily compiled patterns.

The hook starts a new Python for every tool call. Its ~230 regular expressions
are compiled when first used (hooksec.LazyRegex), and a pattern that cannot
match the text in front of it need not even be compiled: `hint` is a tuple of
lower-case ASCII strings of which at least one must appear (ignoring case) in
any text the pattern matches. The hint is DERIVED from the pattern (a literal
run every match has to contain), never written by hand:

    python scripts/gen_hook_hints.py          # rewrite the hints in the sources
    python scripts/gen_hook_hints.py --check  # exit 1 when any hint is stale

tests/test_r20_hook_qa.py runs the --check logic, so a pattern edited without
re-running this script fails the test run. Nothing here is loaded by the hook.
"""
from __future__ import annotations

import ast
import os
import re
import sys

try:                                        # Python 3.11 and later
    from re import _constants as _const, _parser as _sre_parse
except ImportError:                         # 3.10
    import sre_constants as _const, sre_parse as _sre_parse

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SOURCES = ("stuntkey/hook.py", "stuntkey/hooksec.py", "stuntkey/hookcmd.py", "stuntkey/hookguard.py")
MIN_LEN = 3                                  # shorter strings are in too many commands to be worth a check


def _ascii(s: str) -> bool:
    return all(ord(c) < 128 for c in s)


def _score(cand: frozenset) -> tuple:
    return (min(len(s) for s in cand), -len(cand))


def _best(cands: list):
    cands = [c for c in cands if c and all(s and _ascii(s) for s in c)]
    return max(cands, key=_score) if cands else None


def _candidates(seq) -> list:
    """Sets of strings, each of which is necessary on its own: at least one of its
    strings occurs in every text the sequence matches."""
    out: list = []
    run: list = []

    def flush():
        if run:
            out.append(frozenset(["".join(run).lower()]))
            run.clear()

    repeats = tuple(getattr(_const, n) for n in ("MAX_REPEAT", "MIN_REPEAT", "POSSESSIVE_REPEAT")
                    if hasattr(_const, n))
    for op, av in seq:
        if op is _const.LITERAL:
            run.append(chr(av))
            continue
        flush()
        if op is _const.SUBPATTERN:
            out.extend(_candidates(av[3]))
        elif op is _const.BRANCH:
            picks = [_best(_candidates(b)) for b in av[1]]
            if all(p is not None for p in picks):
                out.append(frozenset().union(*picks))
        elif op in repeats:
            if av[0] >= 1:
                out.extend(_candidates(av[2]))
        elif hasattr(_const, "ATOMIC_GROUP") and op is _const.ATOMIC_GROUP:
            out.extend(_candidates(av))
    flush()
    return out


def derive_hint(pattern: str, flags: int = 0):
    """The hint for a pattern: a sorted tuple, or None when no useful necessary
    string exists."""
    try:
        parsed = _sre_parse.parse(pattern, flags)
    except re.error:
        return None
    best = _best(_candidates(parsed))
    if best is None or min(len(s) for s in best) < MIN_LEN:
        return None
    return tuple(sorted(best))


def valid_hints(pattern: str, flags: int = 0) -> list:
    """Every hint that would be sound (for the tests): all the necessary sets."""
    parsed = _sre_parse.parse(pattern, flags)
    return [tuple(sorted(c)) for c in _candidates(parsed) if c and all(s and _ascii(s) for s in c)]


def _module_calls(tree: ast.AST) -> list:
    """The `_rx(...)` calls that run when the module loads (not those inside a function)."""
    found = []

    def walk(node, in_func):
        for child in ast.iter_child_nodes(node):
            func = in_func or isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda,
                                                 ast.GeneratorExp, ast.ListComp, ast.SetComp, ast.DictComp))
            if (isinstance(child, ast.Call) and isinstance(child.func, ast.Name)
                    and child.func.id == "_rx" and not in_func):
                found.append(child)
            walk(child, func)

    walk(tree, False)
    return found


def process(rel: str, write: bool) -> list:
    """Stale or missing hints in one source file (a list of line numbers); rewrites
    the file when `write`."""
    import importlib
    sys.path.insert(0, ROOT)
    modname = rel[:-3].replace("/", ".")
    mod = importlib.import_module(modname)
    path = os.path.join(ROOT, rel)
    with open(path, "rb") as f:
        raw = f.read().decode("utf-8")
    crlf = "\r\n" in raw
    text = raw.replace("\r\n", "\n")
    tree = ast.parse(text)
    data = text.encode("utf-8")
    starts = [0]
    for line in data.split(b"\n")[:-1]:
        starts.append(starts[-1] + len(line) + 1)

    def off(lineno, col):
        return starts[lineno - 1] + col

    edits = []
    stale = []
    for call in _module_calls(tree):
        if not call.args:
            continue
        env = vars(mod)
        pat = eval(compile(ast.Expression(call.args[0]), rel, "eval"), env)
        flags_node = call.args[1] if len(call.args) > 1 else next(
            (k.value for k in call.keywords if k.arg == "flags"), None)
        flags = eval(compile(ast.Expression(flags_node), rel, "eval"), env) if flags_node else 0
        want = derive_hint(pat, int(flags))
        have_kw = next((k for k in call.keywords if k.arg == "hint"), None)
        have = eval(compile(ast.Expression(have_kw.value), rel, "eval"), env) if have_kw else None
        if have == want:
            continue
        stale.append(call.lineno)
        text_want = "hint=" + repr(want)
        if have_kw is not None:
            a, b = off(have_kw.value.lineno, have_kw.value.col_offset), off(have_kw.value.end_lineno, have_kw.value.end_col_offset)
            edits.append((a - len("hint="), b, text_want))
        elif want:
            last = max([*call.args, *[k.value for k in call.keywords]],
                       key=lambda n: (n.end_lineno, n.end_col_offset))
            pos = off(last.end_lineno, last.end_col_offset)
            edits.append((pos, pos, ", " + text_want))
    if write and edits:
        for a, b, new in sorted(edits, reverse=True):
            data = data[:a] + new.encode("utf-8") + data[b:]
        out = data.decode("utf-8")
        if crlf:
            out = out.replace("\n", "\r\n")
        with open(path, "wb") as f:
            f.write(out.encode("utf-8"))
    return stale


def main(argv) -> int:
    check = "--check" in argv
    total = 0
    for rel in SOURCES:
        stale = process(rel, write=not check)
        total += len(stale)
        for n in stale:
            print("%s:%d %s" % (rel, n, "stale hint" if check else "hint written"))
    print("%d pattern(s) %s" % (total, "stale" if check else "updated"))
    return 1 if (check and total) else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
