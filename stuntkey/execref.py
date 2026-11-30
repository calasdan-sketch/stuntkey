"""`stuntkey exec NAME=ref://service[#VAR] ... -- command` and `stuntkey gen-secret`.

exec: every reference is resolved BEFORE the command starts; if any cannot be (no such
service, nothing stored, locked keychain, unapproved recipe) nothing runs and the exit
status is 1. The command's output goes through the Scrubber, like `stuntkey run`.
A reference is `ref://service` (the recipe's one key) or `ref://service#ENV_VAR` for a
recipe with several fields. The key goes into that one process's environment under the
NAME you chose; it is never printed.

gen-secret: makes a random secret and shows it ONCE, only on a terminal. It refuses when
standard output is a pipe or a file (an AI that runs the command would read the secret).
With --store <service> it saves the secret in the keychain for that service instead of
showing it anywhere.
"""
from __future__ import annotations

import os
import re
import secrets
import sys

REF = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)=ref://([a-z0-9][a-z0-9_.-]{0,60})(?:#([A-Za-z_][A-Za-z0-9_]*))?\Z")


def parse_refs(items) -> tuple[list, list]:
    """([(NAME, service, var or None)], [problem text])"""
    good, bad = [], []
    for it in items:
        m = REF.match(it)
        if not m:
            bad.append(f"'{it[:60]}' is not NAME=ref://service")
        else:
            good.append((m.group(1), m.group(2), m.group(3)))
    return good, bad


def resolve(refs, catalog: dict, collect=None) -> tuple[dict, list]:
    """({NAME: value}, [problems]). `collect(recipe)` -> {env_var: value}."""
    if collect is None:
        from . import remote

        def collect(recipe):
            return remote.collect_values(recipe, "")
    from . import recipes as recipes_mod
    out, problems = {}, []
    for name, service, var in refs:
        recipe = catalog.get(service)
        if not recipe:
            problems.append(f"{name}: no recipe for '{service}'")
            continue
        names = recipes_mod.env_vars(recipe)
        if var is None:
            if len(names) != 1:
                problems.append(f"{name}: '{service}' has several keys ({', '.join(names)}); "
                                f"write ref://{service}#<one of them>")
                continue
            var = names[0]
        elif var not in names:
            problems.append(f"{name}: '{service}' has no key named {var}")
            continue
        try:
            value = collect(recipe)[var]
        except Exception as e:
            problems.append(f"{name}: {str(e)[:160]}")
            continue
        if not value:
            problems.append(f"{name}: nothing stored for '{service}'")
            continue
        out[name] = value
    return out, problems


def cmd_exec(items, cmd, catalog: dict, collect=None, runner=None, environ=None,
             err=None) -> int:
    err = err or sys.stderr
    if not cmd:
        err.write("usage: stuntkey exec NAME=ref://service -- command [args]\n")
        return 2
    refs, bad = parse_refs(items)
    if bad or not refs:
        for b in bad or ["no NAME=ref://service given"]:
            err.write(f"stuntkey exec: {b}\n")
        return 2
    values, problems = resolve(refs, catalog, collect)
    if problems:
        err.write("stuntkey exec: the command was NOT started because these could not be "
                  "resolved:\n" + "".join(f"  {p}\n" for p in problems))
        return 1
    env = dict(os.environ if environ is None else environ)
    env.update(values)
    from . import scrub
    run = runner or scrub.run_scrubbed
    try:
        return run(cmd, env, list(values.values()))
    except FileNotFoundError:
        err.write(f"stuntkey exec: cannot start '{cmd[0][:60]}'\n")
        return 127
    except (OSError, ValueError):            # not executable, a NUL in an argument, too long ...
        err.write(f"stuntkey exec: cannot run '{cmd[0][:60]}'\n")
        return 126


def split_dashdash(argv) -> tuple[list, list]:
    argv = list(argv)
    if "--" in argv:
        i = argv.index("--")
        return argv[:i], argv[i + 1:]
    return argv, []


def cmd_gen_secret(nbytes: int = 32, store: str | None = None, catalog: dict | None = None,
                   out=None, err=None, keystore=None) -> int:
    out, err = out or sys.stdout, err or sys.stderr
    if not 16 <= nbytes <= 128:
        err.write("--bytes must be between 16 and 128.\n")
        return 2
    secret = secrets.token_urlsafe(nbytes)
    if store:
        from . import keychain, recipes as recipes_mod
        recipe = (catalog or {}).get(store)
        names = recipes_mod.env_vars(recipe) if recipe else []
        if len(names) != 1:
            err.write(f"'{store}' needs a recipe with exactly one key to store into.\n")
            return 1
        try:
            (keystore or keychain.store)(store, names[0], secret)
        except Exception as e:
            err.write(f"could not store it: {str(e)[:120]}\n")
            return 1
        out.write(f"Made a new secret and stored it for '{store}' ({names[0]}). It was not shown.\n")
        return 0
    try:
        tty = out.isatty()
    except (AttributeError, ValueError):
        tty = False
    if not tty:
        err.write("Refused: standard output is not a terminal, so the secret would land in a "
                  "file or in whatever is reading this (an AI?). Run it yourself in a terminal, "
                  "or use --store <service> to save it without showing it.\n")
        return 1
    out.write(f"{secret}\n(shown once; it is not saved anywhere. Copy it now.)\n")
    return 0
