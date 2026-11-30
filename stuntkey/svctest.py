"""`stuntkey test SERVICE`: ask the real service whether the saved key still works.

This is the ONE `test` that uses the network, and only because the person named a
service. It makes the single read-only call the recipe itself declares under
"validate" (the same call `stuntkey get` makes when a key is added), through the
same redirect and key-hiding rules. A recipe with no validation call is not tested:
the answer says so and nothing is sent. Nothing is ever printed from the key or from
the vendor's answer except its verdict.

`validator` and `collect` are injectable so the tests never touch the network.
"""
from __future__ import annotations

import sys

from . import ui


def _recipe(catalog: dict, name: str):
    return (catalog or {}).get(name)


def cmd_test_service(args, catalog: dict | None, out=None, validator=None, collect=None) -> int:
    from . import recipes as recipes_mod
    from . import validate as validate_mod
    from . import views
    out = out or sys.stdout
    name = str(getattr(args, "service", "") or "").strip().lower()
    if catalog is None:
        catalog = recipes_mod.load_recipes()
    title = f"stuntkey test {recipes_mod.printable(name)}"
    recipe = _recipe(catalog, name)
    if recipe is None:
        import difflib
        near = difflib.get_close_matches(name, list(catalog), n=1, cutoff=0.75)
        fix = f"Did you mean `stuntkey test {near[0]}`?" if near else "`stuntkey list` shows the services I know."
        out.write(ui.report(title, ui.UNKNOWN, "UNKNOWN",
                            [(ui.UNKNOWN, f"I do not know a service called '{recipes_mod.printable(name)}'.", fix)],
                            [f"stuntkey test {near[0]}"] if near else ["stuntkey list"], stream=out))
        return 2
    spec = recipe.get("validate")
    if not isinstance(spec, dict) or not spec.get("url"):
        out.write(ui.report(title, ui.UNKNOWN, "UNKNOWN",
                            [(ui.UNKNOWN, f"{recipes_mod.printable(recipe.get('display') or name)} has no "
                              "validation call in its recipe, so I cannot check the saved key "
                              "(nothing was sent).", "")],
                            ["stuntkey status"], stream=out))
        return 1
    from . import remote
    try:
        values = (collect or remote.collect_values)(recipe, getattr(args, "env_file", None) or ".env")
    except remote.RemoteError:
        out.write(ui.report(title, ui.BLOCKED, "NO KEY SAVED",
                            [(ui.BLOCKED, f"No key is saved for {name}, or it cannot be read.",
                              f"Run `stuntkey get {name}`.")],
                            [f"stuntkey get {name}"], stream=out))
        return 1
    fields = recipes_mod.fields(recipe)
    creds = {f["name"]: values.get(f["env_var"], "") for f in fields}
    key = creds[fields[0]["name"]] if len(fields) == 1 else creds
    host = _host(spec.get("url"))
    check = validator or validate_mod.validate_key
    try:
        res = check(spec, key)
    except Exception as e:      # noqa: BLE001 - say what happened, never the key
        text = recipes_mod.printable(str(e))[:200]
        out.write(ui.report(title, ui.REVIEW, "NEEDS A LOOK",
                            [(ui.REVIEW, f"I could not reach {host} to check it: {text}",
                              "Check your connection and try again.")],
                            [f"stuntkey test {name}"], stream=out))
        return 1
    status = getattr(res, "status", "valid" if res else "invalid")
    if status == "invalid" or not res:
        out.write(ui.report(title, ui.BLOCKED, "KEY REJECTED",
                            [(ui.BLOCKED, f"{host} says the saved key does not work (it may have been "
                              "revoked or replaced).", f"Run `stuntkey rotate {name}` to replace it.")],
                            [f"stuntkey rotate {name}"], stream=out))
        return 1
    note = getattr(res, "note", None)
    ident = getattr(res, "identity", None)
    text = f"{host} accepted the saved key" + (f" (signed in as {recipes_mod.printable(ident)})" if ident else "") + "."
    lvl = ui.SAFE if status == "valid" else ui.REVIEW
    rows = [(lvl, text + (" " + recipes_mod.printable(note) if note and lvl == ui.REVIEW else ""), "")]
    out.write(ui.report(title, lvl, views.HEADLINE[lvl], rows, ["stuntkey status"], stream=out))
    return 0


def _host(url) -> str:
    import urllib.parse
    try:
        return urllib.parse.urlsplit(str(url)).hostname or "the service"
    except ValueError:
        return "the service"
