"""stuntkey's own screens, built on the shared `ui` design system.

`status`, `fix`, `test` and `doctor` all show the same thing: a verdict, a one-line
count, one row per check (badge + sentence + the way out) and one `Next:` command. The
words are fixed: SAFE / REVIEW / BLOCKED / UNKNOWN for rows, PROTECTED / NEEDS A LOOK /
NOT PROTECTED for the headline.

Nothing here reads a key. Rows hold only the plain sentences the checks already made.
"""
from __future__ import annotations

import json
import os

from . import recipes as recipes_mod
from . import ui

SCHEMA_VERSION = 1
HEADLINE = {ui.SAFE: "PROTECTED", ui.REVIEW: "NEEDS A LOOK",
            ui.BLOCKED: "NOT PROTECTED", ui.UNKNOWN: "UNKNOWN"}
_LEVEL = {"green": ui.SAFE, "yellow": ui.REVIEW, "red": ui.BLOCKED}


def _p(x) -> str:
    return recipes_mod.printable(str(x))


def level_of(item) -> str:
    if getattr(item, "note_only", False):
        return ui.UNKNOWN
    return _LEVEL.get(item.level, ui.UNKNOWN)


def command_in(step: str) -> str:
    """The first `stuntkey ...` command written in backticks in a sentence, or ""."""
    import re
    m = re.search(r"`(stuntkey [^`]+)`", step or "")
    return m.group(1) if m else ""


def manual_for(it) -> str:
    """What a person does when `fix` could not fix this item: said once."""
    return it.manual or "Run `stuntkey doctor` and read the first red line."


def next_command(items, tried=None) -> str:
    """The ONE next step: the most useful command for the worst item. "" when nothing is
    needed. A step `fix` already tried (and failed) is never answered with `fix` again,
    and `fix` is never offered for an item it cannot repair: the item's own command is
    said instead (no keychain: `stuntkey setup --file-store`)."""
    tried = tried or set()
    order = {"red": 0, "yellow": 1}
    todo = sorted((i for i in items if i.level != "green" and not i.optional),
                  key=lambda i: order[i.level])
    if not todo:
        return ""
    for it in todo:
        if it.fixer and it.key not in tried:
            return "stuntkey fix"
        text = manual_for(it) if it.key in tried else it.step
        cand = command_in(text) or ""
        if not cand and it.key not in tried and text:
            cand = text
        if cand and cand != "stuntkey fix":
            return cand
    m = manual_for(todo[0])
    return command_in(m) or m


def _fix_text(item, tried) -> str:
    if item.level == "green" or getattr(item, "note_only", False):
        return ""
    if item.key in tried:
        return "Needs you: " + _p(manual_for(item))
    return ui.short(_p(item.step or ""))


def rows_of(items, tried=None) -> list:
    tried = tried or set()
    return [(level_of(i), _p(i.text), _fix_text(i, tried)) for i in items]


def overall(items) -> tuple:
    """(level, headline word). A list with no checks at all is UNKNOWN."""
    lvl = ui.worst([(level_of(i),) for i in items if not getattr(i, "note_only", False)])
    return lvl, HEADLINE[lvl]


def next_commands(items, tried=None) -> list:
    tried = _tried(items, tried)
    first = next_command(items, tried)
    if not first:
        return []
    out = [first]
    if first == "stuntkey fix":
        # one alternative: the best step for something `fix` cannot do itself
        for i in sorted(items, key=lambda i: ui.ORDER[level_of(i)]):
            if i.level != "green" and not i.optional and not i.fixer:
                alt = command_in(i.step)
                if alt and alt != first:
                    out.append(alt)
                    break
    return out


FAILED_FILE = "last-fix-failed.json"
FAILED_SECONDS = 900        # a repair that failed is remembered for fifteen minutes


def remember_failed(keys) -> None:
    """Remember which checks `fix` / `setup` just tried and could not repair, so the NEXT
    command (`status`, `test`) does not send the person to the same `stuntkey fix` again.
    An empty set forgets. Never raises; holds only check names."""
    import time
    try:
        from . import remote
        path = os.path.join(remote.home_dir(), FAILED_FILE)
        if not keys:
            if os.path.exists(path):
                os.unlink(path)
            return
        remote.private_dir(os.path.dirname(path))
        with open(path, "w", encoding="utf-8") as f:
            json.dump({"at": time.time(), "keys": sorted(keys)}, f)
    except Exception:           # noqa: BLE001 - a courtesy file
        pass


def recent_failed(items=None) -> set:
    """Check names `fix` failed on in the last fifteen minutes that are still not green."""
    import time
    try:
        from . import remote
        with open(os.path.join(remote.home_dir(), FAILED_FILE), encoding="utf-8") as f:
            doc = json.load(f)
        if time.time() - float(doc.get("at", 0)) > FAILED_SECONDS:
            return set()
        keys = {k for k in doc.get("keys", []) if isinstance(k, str)}
    except Exception:           # noqa: BLE001
        return set()
    if items is not None:
        keys &= {i.key for i in items if i.level != "green"}
    return keys



def _tried(items, tried):
    """`tried`: given, or the checks `fix` failed on a moment ago (so the next screen does
    not send you to the same command again)."""
    if tried is not None:
        return tried
    return recent_failed(items)


def check_doc(name: str, level: str, text: str, fix: str) -> dict:
    """One check, in the shape `status --json`, `test --json` and `doctor --json` share:
    name, state (green / yellow / red / unknown), the sentence, and what to do. `id`,
    `level` and `fix` say the same in the older spelling and are kept for scripts
    written for it. Only the sentences the screen shows: never a key."""
    from . import exitcodes
    return {"name": name, "state": exitcodes.state_of(level), "text": text,
            "what_to_do": fix, "id": name, "level": level, "fix": fix}


def report_doc(command: str, level: str, named_rows, nxt: str = "", code=None) -> dict:
    """The shared top of the JSON for `status`, `test` and `doctor`.
    `named_rows`: (name, level, text, fix)."""
    from . import exitcodes
    code = exitcodes.from_level(level) if code is None else code
    return {"schema_version": SCHEMA_VERSION, "command": command,
            "ok": code == exitcodes.OK, "exit_code": code,
            "level": level, "headline": HEADLINE[level],
            "summary": ui.counts_sentence([r[1:] for r in named_rows]),
            "checks": [check_doc(*r) for r in named_rows],
            "next": nxt}


def status_doc(items, tried=None) -> dict:
    """The stable JSON for `status --json` (same checks in every state)."""
    tried = _tried(items, tried)
    lvl, _word = overall(items)
    nxt = next_commands(items, tried)
    rows = rows_of(items, tried)
    return report_doc("status", lvl, [(i.key,) + tuple(r) for i, r in zip(items, rows)],
                      nxt[0] if nxt else "")


def status_code(items) -> int:
    """`status` ends 1 when the headline is NOT PROTECTED, else 0 (see exitcodes.py)."""
    from . import exitcodes
    return exitcodes.from_level(overall(items)[0])


def render_items(name: str, items, tried=None, notes=(), extra_tail: str = "",
                 stream=None, after_rows: str = "") -> str:
    """The whole screen for a list of checks."""
    tried = _tried(items, tried)
    lvl, word = overall(items)
    rows = rows_of(items, tried)
    nxt = next_commands(items, tried)
    text = ui.report(name, lvl, word, rows, nxt, notes=notes, stream=stream,
                     after_rows=after_rows)
    if not nxt and lvl == ui.SAFE:
        text += ("NEXT: nothing. (Not everything is covered: `stuntkey limits`.)\n" if ui.plain()
                 else "\n  Next: nothing. Not everything is covered: "
                      + ui.cmd("stuntkey limits", stream) + "\n")
    elif not nxt:
        text += ("NEXT: nothing is required.\n" if ui.plain() else "\n  Next: nothing is required.\n")
    if nxt and nxt[0] == "stuntkey fix":
        fixable = [i for i in items if i.fixer and i.level != "green" and i.key not in (tried or ())]
        need = sum(i.level != "green" for i in items)
        if fixable:
            line = f"(repairs {len(fixable)} of the {need} marked above)"
            text += ("" if ui.plain() else "  ") + ui.style(line, "dim", stream=stream) + "\n"
    return text + extra_tail


# ----------------------------------------------------------------------- doctor

# Doctor checks that `status` already shows as its own row (from the machine items): they
# are not listed twice.
_COVERED_BY_STATUS = {"keychain", "activity log", "AI tools", "Claude Code hook"}


def doctor_rows(result: dict, items) -> list:
    """(level, text, fix) rows for `doctor`: the status rows, then the checks only doctor
    makes (python, ssh, git, clipboard, the self-attack test ...). An optional check that
    is missing is UNKNOWN (`?`), never a pass and never a failure."""
    return [r[1:] for r in doctor_named_rows(result, items)]


def doctor_named_rows(result: dict, items) -> list:
    """doctor_rows with each row's name in front: (name, level, text, fix)."""
    rows = [(i.key,) + tuple(r) for i, r in zip(items, rows_of(items))]
    for c in result.get("checks", []):
        if c["check"] in _COVERED_BY_STATUS and c.get("ok") and not c.get("info"):
            continue
        if c["check"] in _COVERED_BY_STATUS and not c.get("ok"):
            pass                              # a failed one is worth its own line
        elif c["check"] in _COVERED_BY_STATUS:
            continue
        text = f"{c['check']}: {_p(c['detail'])}"
        if c.get("info"):
            rows.append((c["check"], ui.UNKNOWN, text, _p(c.get("fix") or "")))
        elif c.get("ok"):
            rows.append((c["check"], ui.SAFE, text, ""))
        else:
            rows.append((c["check"], ui.BLOCKED, text, _p(c.get("fix") or "")))
    for r in list(coverage_rows(result.get("coverage"))) + list(canary_rows(result.get("canary"))):
        rows.append((r[1].split(":", 1)[0],) + tuple(r))
    return rows


def doctor_level(rows) -> str:
    """The doctor verdict from (level, text, fix) rows: UNKNOWN rows (optional things)
    never make it better or worse."""
    return ui.worst([r for r in rows if r[0] != ui.UNKNOWN] or rows)


def _fail_word(fail_mode: str) -> str:
    """One word for an adapter's fail mode: closed, open or unknown."""
    t = (fail_mode or "").lower()
    if t.startswith("closed"):
        return "fails closed"
    if t.startswith("open") or t.startswith("only exit code 2"):
        return "fails open"
    return "fail mode unknown"


def coverage_rows(coverage) -> list:
    """One row per agent from adapters.coverage(): agent, status, fail_mode, backstop.
    A hook that is not fully verified, or that fails open, is UNKNOWN (`?`): it is a fact to
    know about, not a fault on this computer, and it never makes the verdict look worse or
    better. Only a verified hook that fails closed is SAFE."""
    rows = []
    for c in coverage or []:
        status = str(c.get("status") or "unknown")
        word = _fail_word(c.get("fail_mode", ""))
        solid = status.startswith("verified") and word == "fails closed"
        text = (f"agent hook {c.get('agent')}: {status}; {word}; "
                f"backstop: keys stay outside the agent (proxy and MCP broker)")
        fix = ""
        if not solid and c.get("installer"):
            fix = f"Hook: `{c['installer']}`. Either way the proxy keeps keys out of the agent."
        rows.append((ui.SAFE if solid else ui.UNKNOWN, text, fix))
    return rows


def canary_rows(canary) -> list:
    """One row from canary.status(): decoy keys planted and hits. A hit means something
    used a decoy key, so it is REVIEW at least. None planted is UNKNOWN (optional)."""
    if canary is None:
        return []
    planted = len(canary.get("planted") or [])
    hits = len(canary.get("hits") or [])
    if hits:
        return [(ui.REVIEW, f"canary keys: {planted} planted, {hits} hit(s). Something used a decoy key.",
                 "Run `stuntkey canary status`, find out which program read that file, and rotate any real keys it could also read.")]
    if not planted:
        return [(ui.UNKNOWN, "canary keys: none planted (optional decoys that reveal a snooping agent)",
                 "Run `stuntkey canary plant FILE` to plant some.")]
    return [(ui.SAFE, f"canary keys: {planted} planted, 0 hits", "")]


def machine_facts() -> str:
    import platform
    from . import __version__
    return (f"This computer: {platform.system() or 'unknown OS'} {platform.machine()}, "
            f"Python {platform.python_version()}, stuntkey {__version__}.")


def doctor_next(rows, lvl, items) -> list:
    """The `Next:` commands under the doctor screen (also `next` in its JSON)."""
    nxt = next_commands(items)
    if not nxt and any(r[0] == ui.REVIEW and r[1].startswith("canary keys:") for r in rows):
        nxt = ["stuntkey canary status"]
    if not nxt and lvl != ui.SAFE:
        nxt = ["stuntkey status"]
    return nxt


def render_doctor(result: dict, items, stream=None) -> str:
    """The `doctor` screen: same rows as status plus the machine facts. The headline is
    PROTECTED only when no row is REVIEW or worse."""
    from .selftest import BETA_NOTICE
    rows = doctor_rows(result, items)
    lvl = doctor_level(rows)
    word = HEADLINE[lvl]
    nxt = doctor_next(rows, lvl, items)
    facts = machine_facts()
    tail = [facts, BETA_NOTICE]
    text = ui.report("stuntkey doctor", lvl, word, rows, nxt, stream=stream,
                     after_rows="" if ui.plain() else "\n".join(ui.wrap(t, 2, stream=stream) for t in tail))
    if ui.plain():
        text += "\n".join("NOTE: " + t for t in tail) + "\n"
    return text
