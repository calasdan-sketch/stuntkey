"""`stuntkey scan --transcripts`: is a key sitting in the saved chats of your AI coding tools?

The hook hides a key from what the AI is SHOWN. The tool that ran the command
keeps its own record of the session, with the output as it was, and that
record can be read back into a later chat. So a key that was printed once is
on the disk. This looks for it.

Read (nothing is changed, nothing is sent): Claude Code's sessions and saved
tool results (~/.claude/projects, or CLAUDE_CONFIG_DIR), Codex's
(~/.codex/sessions) and Gemini's (~/.gemini/tmp); and stuntkey's own activity log,
where a key put in the path of a call could land up to 0.9.11. Looked for:
  * a key stuntkey stores (by its fingerprint, the key itself is not needed);
  * text in a vendor's documented key format, stand-ins left out;
  * the value of a key in this terminal's environment or in this folder's .env.
It prints the file, how many lines, and which of the three it was. Never any
part of the key.

Newest first, within a time limit: a year of chats can be gigabytes. What was
not reached is said, and then a clean result is not a clean result (exit 2,
like `stuntkey scan`).
"""
from __future__ import annotations

import json
import os
import stat
import sys
import time

SECONDS = 60.0
CHUNK = 262_144                # characters checked at a time, whole lines only
SUFFIXES = (".jsonl", ".json", ".txt", ".log")
KINDS = ("a key stuntkey stores", "text in a known key format",
         "the value of a key in your environment or .env")


def roots(home: str | None = None, environ=None) -> list:
    env = os.environ if environ is None else environ
    home = home or os.path.expanduser("~")
    claude = env.get("CLAUDE_CONFIG_DIR") or os.path.join(home, ".claude")
    codex = env.get("CODEX_HOME") or os.path.join(home, ".codex")
    return [os.path.join(claude, "projects"), os.path.join(codex, "sessions"),
            os.path.join(home, ".gemini", "tmp")]


def own_log(home: str | None = None) -> str:
    return os.path.join(home or os.path.expanduser("~"), ".stuntkey", "audit.log")


def files(folders) -> list:
    """Every record under the folders, newest first, links not followed."""
    out = []
    for folder in folders:
        for root, dirs, names in os.walk(folder):
            dirs[:] = [d for d in dirs if not os.path.islink(os.path.join(root, d))]
            for name in names:
                if name.lower().endswith(SUFFIXES):
                    path = os.path.join(root, name)
                    try:
                        info = os.lstat(path)
                        if stat.S_ISREG(info.st_mode):         # not a link, a pipe or a device
                            out.append((info.st_mtime, path))
                    except OSError:
                        continue
    return [p for _t, p in sorted(out, reverse=True)]


def _pieces(handle):
    """(first line number, whole lines up to CHUNK characters). A longer line comes in
    parts that overlap, so a key cut by the edge of one part is whole in the next."""
    first, held, size, number = 1, [], 0, 0
    for line in handle:
        number += 1
        if len(line) > CHUNK:
            if held:
                yield first, "".join(held)
                held, size = [], 0
            for i in range(0, len(line), CHUNK - 8192):
                yield number, line[i:i + CHUNK]
            first = number + 1
            continue
        held.append(line)
        size += len(line)
        if size >= CHUNK:
            yield first, "".join(held)
            first, held, size = number + 1, [], 0
    if held:
        yield first, "".join(held)


def _hits(text: str, prints, forms) -> set:
    """Which KINDS (by number) are in this text."""
    from . import scrub
    out = set()
    # without a limit of its own has_stored_key says "yes" when it runs out of time; a
    # report must not, so it gets far more than a piece can need
    if prints[1] and scrub.has_stored_key(text, prints, time.monotonic() + 600):
        out.add(0)
    if scrub.written_out_key(text, time.monotonic() + 600):
        out.add(1)
    if any(f in text for f in forms):
        out.add(2)
    return out


def scan(home: str | None = None, project: str | None = None, seconds: float = SECONDS, environ=None) -> dict:
    """{"files": looked at, "chats": saved chats there are, "findings": [{file, lines, kinds}],
    "not_reached": n, "unreadable": n}"""
    from . import hook, projectmask, scrub
    prints = scrub.load_fingerprints()
    values = projectmask.env_values(environ) + projectmask.values(project or os.getcwd(), hook.TEMPLATE_SUFFIXES)
    forms = {f.decode("utf-8", "replace") for v in values for f in scrub.forms(v)}
    forms |= {json.dumps(f)[1:-1] for f in forms}            # as a JSON record spells it
    # perf_counter, not monotonic: on Windows monotonic moves in steps of about 16 ms, so a short
    # limit was not seen to have passed and the scan said "clean" for chats it had not read
    until = time.perf_counter() + seconds
    todo = files(roots(home, environ))
    chats = len(todo)
    if os.path.isfile(own_log(home)):
        todo.insert(0, own_log(home))
    found, looked, unreadable = [], 0, 0
    for n, path in enumerate(todo):
        if time.perf_counter() >= until:
            return {"files": looked, "chats": chats, "findings": found, "not_reached": len(todo) - n, "unreadable": unreadable}
        kinds: set = set()
        lines: set = set()
        done = True
        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                for first, text in _pieces(f):
                    if _hits(text, prints, forms):
                        for number, line in enumerate(text.split("\n"), first):
                            hit = _hits(line, prints, forms)
                            kinds |= hit
                            if hit:
                                lines.add(number)
                    if time.perf_counter() >= until:
                        done = False
                        break
        except OSError:
            unreadable += 1
            continue
        looked += done or bool(kinds)
        if kinds:
            found.append({"file": path, "lines": len(lines), "kinds": [KINDS[k] for k in sorted(kinds)]})
        if not done:
            return {"files": looked, "chats": chats, "findings": found, "not_reached": len(todo) - n, "unreadable": unreadable}
    return {"files": looked, "chats": chats, "findings": found, "not_reached": 0, "unreadable": unreadable}


def render(result: dict, home: str | None = None) -> str:
    from .recipes import printable
    home = home or os.path.expanduser("~")
    found, late = result["findings"], result["not_reached"]
    out = ["", f"  stuntkey scan --transcripts: looked at {result['files']} "
               f"file{'' if result['files'] == 1 else 's'}: your AI tools' saved chats, newest first, and "
               "stuntkey's own activity log."]
    if found:
        out.append(f"  {len(found)} of them hold{'s' if len(found) == 1 else ''} a key:")
        for f in found[:40]:
            shown = f["file"]
            if shown.startswith(home + os.sep):
                shown = "~" + shown[len(home):]
            out.append(f"    {printable(shown)}")
            out.append(f"      {f['lines']} line{'' if f['lines'] == 1 else 's'}: " + "; ".join(f["kinds"]))
            if f["file"] == own_log(home):
                out.append("      (stuntkey's own log: replace the key, but leave this file where it is)")
        if len(found) > 40:
            out.append(f"    ... and {len(found) - 40} more (--json lists them all)")
        out += ["  What to do, in this order:",
                "    1. Replace each of those keys at the service that issued it. That chat may",
                "       also have been sent to the AI company, and deleting the file does not undo that.",
                "    2. Then delete those chats if you do not need them.",
                "       (Claude Code deletes old chats by itself: the setting is cleanupPeriodDays.)"]
    else:
        out.append("  No key found in them.")
    if not result.get("chats", 1):
        out.append("  No saved chats are where Claude Code, Codex and Gemini keep them, so this says nothing about chats.")
    if late:
        out.append(f"  NOT LOOKED AT, or only in part: {late} older file{'' if late == 1 else 's'} (time limit). "
                   "Give it longer with --seconds 600.")
    if result["unreadable"]:
        out.append(f"  Could not be opened: {result['unreadable']}")
    return "\n".join(out) + "\n"


def cmd(args, out=None) -> int:
    """Exit 1 when a key was found, 2 when nothing was found but not everything was read, else 0."""
    out = out or sys.stdout
    seconds = getattr(args, "seconds", None)
    seconds = SECONDS if seconds is None else seconds
    if not seconds > 0:                          # (nan too: no limit would ever be reached)
        print("error: --seconds needs a number above 0.", file=sys.stderr)
        return 2
    from .scrub import FingerprintLocked
    try:
        result = scan(seconds=seconds)
    except FingerprintLocked as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    out.write(json.dumps({"transcripts": result}, indent=2) + "\n" if getattr(args, "json", False)
              else render(result))
    if result["findings"]:
        return 1
    return 2 if result["not_reached"] or result["unreadable"] else 0
