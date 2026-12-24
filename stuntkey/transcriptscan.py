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
like `stuntkey scan`). The same goes for a file of a kind this does not read
(counted as skipped), one that could not be opened, and a packed one that
unpacks to more than UNPACKED. .gz is read; .zst only where Python itself can
unpack it (3.14 and newer).
"""
from __future__ import annotations

import gzip
import io
import json
import os
import stat
import sys
import time
import zlib

try:
    from compression import zstd          # Python 3.14 and newer
except ImportError:
    zstd = None

SECONDS = 60.0
CHUNK = 262_144                # characters checked at a time, whole lines only
SUFFIXES = (".jsonl", ".json", ".txt", ".log", ".md")
UNPACKED = 256 * 1024 * 1024   # bytes read out of one packed file, however small it is on disk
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


def _reads(name: str) -> bool:
    name = name.lower()
    return name.endswith(SUFFIXES + (".gz",)) or (zstd is not None and name.endswith(".zst"))


def files(folders, tally: dict | None = None) -> list:
    """Every record under the folders, newest first, links not followed. What is left out
    is added to `tally`: "skipped" (a kind of file not read) and "unreadable" (a file or
    a folder that could not be looked at)."""
    tally = {} if tally is None else tally
    tally.setdefault("skipped", 0)
    tally.setdefault("unreadable", 0)

    def lost(error):
        if not isinstance(error, FileNotFoundError):      # a tool that is not installed
            tally["unreadable"] += 1

    out = []
    for folder in folders:
        for root, dirs, names in os.walk(folder, onerror=lost):
            dirs[:] = [d for d in dirs if not os.path.islink(os.path.join(root, d))]
            for name in names:
                path = os.path.join(root, name)
                try:
                    info = os.lstat(path)
                except OSError:
                    tally["unreadable"] += 1
                    continue
                if not stat.S_ISREG(info.st_mode):         # a link, a pipe or a device
                    continue
                if _reads(name):
                    out.append((info.st_mtime, path))
                else:
                    tally["skipped"] += 1
    return [p for _t, p in sorted(out, reverse=True)]


class _Capped(io.RawIOBase):
    """The first `left` bytes of an unpacking stream. `cut` says there was more."""

    def __init__(self, raw, left: int):
        self.raw, self.left, self.cut = raw, left, False

    def readable(self):
        return True

    def readinto(self, buffer):
        if self.left <= 0:
            self.cut = self.cut or bool(self.raw.read(1))
            return 0
        data = self.raw.read(min(len(buffer), self.left))
        buffer[:len(data)] = data
        self.left -= len(data)
        return len(data)

    def close(self):
        self.raw.close()
        super().close()


def _open(path: str):
    """(text handle, the cap on it, or None for a file that is not packed)."""
    low = path.lower()
    if low.endswith(".gz"):
        packed = gzip.GzipFile(path, "rb")
    elif zstd is not None and low.endswith(".zst"):
        packed = zstd.ZstdFile(path, "rb")
    else:
        return open(path, encoding="utf-8", errors="replace"), None
    cap = _Capped(packed, UNPACKED)
    return io.TextIOWrapper(io.BufferedReader(cap), encoding="utf-8", errors="replace"), cap


def _pieces(handle):
    """(first line number, whole lines up to CHUNK characters). A longer line comes in
    parts that overlap, so a key cut by the edge of one part is whole in the next."""
    first, held, size, number = 1, [], 0, 0
    lines, stopped = iter(handle), None
    while True:
        try:
            line = next(lines)
        except StopIteration:
            break
        except Exception as e:                 # noqa: BLE001 - raised again below
            stopped = e                        # a damaged file: the lines before that are looked at first
            break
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
    if stopped is not None:
        raise stopped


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
    "not_reached": n, "skipped": n, "cut": n, "unreadable": n}"""
    from . import hook, projectmask, scrub
    prints = scrub.load_fingerprints()
    values = projectmask.env_values(environ) + projectmask.values(project or os.getcwd(), hook.TEMPLATE_SUFFIXES)
    forms = {f.decode("utf-8", "replace") for v in values for f in scrub.forms(v)}
    forms |= {json.dumps(f)[1:-1] for f in forms}            # as a JSON record spells it
    # perf_counter, not monotonic: on Windows monotonic moves in steps of about 16 ms, so a short
    # limit was not seen to have passed and the scan said "clean" for chats it had not read
    until = time.perf_counter() + seconds
    tally: dict = {}
    todo = files(roots(home, environ), tally)
    chats = len(todo)
    if os.path.isfile(own_log(home)):
        todo.insert(0, own_log(home))
    broken = (OSError, EOFError, zlib.error) + ((zstd.ZstdError,) if zstd else ())
    found, looked, cut = [], 0, 0

    def result(not_reached: int) -> dict:
        return {"files": looked, "chats": chats, "findings": found, "not_reached": not_reached,
                "skipped": tally["skipped"], "cut": cut, "unreadable": tally["unreadable"]}

    for n, path in enumerate(todo):
        if time.perf_counter() >= until:
            return result(len(todo) - n)
        kinds: set = set()
        lines: set = set()
        done, failed, cap = True, False, None
        try:
            handle, cap = _open(path)
            with handle as f:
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
        except broken:
            tally["unreadable"] += 1
            failed = True
        short = cap is not None and cap.cut
        cut += short
        looked += bool(kinds) or (done and not failed and not short)
        if kinds:
            found.append({"file": path, "lines": len(lines), "kinds": [KINDS[k] for k in sorted(kinds)]})
        if not done:
            return result(len(todo) - n)
    return result(0)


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
    if not (result.get("chats", 1) or result["skipped"] or result["unreadable"]):
        out.append("  No saved chats are where Claude Code, Codex and Gemini keep them, so this says nothing about chats.")
    if late:
        out.append(f"  NOT LOOKED AT, or only in part: {late} older file{'' if late == 1 else 's'} (time limit). "
                   "Give it longer with --seconds 600.")
    if result["skipped"]:
        out.append(f"  NOT LOOKED AT: {result['skipped']} file{'' if result['skipped'] == 1 else 's'} of a kind "
                   f"this does not read{'' if zstd else ' (.zst needs Python 3.14 or newer)'}. "
                   "A key in one of them would not be found.")
    if result["cut"]:
        out.append(f"  Only the first {UNPACKED // (1024 * 1024)} MB looked at, once unpacked: "
                   f"{result['cut']} file{'' if result['cut'] == 1 else 's'}")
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
    return 2 if any(result[k] for k in ("not_reached", "skipped", "cut", "unreadable")) else 0
