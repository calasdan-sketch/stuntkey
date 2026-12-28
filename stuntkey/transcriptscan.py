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
part of the key. Apart from those, a WARNING for the start of a stored key whose
end was cut off (scrub.KeyStarts: compared with the keys in the keychain while
this runs; the lines are named, the characters never).

Newest first, within a time limit: a year of chats can be gigabytes. What was
not reached is said, and then a clean result is not a clean result (exit 2,
like `stuntkey scan`). The same goes for a file of a kind this does not read
(counted as skipped), one that could not be opened, and a packed one that
unpacks to more than UNPACKED. .gz is read; .zst only where Python itself can
unpack it (3.14 and newer).

The report says between which days the files read were last changed (the files' own
times, not the dates of the chats in them), and what happened to every file found, each
counted once, so the numbers add up to the total (OUTCOMES). A link is counted, never
followed, and makes the result partial.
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
# what happened to each file found: every file is in exactly one of these, so they add up to "found"
OUTCOMES = ("read_in_full", "size_cap", "time_limit", "kind_not_read", "could_not_be_opened",
            "link_not_followed")
# the words for each outcome in the sum line of the report ("5 files found = 3 read in full + ...")
OUTCOME_WORDS = {"read_in_full": "read in full", "size_cap": "only the first {mb} MB read",
                 "time_limit": "stopped by the time limit", "kind_not_read": "of a kind not read",
                 "could_not_be_opened": "could not be opened", "link_not_followed": "link{s} not followed"}
COUNTS_WRONG = ("INTERNAL ERROR: the counts of the files found do not add up, so they are not shown "
                "(what was found is). This is a bug in stuntkey: please report it.")
CUT_LINES_SHOWN = 20     # line numbers given for one file's cut-off keys (--json has the count of all)
CUT_NOT_CHECKED = "the keychain did not answer"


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
    is added to `tally`: "skipped" (a kind of file not read; a pipe or a device is left out),
    "unreadable" (a file or a folder that could not be looked at; "folders" counts the folders
    among them), "links" (a link to a file) and "folder_links" (a link to a folder: what is in
    it is not counted)."""
    return [p for _t, p in records(folders, tally)]


def records(folders, tally: dict | None = None) -> list:
    """files(), as (modification time, path)."""
    tally = {} if tally is None else tally
    for name in ("skipped", "unreadable", "folders", "links", "folder_links"):
        tally.setdefault(name, 0)

    def lost(error):
        if not isinstance(error, FileNotFoundError):      # a tool that is not installed
            tally["unreadable"] += 1
            tally["folders"] += 1

    out = []
    for folder in folders:
        for root, dirs, names in os.walk(folder, onerror=lost):
            linked = [d for d in dirs if os.path.islink(os.path.join(root, d))]
            tally["folder_links"] += len(linked)
            dirs[:] = [d for d in dirs if d not in linked]
            for name in names:
                path = os.path.join(root, name)
                try:
                    info = os.lstat(path)
                except OSError:
                    tally["unreadable"] += 1
                    continue
                if stat.S_ISLNK(info.st_mode):              # not followed, but counted
                    tally["links"] += 1
                    continue
                if not stat.S_ISREG(info.st_mode):         # a pipe or a device: nothing kept in it
                    continue
                if _reads(name):
                    out.append((info.st_mtime, path))
                else:
                    tally["skipped"] += 1
    return sorted(out, reverse=True)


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


def _most(into: dict, hits: dict) -> None:
    """Keep, for each stored key, the most of its characters seen (scrub.KeyStarts.lines)."""
    for what, seen in hits.items():
        into[what] = max(into.get(what, 0), seen)


def _day(when: float | None) -> str | None:
    return None if when is None else time.strftime("%Y-%m-%d", time.localtime(when))


def scan(home: str | None = None, project: str | None = None, seconds: float = SECONDS, environ=None,
         starts=None) -> dict:
    """{"files": looked at, "chats": saved chats there are, "findings": [{file, lines, kinds}],
    "not_reached": n, "skipped": n, "cut": n, "unreadable": n} as before 0.9.12, and:
    "found": every file found; "outcomes": what happened to each of them (OUTCOMES), counted once
    each, so they add up to "found"; "time_limit_in_part": of those stopped by the time limit, the
    one that was being read; "damaged_part_way": of those that could not be opened, the ones that
    broke after their start was read; "folders_not_opened": folders that could not be listed (the
    files in them are not in "found"); "folder_links_not_followed": links to folders (not followed,
    so what is in them is not in "found"); "read": {"files", "from", "to"}: the files read in full
    or in part, an empty file too, and the days the oldest and the newest of them were last
    changed (file times, not the dates of the chats in them); "partial": not everything was read (exit 2
    when nothing was found); "cut_short": [{file, lines, line_numbers, kinds, note}], the start
    of a stored key with its end cut off (a warning, not a finding); "cut_short_keys":
    {"looked_for", "not_in_keychain", "not_checked"} ("not_checked": why the start of a key was not
    looked for at all, such as a keychain that did not answer; the scan is still complete).
    `starts`: a scrub.KeyStarts, else it is read from the keychain."""
    from . import hook, projectmask, scrub
    prints = scrub.load_fingerprints()
    if starts is None:
        try:
            starts = scrub.KeyStarts.from_keychain()
        except scrub.FingerprintLocked:
            # only the warning about a cut-off key needs the keys themselves: the scan goes on
            # without it and says so, and it is still complete (the exit code does not change)
            starts = scrub.KeyStarts.unread(CUT_NOT_CHECKED)
    values = projectmask.env_values(environ) + projectmask.values(project or os.getcwd(), hook.TEMPLATE_SUFFIXES)
    forms = {f.decode("utf-8", "replace") for v in values for f in scrub.forms(v)}
    forms |= {json.dumps(f)[1:-1] for f in forms}            # as a JSON record spells it
    # perf_counter, not monotonic: on Windows monotonic moves in steps of about 16 ms, so a short
    # limit was not seen to have passed and the scan said "clean" for chats it had not read
    until = time.perf_counter() + seconds
    tally: dict = {}
    todo = records(roots(home, environ), tally)
    chats = len(todo)
    log = own_log(home)
    if os.path.isfile(log):
        try:
            todo.insert(0, (os.stat(log).st_mtime, log))
        except OSError:
            todo.insert(0, (None, log))
    broken = (OSError, EOFError, zlib.error) + ((zstd.ZstdError,) if zstd else ())
    found, cut_short, looked, cut = [], [], 0, 0
    outcomes = dict.fromkeys(OUTCOMES, 0)
    outcomes["kind_not_read"] = tally["skipped"]
    unseen = tally["unreadable"] - tally["folders"]          # files that could not even be looked at
    outcomes["could_not_be_opened"] = unseen
    outcomes["link_not_followed"] = tally["links"]
    read_times: list = []
    stopped = {"at": None, "in_part": 0}
    damaged = [0]                           # of could_not_be_opened: broken part-way, the start was read

    def result() -> dict:
        late = 0 if stopped["at"] is None else len(todo) - stopped["at"]
        outcomes["time_limit"] = late
        partial = bool(late or tally["skipped"] or cut or tally["unreadable"] or tally["links"]
                       or tally["folder_links"])
        dated = [t for t in read_times if t is not None]
        return {"files": looked, "chats": chats, "findings": found, "not_reached": late,
                "skipped": tally["skipped"], "cut": cut, "unreadable": tally["unreadable"],
                "found": len(todo) + tally["skipped"] + unseen + tally["links"],
                "outcomes": dict(outcomes), "time_limit_in_part": stopped["in_part"],
                "damaged_part_way": damaged[0], "folders_not_opened": tally["folders"],
                "folder_links_not_followed": tally["folder_links"],
                "read": {"files": len(read_times), "from": _day(min(dated)) if dated else None,
                         "to": _day(max(dated)) if dated else None},
                "partial": partial, "cut_short": cut_short,
                "cut_short_keys": {"looked_for": starts.keys, "not_in_keychain": starts.missing,
                                   "not_checked": starts.not_checked}}

    for n, (mtime, path) in enumerate(todo):
        if time.perf_counter() >= until:
            stopped["at"] = n
            return result()
        kinds: set = set()
        lines: set = set()
        starts_at: dict = {}
        done, failed, cap, began = True, False, None, False
        try:
            handle, cap = _open(path)
            with handle as f:
                for first, text in _pieces(f):
                    began = True
                    if _hits(text, prints, forms):
                        for number, line in enumerate(text.split("\n"), first):
                            hit = _hits(line, prints, forms)
                            kinds |= hit
                            if hit:
                                lines.add(number)
                    if starts:
                        for number, how in starts.lines(text, first).items():
                            _most(starts_at.setdefault(number, {}), how)
                    if time.perf_counter() >= until:
                        done = False
                        break
        except broken:
            failed = True
        short = cap is not None and cap.cut
        cut += short
        looked += bool(kinds) or (done and not failed and not short)
        if began or not failed:                   # read, in full or in part (an empty file is read in full)
            read_times.append(mtime)
        if kinds:
            found.append({"file": path, "lines": len(lines), "kinds": [KINDS[k] for k in sorted(kinds)]})
        starts_at = {k: v for k, v in starts_at.items() if k not in lines}     # a whole key is a finding
        if starts_at:
            numbers = sorted(starts_at)
            merged: dict = {}
            for how in starts_at.values():
                _most(merged, how)
            cut_short.append({"file": path, "lines": len(numbers), "line_numbers": numbers[:CUT_LINES_SHOWN],
                              "kinds": scrub.cut_labels(merged), "note": scrub.CUT_PLAIN_ONLY})
        if not done:                              # the time ran out inside this file
            stopped["at"], stopped["in_part"] = n, 1
            return result()
        if failed:
            tally["unreadable"] += 1
            outcomes["could_not_be_opened"] += 1
            damaged[0] += began
        elif short:
            outcomes["size_cap"] += 1
        else:
            outcomes["read_in_full"] += 1
    return result()


def _s(n: int) -> str:
    return "" if n == 1 else "s"


def _numbers(numbers: list, total: int) -> str:
    """"line 14", "lines 3, 9 and 40", "lines 3, 9, 40 ... (52 lines)"."""
    if total == 1:
        return f"line {numbers[0]}"
    if total > 8:
        return "lines " + ", ".join(str(n) for n in numbers[:8]) + f" ... ({total:,} lines)"
    return "lines " + ", ".join(str(n) for n in numbers[:-1]) + f" and {numbers[-1]}"


def render(result: dict, home: str | None = None) -> str:
    from .recipes import printable
    home = home or os.path.expanduser("~")
    found, late = result["findings"], result["not_reached"]

    def shown(path):
        return printable("~" + path[len(home):] if path.startswith(home + os.sep) else path)
    read = result.get("read") or {"files": result["files"], "from": None, "to": None}
    n = read["files"]
    if n and read["from"] and read["to"] != read["from"]:
        what = f"{n:,} files, last changed between {read['from']} and {read['to']}"
    elif n and read["from"]:
        what = f"{n:,} file{_s(n)}, {'all ' if n > 1 else ''}last changed on {read['from']}"
    else:
        what = f"{n:,} file{_s(n)}"
    out = ["", f"  stuntkey scan --transcripts: read {what}: "
               "your AI tools' saved chats, newest first, and stuntkey's own activity log."]
    partial = result.get("partial", bool(late or result["skipped"] or result["cut"] or result["unreadable"]))
    if found:
        out.append(f"  {len(found)} of them hold{'s' if len(found) == 1 else ''} a key:")
        for f in found[:40]:
            out.append(f"    {shown(f['file'])}")
            out.append(f"      {f['lines']} line{_s(f['lines'])}: " + "; ".join(f["kinds"]))
            if f["file"] == own_log(home):
                out.append("      (stuntkey's own log: replace the key, but leave this file where it is)")
        if len(found) > 40:
            out.append(f"    ... and {len(found) - 40} more (--json lists them all)")
        out += ["  What to do, in this order:",
                "    1. Replace each of those keys at the service that issued it. That chat may",
                "       also have been sent to the AI company, and deleting the file does not undo that.",
                "    2. Then delete those chats if you do not need them.",
                "       (Claude Code deletes old chats by itself: the setting is cleanupPeriodDays.)"]
        if partial:
            out.append("  PARTIAL: not every file was read (see below), so there may be more.")
    else:
        out.append("  No key found in them." + (" PARTIAL: not every file was read (see below), so this "
                                                "does not mean there is none." if partial else ""))
    cut_short = result.get("cut_short") or []
    if cut_short:
        out.append(f"  WARNING: {len(cut_short)} file{_s(len(cut_short))} "
                   f"hold{'s' if len(cut_short) == 1 else ''} the START of a stored key whose end was cut off. "
                   "It is not the whole key, so it is not counted as one, but most of the key may be there:")
        for f in cut_short[:40]:
            out.append(f"    {shown(f['file'])}")
            out.append(f"      {_numbers(f['line_numbers'], f['lines'])}: " + "; ".join(f["kinds"]))
        if len(cut_short) > 40:
            out.append(f"    ... and {len(cut_short) - 40} more (--json lists them all)")
        out += ["    " + cut_short[0]["note"],
                "    If more of a key is there than a short hint, replace that key at the service that issued it."]
    keys = result.get("cut_short_keys") or {}
    if keys.get("not_checked"):
        out.append(f"  The start of a stored key whose end was cut off was not looked for: {keys['not_checked']}.")
    missing = keys.get("not_in_keychain", 0)
    if missing:
        out.append(f"  The start of {missing} stored key{_s(missing)} was not looked for: "
                   f"{'it is' if missing == 1 else 'they are'} not in the keychain.")
    if not (result.get("chats", 1) or result["skipped"] or result["unreadable"]):
        out.append("  No saved chats are where Claude Code, Codex and Gemini keep them, so this says nothing about chats.")
    total, o = result.get("found"), result.get("outcomes")
    if not adds_up(result):
        out.append("  " + COUNTS_WRONG)          # a wrong sum is not shown as if it were right
        return "\n".join(out) + "\n"
    if total is not None and o is not None:
        lead = "    "
        if not total:
            pass                              # "No saved chats" above says it, or a folder line below
        elif o["read_in_full"] == total:
            out.append(f"  Found {total:,} file{_s(total)}, {'all ' if total > 1 else ''}read in full.")
        else:
            # only the outcomes that happened; each is counted once, so the sum is the total
            terms = " + ".join(f"{o[k]:,} " + OUTCOME_WORDS[k].format(mb=UNPACKED // (1024 * 1024), s=_s(o[k]))
                               for k in OUTCOMES if o.get(k))
            out.append(f"  {total:,} file{_s(total)} found = {terms}. Each is counted once:")
            out.append(f"{lead}Read in full: {o['read_in_full']:,}")
    else:                                     # a result from before 0.9.12
        o, lead = {"size_cap": result["cut"], "time_limit": late, "kind_not_read": result["skipped"],
                   "could_not_be_opened": result["unreadable"]}, "  "
    if o["size_cap"]:
        out.append(f"{lead}Only the first {UNPACKED // (1024 * 1024)} MB looked at, once unpacked: "
                   f"{o['size_cap']:,} file{_s(o['size_cap'])}")
    if o["time_limit"]:
        part = result.get("time_limit_in_part", 0)
        how = f": {part} read in part, {late - part:,} not reached" if part else ""
        out.append(f"{lead}NOT LOOKED AT, or only in part: {late:,} older file{_s(late)} (time limit{how}). "
                   "Give it longer with --seconds 600.")
    if o["kind_not_read"]:
        k = o["kind_not_read"]
        out.append(f"{lead}NOT LOOKED AT: {k:,} file{_s(k)} of a kind "
                   f"this does not read{'' if zstd else ' (.zst needs Python 3.14 or newer)'}. "
                   "A key in one of them would not be found.")
    if o["could_not_be_opened"]:
        broke = result.get("damaged_part_way", 0)
        out.append(f"{lead}Could not be opened: {o['could_not_be_opened']:,}" + (
            f" ({broke:,} of them {'was' if broke == 1 else 'were'} damaged part-way; what came before "
            "the damage was read)" if broke else ""))
    links = o.get("link_not_followed", 0)
    if links:
        out.append(f"{lead}NOT LOOKED AT: {links:,} link{_s(links)} to a file (links are not followed). "
                   "A key in the file a link points to is not found here.")
    folder_links = result.get("folder_links_not_followed", 0)
    if folder_links:
        out.append(f"  NOT LOOKED AT: {folder_links} link{_s(folder_links)} to a folder (links are not "
                   f"followed), so the files in {'it are' if folder_links == 1 else 'them are'} not counted above.")
    folders = result.get("folders_not_opened", 0)
    if folders:
        out.append(f"  NOT LOOKED AT: {folders} folder{_s(folders)} could not be opened, so the files in "
                   f"{'it are' if folders == 1 else 'them are'} not counted above.")
    return "\n".join(out) + "\n"


def adds_up(result: dict) -> bool:
    """Do the outcomes add up to the files found? (A result from before 0.9.12 has none.)"""
    o = result.get("outcomes")
    return o is None or (set(o) <= set(OUTCOMES) and sum(o.values()) == result.get("found"))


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
    wrong = not adds_up(result)
    if wrong:
        # a counter missed in one branch: said, and the numbers are not trusted, but a key that
        # was found is still reported (and still exits 1)
        print(f"internal error: the {result.get('found')} files found and the "
              f"{sum((result.get('outcomes') or {}).values())} counted in their outcomes do not add up. "
              "This is a bug in stuntkey: please report it.", file=sys.stderr)
    out.write(json.dumps({"transcripts": result}, indent=2) + "\n" if getattr(args, "json", False)
              else render(result))
    if result["findings"]:
        return 1
    return 2 if wrong or result["partial"] else 0
