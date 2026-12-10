"""Canary keys: fake keys planted where only a snooping or hijacked agent looks.

`stuntkey canary plant FILE` appends a few realistic-looking but FAKE keys to a file you
choose (opt-in; the old file is copied first). Only a salted fingerprint of each fake key is
kept, in ~/.stuntkey/canary.json. If one of them ever shows up in a request through the proxy
or the MCP broker, in a hook payload, or as the "key" a program presents, StuntKey writes an
activity-log line (result `canary-hit`), a notice (`stuntkey caps show`), and a line in
canary-hits.jsonl, and the proxy / broker refuse the request.

API for other modules (the hook): `canary.is_canary(text)` -> bool (fast; False when nothing
is planted) and `canary.check_and_report(text, where)` -> bool (is_canary plus the notice).

Honest limits: a canary only catches an agent that READS the file and then USES or REPEATS
the fake key through something stuntkey sees. It does not stop an agent that copies the file
elsewhere. The fake keys are shaped like real ones, so `stuntkey scan` and GitHub push
protection may flag the planted file: that is expected, keep it out of commits.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import secrets
import stat
import time
import urllib.parse

STATE = "canary.json"
HITS = "canary-hits.jsonl"
MAX_HITS_BYTES = 1_000_000
BEGIN = "# --- stuntkey:canary:begin ---"
END = "# --- stuntkey:canary:end ---"
_ALNUM = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
_WORD = re.compile(r"[A-Za-z0-9_\-]{16,}")
SHAPES = {
    "openai": ("OPENAI_API_KEY", lambda: "sk-proj-" + _rand(48)),
    "anthropic": ("ANTHROPIC_API_KEY", lambda: "sk-ant-api03-" + _rand(80, _ALNUM + "-_") + "AA"),
    "github": ("GITHUB_TOKEN", lambda: "ghp_" + _rand(36)),
    "stripe": ("STRIPE_SECRET_KEY", lambda: "sk_test_" + _rand(24)),
}


def _rand(n: int, alphabet: str = _ALNUM) -> str:
    return "".join(secrets.choice(alphabet) for _ in range(n))


def _home(home):
    if home:
        return home
    return os.path.join(os.path.expanduser("~"), ".stuntkey")


def _fp(salt: str, token: str) -> str:
    return hashlib.sha256((salt + token).encode()).hexdigest()[:32]


_cache: dict = {}


def _state(home: str) -> dict:
    path = os.path.join(home, STATE)
    try:
        st = os.stat(path)
    except OSError:
        return {}
    sig = (path, st.st_mtime_ns, st.st_size)
    if _cache.get("sig") == sig:
        return _cache["doc"]
    try:
        with open(path, encoding="utf-8") as f:
            doc = json.load(f)
        doc = doc if isinstance(doc, dict) and isinstance(doc.get("tokens"), dict) else {}
    except (OSError, ValueError):
        doc = {}
    _cache["sig"], _cache["doc"] = sig, doc
    return doc


def _save(home: str, doc: dict) -> None:
    from .store import write_private
    os.makedirs(home, exist_ok=True)
    write_private(os.path.join(home, STATE), json.dumps(doc, indent=2, sort_keys=True) + "\n")
    _cache.clear()


_ZERO_WIDTH = re.compile("[\u00ad\u200b-\u200f\u2028-\u202e\u2060-\u2064\ufeff]")
_ESCAPES = re.compile(r"\\u([0-9a-fA-F]{4})|\\x([0-9a-fA-F]{2})")
_SPLITTERS = re.compile(r"[\"'`\\+]")
_B64_RUN = re.compile(r"[A-Za-z0-9+/_-]{20,}={0,2}")
_HEX_RUN = re.compile(r"(?:[0-9a-fA-F]{2}){16,}")
MAX_SCAN = 64 * 1024 * 1024          # a text longer than this is read in full too, up to here
MAX_DECODE = 8 * 1024 * 1024         # bytes of base64 / hex decoded per text, all runs together
MAX_RUNS = 400


def _unescape(m) -> str:
    return chr(int(m.group(1) or m.group(2), 16))


def _fold(text: str) -> str:
    """The text with the usual disguises undone: full-width and other compatibility forms,
    zero-width and soft-hyphen characters, \\uXXXX and \\xXX escapes, and the quotes, `+`
    and backslashes people put between the pieces of a split string."""
    if not text.isascii():
        import unicodedata
        text = unicodedata.normalize("NFKC", text)
        text = _ZERO_WIDTH.sub("", text)
    if "\\" in text:
        text = _ESCAPES.sub(_unescape, text)
    return _SPLITTERS.sub("", text)


def _hit_in(blob: str, salt: str, known: dict, shapes: set, seen: set) -> bool:
    for w in _WORD.findall(blob):
        if w in seen:
            continue
        seen.add(w)
        if _fp(salt, w) in known or _fp(salt, w.lower()) in known:
            return True
    if shapes:
        low = blob.lower()
        for pre, n in shapes:
            i, tries = low.find(pre), 0
            while i >= 0 and tries < 500:
                cand = blob[i:i + n]
                if len(cand) == n and (_fp(salt, cand) in known or _fp(salt, cand.lower()) in known):
                    return True
                i, tries = low.find(pre, i + 1), tries + 1
    return False


def _decoded_views(blob: str, budget: list):
    """Text found by decoding the base64 and hex runs of `blob` (at the four starting offsets)."""
    runs = 0
    for m in _B64_RUN.finditer(blob):
        runs += 1
        if runs > MAX_RUNS or budget[0] <= 0:
            break
        run = m.group(0)[:max(budget[0], 0) + 8].rstrip("=").replace("-", "+").replace("_", "/")
        for off in range(4):
            piece = run[off:]
            rem = len(piece) % 4
            piece = piece[:-1] if rem == 1 else piece + "=" * (4 - rem) if rem else piece
            if len(piece) < 16:
                continue
            budget[0] -= len(piece)
            try:
                yield base64.b64decode(piece).decode("latin-1")
            except (ValueError, TypeError):
                pass
    runs = 0
    for m in _HEX_RUN.finditer(blob):
        runs += 1
        if runs > MAX_RUNS or budget[0] <= 0:
            break
        run = m.group(0)[:max(budget[0], 0) // 2 * 2 + 2]
        budget[0] -= len(run)
        try:
            yield bytes.fromhex(run).decode("latin-1")
        except ValueError:
            pass


def is_canary(text, home: str | None = None) -> bool:
    """Does `text` hold a planted fake key: as it is, in either case, URL-encoded (twice),
    base64 or hex, split by quotes or `+`, with zero-width characters or escapes in it, in
    full-width letters? False fast when nothing is planted. (A key split over two separate
    fields, or any other cipher, is not found: a canary is a tripwire, not a guarantee.)"""
    if not text:
        return False
    doc = _state(_home(home))
    if not doc:
        return False
    if isinstance(text, (bytes, bytearray)):
        text = bytes(text).decode("latin-1")
    salt, known = doc.get("salt", ""), doc["tokens"]
    shapes = {(v["pre"].lower(), v["len"]) for v in known.values()
              if isinstance(v, dict) and isinstance(v.get("pre"), str) and isinstance(v.get("len"), int)
              and 8 <= v["len"] <= 400}
    text = text[:MAX_SCAN]
    seen: set = set()
    views, last = [], None
    t1 = urllib.parse.unquote(text) if "%" in text else text
    t2 = urllib.parse.unquote(t1) if "%" in t1 else t1
    for blob in (text, t1, t2):
        if blob is not last:
            views.append(blob)
        last = blob
    folded = []
    for blob in views:
        f = _fold(blob)
        if f != blob:
            folded.append(f)
    budget = [MAX_DECODE]
    for blob in views + folded:
        if _hit_in(blob, salt, known, shapes, seen):
            return True
    for blob in folded[-1:] + views[-1:]:
        for dec in _decoded_views(blob, budget):
            if _hit_in(dec, salt, known, shapes, seen) or _hit_in(_fold(dec), salt, known, shapes, seen):
                return True
            for dec2 in _decoded_views(dec, budget):
                if _hit_in(dec2, salt, known, shapes, seen):
                    return True
    return False


def check_and_report(text, where: str, home: str | None = None, audit=None,
                     service: str | None = None, notify=None) -> bool:
    """is_canary, and on a hit: a line in canary-hits.jsonl, an activity-log line (when
    an audit log is given) and `notify(home, text)` (callers pass caps.notice; this
    module imports nothing from stuntkey that could loop back). Never raises.
    Returns True on a hit."""
    try:
        home = _home(home)
        if not is_canary(text, home):
            return False
    except Exception:
        return False
    try:
        if notify is not None:
            notify(home, f"A planted canary key showed up in {where}. Something read a decoy "
                         "key and used or repeated it. See `stuntkey canary status`.")
        os.makedirs(home, exist_ok=True)
        hits = os.path.join(home, HITS)
        if not os.path.exists(hits) or os.path.getsize(hits) < MAX_HITS_BYTES:   # a loop must not fill the disk
            with open(hits, "a", encoding="utf-8") as f:
                f.write(json.dumps({"at": int(time.time()), "where": str(where)[:60]}) + "\n")
    except Exception:
        pass
    if audit is not None:
        try:
            audit.write({"service": service or "(canary)", "method": "-", "host": "-",
                         "path": "", "status": 0, "bytes": 0, "result": "canary-hit", "ms": 0})
        except Exception:
            pass
    return True


def guard(parts, where: str, home: str | None = None, audit=None, service=None,
          notify=None) -> None:
    """Raise BrokerError when any of `parts` (text or bytes) holds a canary."""
    from .brokererror import BrokerError
    for p in parts:
        if p and check_and_report(p, where, home, audit, service, notify):
            raise BrokerError("A decoy key planted by `stuntkey canary` was used in this request, "
                              "so nothing was sent. The person has been told.", 5)


# ---- planting ----------------------------------------------------------------------

def plant(path: str, services=None, home: str | None = None, dry_run: bool = False,
          out=None) -> int:
    import sys
    out = out or sys.stdout
    home = _home(home)
    path = os.path.abspath(path)
    if os.path.islink(path):
        out.write(f"{path} is a link; choose the real file.\n")
        return 1
    for p in {path, os.path.realpath(path)}:         # a folder link that leads into our own folder counts
        for h in {os.path.abspath(home), os.path.realpath(home)}:
            try:
                inside = os.path.commonpath([os.path.normcase(p), os.path.normcase(h)]) == os.path.normcase(h)
            except ValueError:                        # another drive
                inside = False
            if inside:
                out.write("Not inside StuntKey's own folder.\n")
                return 1
    old = ""
    existed = os.path.lexists(path)
    if existed:
        if not os.path.isfile(path):
            out.write(f"{path} is not a plain file.\n")
            return 1
        try:
            with open(path, encoding="utf-8", newline="") as f:
                old = f.read()
        except (OSError, UnicodeDecodeError):
            out.write(f"{path} cannot be read as text.\n")
            return 1
    if BEGIN in old:
        out.write(f"{path} already holds planted decoys; nothing changed.\n")
        return 0
    names = list(services or SHAPES)
    bad = [s for s in names if s not in SHAPES]
    if bad:
        out.write(f"Unknown service {bad[0]}; choose from {', '.join(SHAPES)}.\n")
        return 1
    doc = dict(_state(home)) or {"salt": secrets.token_hex(8), "tokens": {}}
    doc.setdefault("tokens", {})
    lines, planted = [BEGIN], {}
    for s in names:
        var, make = SHAPES[s]
        tok = make()
        lines.append(f"{var}={tok}")
        info = {"service": s, "file": path, "at": int(time.time()), "pre": tok[:6], "len": len(tok),
                "nl": bool(old and not old.endswith("\n")), "created": not existed}
        planted[_fp(doc["salt"], tok)] = info
        planted[_fp(doc["salt"], tok.lower())] = dict(info, ci=True)     # the same key in any letter case
    lines.append(END)
    eol = "\r\n" if "\r\n" in old else "\n"
    block = (eol if old and not old.endswith("\n") else "") + eol.join(lines) + eol
    if dry_run:
        out.write(f"Would append to {path}:\n" + re.sub(r"=\S+", "=<fake key>", block))
        return 0
    if old:
        import shutil
        shutil.copy2(path, f"{path}.stuntkey-bak-{time.strftime('%Y%m%d-%H%M%S')}")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags, 0o600)
    except OSError:
        out.write(f"{path} could not be opened for writing (is it a link or not a plain file?).\n")
        return 1
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            out.write(f"{path} is not a plain file.\n")
            return 1
        with os.fdopen(fd, "ab", closefd=False) as f:
            f.write(block.encode("utf-8"))
    finally:
        os.close(fd)
    doc["tokens"].update(planted)
    _save(home, doc)
    out.write(f"Planted {len(names)} decoy keys ({', '.join(names)}) in {path}. Keep this file "
              "out of git: scanners will see the keys as real.\n")
    return 0


def status(home: str | None = None) -> dict:
    home = _home(home)
    doc = _state(home)
    hits = []
    try:
        with open(os.path.join(home, HITS), encoding="utf-8") as f:
            hits = [json.loads(x) for x in f.read().splitlines()[-20:] if x.strip()]
    except (OSError, ValueError):
        pass
    return {"planted": [{"service": v.get("service"), "file": v.get("file"), "at": v.get("at")}
                        for v in (doc.get("tokens") or {}).values() if isinstance(v, dict) and not v.get("ci")],
            "hits": hits}


def forget(home: str | None = None, out=None) -> int:
    """Stop watching, and remove the planted block from each file."""
    import sys
    out = out or sys.stdout
    home = _home(home)
    doc = _state(home)
    vals = [v for v in (doc.get("tokens") or {}).values() if isinstance(v, dict) and v.get("file")]
    files = {v["file"] for v in vals}
    for p in files:
        lead = any(v.get("nl") for v in vals if v["file"] == p)
        made = any(v.get("created") for v in vals if v["file"] == p)
        try:
            if os.path.islink(p) or not os.path.isfile(p):
                raise OSError("not a plain file")
            fd = os.open(p, os.O_RDWR | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
            try:
                if not stat.S_ISREG(os.fstat(fd).st_mode):
                    raise OSError("not a plain file")
                with os.fdopen(fd, "r+b", closefd=False) as f:
                    t = f.read().decode("utf-8")
                    t2 = re.sub((r"\r?\n" if lead else "") + re.escape(BEGIN) + r".*?" + re.escape(END) + r"(?:\r?\n)?",
                                "", t, flags=re.S)
                    if t2 != t:
                        f.seek(0)
                        f.truncate()
                        f.write(t2.encode("utf-8"))
            finally:
                os.close(fd)
            if made and not t2:
                os.unlink(p)
        except (OSError, UnicodeDecodeError):
            out.write(f"Could not clean {p}; remove the stuntkey:canary block by hand.\n")
    try:
        os.unlink(os.path.join(home, STATE))
    except OSError:
        pass
    _cache.clear()
    out.write("Canaries removed.\n")
    return 0


def main(argv, out=None, home: str | None = None) -> int:
    """stuntkey canary plant FILE [--services a,b] [--dry-run] | status | forget"""
    import sys
    out = out or sys.stdout
    argv = list(argv)
    if not argv or argv[0] not in ("plant", "status", "forget"):
        out.write("usage: stuntkey canary plant FILE [--services openai,github] [--dry-run] | "
                  "status | forget\n")
        return 2
    cmd, rest = argv[0], argv[1:]
    if cmd == "plant":
        services, dry, files = None, False, []
        i = 0
        while i < len(rest):
            if rest[i] == "--services" and i + 1 < len(rest):
                services = [s for s in rest[i + 1].split(",") if s]
                i += 1
            elif rest[i] == "--dry-run":
                dry = True
            else:
                files.append(rest[i])
            i += 1
        if len(files) != 1:
            out.write("Name exactly one file to plant in.\n")
            return 2
        return plant(files[0], services, home=home, dry_run=dry, out=out)
    if cmd == "forget":
        return forget(home, out=out)
    st = status(home)
    if not st["planted"]:
        out.write("No canaries planted. `stuntkey canary plant FILE` adds some.\n")
        return 0
    for p in st["planted"]:
        out.write(f"  {p['service']}: {p['file']}\n")
    out.write(f"{len(st['hits'])} hit(s) recorded" + (" (latest below)" if st["hits"] else "") + "\n")
    for h in st["hits"][-5:]:
        out.write(f"  {time.strftime('%Y-%m-%d %H:%M', time.localtime(h.get('at', 0)))}  in {h.get('where')}\n")
    return 0
