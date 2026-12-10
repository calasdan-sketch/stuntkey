"""One small design system for terminal output (stdlib only, no stuntkey imports).

The same file is used by scoutvet, so it never imports anything of stuntkey's.

What it gives every screen:

* badge(level): a glyph that differs in SHAPE as well as colour:
      SAFE  [ok] / check     REVIEW  [!!] / !     BLOCKED  [xx] / x     UNKNOWN  [??] / ?
* sixteen-colour ANSI only (default, bold, dim, green, yellow, red, cyan). No blue and no
  bright variants: they cannot be read on a dark or a light background.
* wrap(): prose at min(80, window width) with a hanging indent under the badge.
* report(): the shared layout: title line with the verdict, a rule, one summary line,
  rows, a blank line, `Next:` and (at most) one `Or:`.
* a plain mode (`--plain`, or STUNTKEY_PLAIN=1) for screen readers: no banner, no rule,
  no glyphs, only `LEVEL: sentence` lines, pure ASCII.

Colour is never the only carrier of meaning: every level also has its word and its glyph.
NO_COLOR, TERM=dumb, a pipe, and a Windows console without colour support all turn colour off.
"""
from __future__ import annotations

import os
import sys
import textwrap

ENV_PLAIN = "STUNTKEY_PLAIN"
ENV_ASCII = "STUNTKEY_ASCII"

SAFE, REVIEW, BLOCKED, UNKNOWN = "SAFE", "REVIEW", "BLOCKED", "UNKNOWN"
LEVELS = (SAFE, REVIEW, BLOCKED, UNKNOWN)
ORDER = {BLOCKED: 0, REVIEW: 1, UNKNOWN: 2, SAFE: 3}       # worst first

_GLYPH = {SAFE: ("✓", "[ok]"), REVIEW: ("!", "[!!]"),
          BLOCKED: ("✗", "[xx]"), UNKNOWN: ("?", "[??]")}
_STYLE = {SAFE: "green", REVIEW: "yellow", BLOCKED: "red", UNKNOWN: "dim"}
_CODE = {"bold": "1", "dim": "2", "green": "32", "yellow": "33", "red": "31", "cyan": "36"}
_RESET = "\x1b[0m"

_plain_flag = False
_vt = None


def set_plain(value: bool = True) -> None:
    global _plain_flag
    _plain_flag = bool(value)


def plain() -> bool:
    """Screen-reader mode: set by --plain or STUNTKEY_PLAIN=1."""
    if _plain_flag:
        return True
    return os.environ.get(ENV_PLAIN, "").strip().lower() not in ("", "0", "false", "no")


def _stream(stream):
    return stream if stream is not None else sys.stdout


def _windows_vt() -> bool:
    global _vt
    if _vt is not None:
        return _vt
    ok = True
    if os.name == "nt":
        ok = False
        try:
            import ctypes
            k32 = ctypes.windll.kernel32
            handle = k32.GetStdHandle(-11)
            mode = ctypes.c_uint32()
            if k32.GetConsoleMode(handle, ctypes.byref(mode)):
                ok = bool(mode.value & 0x0004) or bool(k32.SetConsoleMode(handle, mode.value | 0x0004))
        except Exception:               # noqa: BLE001 - no colour is the safe answer
            ok = False
    _vt = ok
    return ok


def use_color(stream=None) -> bool:
    try:
        if plain():
            return False
        env = os.environ
        if env.get("NO_COLOR") or env.get("TERM", "") == "dumb":
            return False
        force = env.get("FORCE_COLOR") or env.get("CLICOLOR_FORCE")
        s = _stream(stream)
        tty = bool(getattr(s, "isatty", lambda: False)())
        if not tty and not (force and force != "0"):
            return False
        return _windows_vt()
    except Exception:                   # noqa: BLE001
        return False


def use_unicode(stream=None) -> bool:
    """True when glyphs and box lines can be shown: a real encoding that has them, not
    TERM=dumb, not STUNTKEY_ASCII=1, not plain mode, not a legacy Windows console."""
    try:
        if plain() or os.environ.get(ENV_ASCII, "").strip() not in ("", "0"):
            return False
        if os.environ.get("TERM", "") == "dumb":
            return False
        enc = getattr(_stream(stream), "encoding", None) or "ascii"
        "✓✗─".encode(enc)
        if os.name == "nt" and not use_color(stream):
            return False
        return True
    except Exception:                   # noqa: BLE001
        return False


def style(text: str, *names: str, stream=None) -> str:
    """Paint `text` with sixteen-colour styles ('bold', 'dim', 'green', 'yellow', 'red',
    'cyan'). Returns it unchanged when colour is off."""
    codes = [_CODE[n] for n in names if n in _CODE]
    if not codes or not use_color(stream):
        return text
    return "\x1b[" + ";".join(codes) + "m" + text + _RESET


def cmd(text: str, stream=None) -> str:
    """A command to copy: cyan."""
    return style(text, "cyan", stream=stream)


def width(stream=None) -> int:
    import shutil
    try:
        cols = shutil.get_terminal_size((80, 24)).columns
    except Exception:                   # noqa: BLE001
        cols = 80
    return max(40, min(80, cols))


def badge(level: str, stream=None) -> str:
    """`✓` / `[ok]` and friends, painted. In plain mode: the word (`SAFE`)."""
    level = level if level in _GLYPH else UNKNOWN
    if plain():
        return level
    glyph = _GLYPH[level][0 if use_unicode(stream) else 1]
    return style(glyph, "bold", _STYLE[level], stream=stream)


def badge_width(stream=None) -> int:
    return 1 if use_unicode(stream) else 4


def tidy(text: str) -> str:
    """Backticks stay around copy-paste commands (`stuntkey fix`) and go away around
    anything else (`secret-tool` -> secret-tool): less noise, same meaning."""
    import re
    return re.sub(r"`([^`\n]+)`", lambda m: m.group(0) if m.group(1).startswith(("stuntkey ", "pipx ", "pip ", "sudo "))
                  else m.group(1), str(text))


def short(text: str, limit: int = 110) -> str:
    """The first clause of a long way-out: cut at ', or ' / the first sentence when it
    is longer than `limit` (the long form stays in `stuntkey doctor`)."""
    text = str(text).strip()
    if len(text) <= limit:
        return text
    for sep in (", or ", "; ", ". "):
        i = text.find(sep)
        if 20 < i <= limit + 30 and text[:i].count("(") == text[:i].count(")"):
            return text[:i].rstrip(".") + "."
    return text


def wrap(text: str, indent: int = 2, hang: int | None = None, stream=None,
         first: str | None = None) -> str:
    """Wrap prose to the window. `indent` spaces on the first line (or `first`, a
    ready-made prefix), `hang` on the others (default: same as indent). Long words
    (commands, paths) are never cut."""
    hang = indent if hang is None else hang
    lead = first if first is not None else " " * indent
    visible = len(_strip(lead))
    body = textwrap.wrap(str(text), width=max(20, width(stream) - max(visible, hang)),
                         break_long_words=False, break_on_hyphens=False) or [""]
    out = [lead + body[0]] + [" " * hang + ln for ln in body[1:]]
    return "\n".join(out)


def _strip(text: str) -> str:
    import re
    return re.sub(r"\x1b\[[0-9;]*m", "", text)


def rule(stream=None, indent: int = 2) -> str:
    if plain():
        return ""
    ch = "─" if use_unicode(stream) else "-"
    return " " * indent + style(ch * (width(stream) - 2 * indent), "dim", stream=stream)


def row(level: str, text: str, fix: str = "", stream=None) -> str:
    """One finding: `  [xx] sentence` with a hanging indent, then (if any) the way out
    on its own indented line. Plain mode: `BLOCKED: sentence Fix: ...` on one line."""
    fix = short(fix) if fix else ""
    if plain():
        line = f"{level}: {tidy(text)}"
        if fix:
            line += f" Fix: {tidy(fix)}" + ("" if fix.endswith(".") else ".")
        return _ascii(line)
    b = badge(level, stream)
    hang = 2 + badge_width(stream) + 1
    out = wrap(tidy(text), hang=hang, first="  " + b + " ", stream=stream)
    if fix:
        label = "" if fix.startswith("Needs you:") else "Fix: "
        out += "\n" + wrap(tidy(label + fix), indent=hang, stream=stream)
    return out


def next_footer(cmds, stream=None) -> str:
    """`Next:` + one command, and at most one `Or:`. Nothing when there is none."""
    cmds = [c for c in (cmds or []) if c][:2]
    if not cmds:
        return ""
    labels = ("Next:", "Or:  ")
    lines = []
    for lab, c in zip(labels, cmds):
        if plain():
            lines.append(("NEXT: " if lab == "Next:" else "OR: ") + _ascii(c))
        else:
            lines.append(f"  {style(lab, 'bold', stream=stream)} {cmd(c, stream)}")
    return "\n".join(lines)


_ASCII_MAP = {"\u2013": "-", "\u2014": "-", "\u2018": "'", "\u2019": "'", "\u201c": '"',
              "\u201d": '"', "\u2026": "...", "\u2192": "->", "\u2713": "ok", "\u2717": "x",
              "\u2022": "-", "\u00a0": " "}


def _ascii(text: str) -> str:
    text = str(text)
    if text.isascii():
        return text
    for k, v in _ASCII_MAP.items():
        text = text.replace(k, v)
    return text.encode("ascii", "replace").decode("ascii")


def title(name: str, level: str, word: str, stream=None) -> str:
    """`  stuntkey status        [xx] NOT PROTECTED` (plain: `BLOCKED: stuntkey status: NOT PROTECTED`)."""
    if plain():
        return _ascii(f"{level}: {name}: {word}.")
    left = "  " + style(name, "bold", stream=stream)
    pad = max(2, 26 - len(name))
    return left + " " * pad + badge(level, stream) + " " + style(word, "bold", _STYLE[level], stream=stream)


def counts_sentence(rows) -> str:
    """'1 thing to fix, 2 to look at, 2 fine.' from (level, ...) rows."""
    n = {lv: 0 for lv in LEVELS}
    for r in rows:
        n[r[0] if r[0] in n else UNKNOWN] += 1
    parts = []
    if n[BLOCKED]:
        parts.append(f"{n[BLOCKED]} thing{'' if n[BLOCKED] == 1 else 's'} to fix")
    if n[REVIEW]:
        parts.append(f"{n[REVIEW]} to look at")
    if n[UNKNOWN]:
        parts.append(f"{n[UNKNOWN]} unknown")
    if n[SAFE]:
        parts.append(f"{n[SAFE]} fine")
    return (", ".join(parts) + ".") if parts else "Nothing to report."


def worst(rows) -> str:
    """The worst level among rows (UNKNOWN when there are none)."""
    levels = [r[0] for r in rows if r[0] in ORDER]
    return min(levels, key=lambda lv: ORDER[lv]) if levels else UNKNOWN


def report(name: str, level: str, word: str, rows, next_cmds=(), summary: str | None = None,
           notes=(), stream=None, after_rows: str = "") -> str:
    """The shared screen. `rows`: (level, text, fix) tuples (fix optional). Returns text."""
    rows = [tuple(r) + ("",) * (3 - len(r)) for r in rows]
    rows.sort(key=lambda r: ORDER.get(r[0], 2))         # stable: worst first
    summary = counts_sentence(rows) if summary is None else summary
    out = []
    if plain():
        out.append(title(name, level, word) + " " + _ascii(summary))
    else:
        out += ["", title(name, level, word, stream), rule(stream), "  " + summary, ""]
    for n in notes:
        out.append(_ascii(n) if plain() else wrap(n, 2, stream=stream))
    for lv, text, fix in rows:
        out.append(row(lv, text, fix, stream))
    if after_rows:
        out += ["", after_rows.rstrip("\n")]
    foot = next_footer(next_cmds, stream)
    if foot:
        out += ([foot] if plain() else ["", foot])
    return "\n".join(out) + "\n"
