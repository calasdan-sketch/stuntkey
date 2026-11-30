"""`stuntkey status --html`: the status screen as ONE self-contained web page.

For sharing with a teammate or keeping as a record. The page has no script, loads
nothing (a Content-Security-Policy meta blocks everything but its own inline style),
holds no key or any part of one, and shows folder paths by their file name only. It is
written with mode 0600 (owner only) and its path is printed.

Every badge carries the glyph AND the word (SAFE / REVIEW / BLOCKED / UNKNOWN), so
meaning never depends on colour. Colours are tokens on :root, redefined for dark mode;
there is a print stylesheet; the layout works at 360 px.
"""
from __future__ import annotations

import html
import os
import re
import sys
import time

from . import ui

_GLYPH = {ui.SAFE: "✓", ui.REVIEW: "!", ui.BLOCKED: "✗", ui.UNKNOWN: "?"}
_CLS = {ui.SAFE: "safe", ui.REVIEW: "review", ui.BLOCKED: "blocked", ui.UNKNOWN: "unknown"}

CSS = """
:root{--bg:#fbfbf9;--fg:#1b1d1f;--muted:#5b6168;--card:#fff;--line:#d9dcdf;--code:#eef1f4;
--safe:#176b2c;--safe-bg:#e4f4e8;--review:#8a5a00;--review-bg:#fff3d6;--blocked:#a31b1b;--blocked-bg:#fde4e4;
--unknown:#545b63;--unknown-bg:#ebedef}
@media (prefers-color-scheme:dark){:root{--bg:#14161a;--fg:#e8eaed;--muted:#9aa1a9;--card:#1d2025;--line:#363b42;
--code:#262b31;--safe:#6fd28a;--safe-bg:#17321f;--review:#f0c560;--review-bg:#3a2e10;--blocked:#ff8a8a;--blocked-bg:#3d1a1a;
--unknown:#aab1b8;--unknown-bg:#2a2e34}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);font:16px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif}
main{max-width:860px;margin:0 auto;padding:16px}
h1{font-size:1.1rem;margin:0 0 8px;color:var(--muted);font-weight:600}
h2{font-size:1rem;margin:28px 0 8px}
.banner{display:flex;gap:12px;align-items:center;border-radius:10px;padding:16px;border:1px solid var(--line)}
.banner .big{font-size:1.5rem;font-weight:700}
.badge{display:inline-block;border-radius:6px;padding:1px 8px;font-weight:700;white-space:nowrap}
.safe{color:var(--safe);background:var(--safe-bg)}.review{color:var(--review);background:var(--review-bg)}
.blocked{color:var(--blocked);background:var(--blocked-bg)}.unknown{color:var(--unknown);background:var(--unknown-bg)}
.copy{display:block;background:var(--code);border:1px solid var(--line);border-radius:8px;padding:10px 12px;
font:15px ui-monospace,Menlo,Consolas,monospace;user-select:all;overflow-wrap:anywhere}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:8px}
th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--muted);font-size:.85rem;font-weight:600}
.muted{color:var(--muted)}
footer{margin-top:32px;color:var(--muted);font-size:.9rem}
@media (max-width:480px){table,thead,tbody,tr,th,td{display:block}thead{display:none}
tr{border-bottom:1px solid var(--line);padding:6px 0}td{border:0;padding:2px 10px}
td::before{content:attr(data-h) ": ";color:var(--muted);font-size:.85rem}.banner{flex-direction:column;align-items:flex-start}}
@media print{body{background:#fff;color:#000}.badge{border:1px solid #000;background:#fff;color:#000}
.copy{border:1px solid #000;background:#fff}main{max-width:none}}
"""

_ABS = re.compile(r"(?<![\w.])((?:~|[A-Za-z]:)?[\\/][^\s'\"`),;]+[\\/][^\s'\"`),;]*)")


def _base(path: str) -> str:
    return re.split(r"[\\/]", path.rstrip("\\/"))[-1] or path


def scrub_paths(text: str) -> str:
    """Absolute paths in a sentence become their file name only."""
    return _ABS.sub(lambda m: _base(m.group(1)), str(text))


def _e(text) -> str:
    return html.escape(scrub_paths(text), quote=True)


def badge(level: str) -> str:
    return (f'<span class="badge {_CLS[level]}">{_GLYPH[level]} {level}</span>')


def render_html(items, rows, last_used=None, notices=None, log=None, note: str = "",
                version: str = "", now=None) -> str:
    from . import logreport, views
    last_used = last_used or {}
    checks = views.rows_of(items)
    lvl, word = views.overall(items)
    nxt = views.next_commands(items)
    summary = ui.counts_sentence(checks)
    when = time.strftime("%Y-%m-%d %H:%M", time.localtime(now or time.time()))
    out = ['<!doctype html><html lang="en"><head><meta charset="utf-8">',
           '<meta name="viewport" content="width=device-width,initial-scale=1">',
           '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'">',
           '<meta name="referrer" content="no-referrer">',
           '<title>stuntkey status</title><style>' + CSS + '</style></head><body><main>',
           f'<h1>stuntkey status{(" " + _e(version)) if version else ""} &middot; {_e(when)}</h1>',
           f'<div class="banner {_CLS[lvl]}" role="status"><span class="big">{_GLYPH[lvl]}</span>'
           f'<div><div class="big">{_e(lvl)}: {_e(word)}</div><div>{_e(summary)}</div></div></div>']
    if note:
        out.append(f'<p class="muted">{_e(note)}</p>')
    out.append('<h2>Next step</h2>')
    if nxt:
        out.append(f'<code class="copy">{_e(nxt[0])}</code>')
        if len(nxt) > 1:
            out.append(f'<p class="muted">Or:</p><code class="copy">{_e(nxt[1])}</code>')
    else:
        out.append('<p>Nothing is required.</p>')
    out.append('<h2>Checks</h2><table><thead><tr><th>Level</th><th>What</th><th>Fix</th></tr></thead><tbody>')
    for level, text, fix in sorted(checks, key=lambda r: ui.ORDER[r[0]]):
        out.append(f'<tr><td data-h="Level">{badge(level)}</td><td data-h="What">{_e(text)}</td>'
                   f'<td data-h="Fix">{_e(fix) or "&ndash;"}</td></tr>')
    out.append('</tbody></table>')
    out.append('<h2>Keys</h2>')
    if rows:
        out.append('<table><thead><tr><th>Service</th><th>State</th><th>Where</th><th>Added</th>'
                   '<th>Age</th><th>Last used</th><th>Value</th></tr></thead><tbody>')
        for r in rows:
            where = ", ".join(_base(w) if w != "OS keychain" else w for w in (r.get("where") or [])) or "-"
            added = (r.get("added") or "")[:10] or "unknown"
            age = f"{r['age_days']} days" if r.get("age_days") is not None else "-"
            used = logreport.ago(last_used.get(r["service"]), now)
            out.append(f'<tr><td data-h="Service">{_e(r["service"])}</td><td data-h="State">{_e(r["state"])}</td>'
                       f'<td data-h="Where">{_e(where)}</td><td data-h="Added">{_e(added)}</td>'
                       f'<td data-h="Age">{_e(age)}</td><td data-h="Last used">{_e(used)}</td>'
                       '<td data-h="Value">hidden (never shown)</td></tr>')
        out.append('</tbody></table>')
    else:
        out.append('<p class="muted">No project file lists keys here. Run '
                   '<code>stuntkey overview</code> for the keys saved on this computer.</p>')
    out.append('<h2>Activity</h2>')
    if log:
        ok = log.get("intact", True)
        out.append(f'<p>{badge(ui.SAFE if ok else ui.BLOCKED)} The activity log '
                   f'{"checks out" if ok else "does NOT check out"} ({_e(log.get("entries", 0))} entries).</p>')
    else:
        out.append(f'<p>{badge(ui.UNKNOWN)} The activity log was not checked.</p>')
    if notices:
        out.append('<p>Recent notices:</p><ul>' + "".join(f"<li>{_e(n)}</li>" for n in notices) + '</ul>')
    out.append('<h2>Levels</h2><p>'
               + " ".join(f'{badge(l)}' for l in (ui.SAFE, ui.REVIEW, ui.BLOCKED, ui.UNKNOWN))
               + ' <span class="muted">Every level has a word and a shape, not only a colour.</span></p>')
    out.append('<footer><p>Limits: stuntkey cannot stop a program that already runs as you from reading '
               'your files; run <code>stuntkey limits</code> for the full list. This report is '
               'beta software and has not been independently audited. It holds no key, loads '
               'nothing from the internet and runs no script.</p></footer>')
    out.append('</main></body></html>')
    return "\n".join(out) + "\n"


def cmd_status_html(args, items, rows, note: str = "") -> int:
    from . import __version__, logreport, remote, store
    home = remote.home_dir()
    path = logreport.log_path(home)
    try:
        used = logreport.last_used(path)
    except Exception:           # noqa: BLE001
        used = {}
    log = None
    try:
        intact, n, _why = logreport.verify(path)
        log = {"intact": intact, "entries": n}
    except Exception:           # noqa: BLE001
        pass
    try:
        from . import caps
        notices = caps.recent_notices(home, 5)
    except Exception:           # noqa: BLE001
        notices = []
    page = render_html(items, rows, used, notices, log, note, __version__)
    target = os.path.abspath(getattr(args, "out", None) or "stuntkey-status.html")
    try:
        store.write_private(target, page)
    except Exception as e:      # noqa: BLE001
        print(f"error: I could not write {target}: {type(e).__name__}", file=sys.stderr)
        return 2
    print(f"Wrote {target} (owner-only, no scripts, no keys). Open it in your browser.")
    return 0
