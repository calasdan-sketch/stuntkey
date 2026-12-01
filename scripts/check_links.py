#!/usr/bin/env python3
"""Offline link checker for the Markdown and HTML files in this repository.

Checks every relative link (file exists) and every #anchor (a heading in a Markdown
file, an id= or name= in an HTML file). It never touches the network: http(s), mailto
and similar links are counted but not fetched. An absolute link into this repository's
own GitHub tree (--repo-url https://github.com/OWNER/REPO) is checked against the local
files, because that is what it should point at.

    python scripts/check_links.py                 # the default files
    python scripts/check_links.py README.md docs  # chosen files or folders
    python scripts/check_links.py --repo-url https://github.com/OWNER/REPO

Exit code 0 when every link resolves, 1 when any is broken, 2 on usage errors.
Standard library only.
"""
from __future__ import annotations

import argparse
import html
import os
import re
import sys
import urllib.parse
from html.parser import HTMLParser

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "build", "dist", "_work", "tests", "scoutvet.egg-info", "stuntkey.egg-info"}
EXTERNAL = re.compile(r"^(?:[a-z][a-z0-9+.-]*:|//)", re.I)
FENCE = re.compile(r"^\s{0,3}(`{3,}|~{3,})")
MD_LINK = re.compile(r"(?<!\\)!?\[(?:[^\[\]]|\[[^\]]*\])*\]\(\s*(<[^>]*>|[^()\s]*(?:\([^()\s]*\)[^()\s]*)*)(?:\s+(?:\"[^\"]*\"|'[^']*'))?\s*\)")
MD_REF = re.compile(r"^\s{0,3}\[[^\]]+\]:\s*(\S+)", re.M)
HEADING = re.compile(r"^\s{0,3}(#{1,6})\s+(.*?)\s*#*\s*$")
INLINE_CODE = re.compile(r"(`+)(?:.|\n)*?\1")


def slug(text: str, seen: dict[str, int]) -> str:
    """GitHub's heading anchor: lower case, drop punctuation, spaces to hyphens, -1 -2 for repeats."""
    text = re.sub(r"!?\[([^\]]*)\]\([^)]*\)", r"\1", text)   # [text](url) -> text
    text = re.sub(r"<[^>]+>", "", text)
    text = html.unescape(text).replace("`", "").replace("*", "")
    text = re.sub(r"(?<![A-Za-z0-9])_|_(?![A-Za-z0-9])", "", text)
    out = re.sub(r"[^\w\- ]", "", text.strip().lower(), flags=re.UNICODE).replace(" ", "-")
    n = seen.get(out, 0)
    seen[out] = n + 1
    return out if n == 0 else f"{out}-{n}"


def md_scan(text: str):
    """(anchors, links) of a Markdown file; fenced code and inline code are ignored."""
    anchors, links, seen, fence = set(), [], {}, None
    body = []
    for line in text.splitlines():
        m = FENCE.match(line)
        if m:
            mark = m.group(1)[0]
            if fence is None:
                fence = mark
            elif fence == mark:
                fence = None
            continue
        if fence:
            continue
        h = HEADING.match(line)
        if h:
            anchors.add(slug(h.group(2), seen))
        body.append(line)
    flat = "\n".join(body)
    flat = re.sub(r"<!--.*?-->", " ", flat, flags=re.S)       # HTML comments are not links
    for m in re.finditer(r"<(?:a\s[^>]*?(?:id|name)|[a-z0-9]+\s[^>]*?id)\s*=\s*[\"']([^\"']+)[\"']", flat, re.I):
        anchors.add(m.group(1))
    flat_nocode = INLINE_CODE.sub(" ", flat)
    for m in MD_LINK.finditer(flat_nocode):
        links.append(m.group(1).strip("<>"))
    links += [m.group(1).strip("<>") for m in MD_REF.finditer(flat_nocode)]
    for m in re.finditer(r"""<a\s[^>]*?href\s*=\s*["']([^"']+)["']""", flat_nocode, re.I):
        links.append(m.group(1))
    return anchors, links


class _Html(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.anchors, self.links = set(), []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        for k in ("id", "name"):
            if a.get(k):
                self.anchors.add(a[k])
        if tag in ("a", "link", "area") and a.get("href"):
            self.links.append(a["href"])
        elif tag in ("img", "script", "source", "iframe", "audio", "video") and a.get("src"):
            self.links.append(a["src"])


def html_scan(text: str):
    p = _Html()
    p.feed(text)
    return p.anchors, p.links


def scan_file(path: str):
    with open(path, encoding="utf-8", errors="replace") as f:
        text = f.read()
    return html_scan(text) if path.lower().endswith((".html", ".htm")) else md_scan(text)


def collect(targets, root):
    files = []
    for t in targets:
        t = os.path.join(root, t) if not os.path.isabs(t) else t
        if os.path.isdir(t):
            for dp, dn, fn in os.walk(t):
                dn[:] = sorted(d for d in dn if d not in SKIP_DIRS)
                files += [os.path.join(dp, f) for f in sorted(fn) if f.lower().endswith((".md", ".html", ".htm"))]
        elif os.path.isfile(t):
            files.append(t)
    return files


def check(files, root, repo_url=None):
    cache: dict[str, tuple[set, list]] = {}

    def info(p):
        if p not in cache:
            cache[p] = scan_file(p)
        return cache[p]

    problems, checked, external = [], 0, 0
    repo_re = None
    if repo_url:
        repo_re = re.compile(re.escape(repo_url.rstrip("/")) + r"/(?:blob|tree)/[^/]+/(.*)$")
    for f in files:
        anchors, links = info(f)
        for raw in links:
            link = html.unescape(raw.strip())
            if not link:
                continue
            target_file, frag = f, ""
            if repo_re and (m := repo_re.match(link.split("#")[0])):
                rel = urllib.parse.unquote(m.group(1))
                target_file = os.path.join(root, rel)
                frag = link.partition("#")[2]
            elif EXTERNAL.match(link):
                external += 1
                continue
            else:
                path, _, frag = link.partition("#")
                path = urllib.parse.unquote(path.partition("?")[0])
                if path:
                    base = root if path.startswith("/") else os.path.dirname(f)
                    target_file = os.path.normpath(os.path.join(base, path.lstrip("/") if path.startswith("/") else path))
            checked += 1
            if not os.path.exists(target_file):
                problems.append((f, raw, "no such file"))
                continue
            if frag:
                frag = urllib.parse.unquote(frag)
                if os.path.isdir(target_file) or not target_file.lower().endswith((".md", ".html", ".htm")):
                    continue                      # an anchor into code or a folder: not checkable here
                if frag.startswith(("L", "l")) and re.fullmatch(r"[Ll]\d+(-[Ll]?\d+)?", frag):
                    continue
                if frag not in info(target_file)[0]:
                    problems.append((f, raw, "no such anchor"))
    return problems, checked, external


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Offline relative-link and anchor checker for Markdown and HTML.")
    ap.add_argument("paths", nargs="*", help="files or folders (default: the repository's Markdown and the docs folder)")
    ap.add_argument("--root", default=None, help="repository root (default: the folder above scripts/)")
    ap.add_argument("--repo-url", default=None, help="check absolute links into this GitHub repository against local files")
    a = ap.parse_args(argv)
    root = os.path.abspath(a.root or os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
    targets = a.paths or [n for n in sorted(os.listdir(root)) if n.lower().endswith(".md")] + [d for d in ("docs", "stuntkey/web") if os.path.isdir(os.path.join(root, d))]
    files = collect(targets, root)
    if not files:
        print("check_links: nothing to check", file=sys.stderr)
        return 2
    problems, checked, external = check(files, root, a.repo_url)
    for f, link, why in problems:
        print(f"{os.path.relpath(f, root)}: {link}  ({why})")
    print(f"check_links: {len(files)} files, {checked} local links checked, {external} external links not fetched, {len(problems)} broken")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
