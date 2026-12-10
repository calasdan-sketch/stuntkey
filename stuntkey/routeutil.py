"""Pure path helpers of the route policy (stuntkey.policy and .stuntkey/policy.json), in a
module that imports nothing from stuntkey."""
from __future__ import annotations

import urllib.parse


def _plain_prefix(p: str) -> bool:
    """A path rule that is a plain absolute path: no `..` or `.` part, no encoded
    characters, no backslash, `;` or control character (see _clean_path)."""
    return p.startswith("/") and _clean_path(p) is not None


def _clean_path(path: str) -> str | None:
    """The request path as the server will read it, or None when it uses a trick that
    could make a prefix rule say yes to a path the server reads differently: a `..` or
    `.` part (`/v1/models/../admin`), a second layer of %-encoding (`%252e%252e`), a
    backslash, a `;` parameter (`/v1/models;/../admin`), a control character or NUL.
    The query string and fragment are not part of the path."""
    if "#" in path.split("?")[0]:
        return None
    raw = path.split("?")[0]
    if any(ord(c) < 32 or ord(c) == 127 for c in raw) or "\\" in raw or ";" in raw:
        return None
    plain = urllib.parse.unquote(raw)
    if "%" in plain or "\\" in plain or ";" in plain or any(ord(c) < 32 or ord(c) == 127 for c in plain):
        return None
    if any(part in (".", "..") for part in plain.split("/")):
        return None
    return plain


def _shown(text: str, limit: int = 80) -> str:
    """A path as an error message shows it: control characters as ?, cut at `limit`."""
    return "".join(c if c.isprintable() else "?" for c in str(text))[:limit]


def _under(path: str, prefix: str) -> bool:
    """Prefix match on whole path segments: /v1/chat does not cover /v1/chatX."""
    if prefix.endswith("/"):
        return path.startswith(prefix)
    return path == prefix or path.startswith(prefix + "/")
