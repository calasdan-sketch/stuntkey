"""The AI apps stuntkey can be plugged into: ONE list, used by both commands.

`stuntkey install <app>` and `stuntkey setup-agent <app>` take the same names.
`install` shows the change, asks, then writes; `setup-agent` shows the setting
(or, with --write, writes it without asking). Either name works for every app:
each command hands an app it does not write itself to the other one.
"""
from __future__ import annotations

# name -> the name people know
LABELS = {
    "claude-code": "Claude Code",
    "claude-desktop": "Claude Desktop",
    "cursor": "Cursor",
    "vscode": "VS Code",
    "codex": "Codex",
    "gemini": "Gemini",
}
APPS = tuple(LABELS)

# written by clients.py (`install`): a JSON file with a servers object
BY_INSTALL = ("claude-desktop", "cursor", "claude-code", "vscode")
# written by agentsetup.py (`setup-agent`): Codex's TOML, Gemini's settings.json
BY_SETUP_AGENT = ("codex", "gemini")


def names() -> str:
    """"claude-code, claude-desktop, ..." for help texts and error messages."""
    return ", ".join(APPS)


def labels() -> str:
    """"Claude Code, Claude Desktop, ..." for help texts."""
    return ", ".join(LABELS.values())
