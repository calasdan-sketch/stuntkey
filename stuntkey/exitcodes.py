"""One table of exit codes for the commands that check something.

`status`, `test`, `doctor`, `selftest` and `verify` all end the same way, so a
script (or CI) can rely on it:

    0  all good          nothing to fix: no red row and no failed check
    1  needs attention   something is red (NOT PROTECTED), or a check failed
    2  wrong usage       the command line was not understood; nothing ran

A yellow row (NEEDS A LOOK) is advice, not a fault, so it is still 0: a computer
with no OS keychain that keeps keys in an owner-only file is yellow for good, and
its scripts must be able to pass. `status` in a project also ends with 1 when one
of the project's keys is missing or past its age limit, as it always did.

The Claude Code hook (`stuntkey hook check`) is NOT in this table: it follows
Claude Code's own hook rules. `scan`, `scan-git` and `doctor-recipes` keep their
own documented meanings for 0, 1 and 2.
"""
from __future__ import annotations

OK, ATTENTION, USAGE = 0, 1, 2

COMMANDS = ("status", "test", "doctor", "selftest", "verify")

TABLE = (
    (OK, "all good", "nothing to fix (a yellow row is advice, not a fault)"),
    (ATTENTION, "needs attention", "something is red (NOT PROTECTED), or a check failed"),
    (USAGE, "wrong usage", "the command was not understood; nothing ran"),
)

STATES = {"SAFE": "green", "REVIEW": "yellow", "BLOCKED": "red", "UNKNOWN": "unknown"}


def from_level(level: str) -> int:
    """The exit code for a screen's verdict: PROTECTED and NEEDS A LOOK are 0, NOT
    PROTECTED is 1. UNKNOWN (nothing could be checked) is 1 too: that is not "all good"."""
    return OK if level in ("SAFE", "REVIEW") else ATTENTION


def state_of(level: str) -> str:
    """green / yellow / red / unknown for SAFE / REVIEW / BLOCKED / UNKNOWN."""
    return STATES.get(level, "unknown")


def render() -> str:
    """The table, for `stuntkey help --all`."""
    lines = ["  Exit codes (" + ", ".join(COMMANDS) + ")"]
    for code, name, meaning in TABLE:
        lines.append(f"    {code}  {name:<16} {meaning}")
    return "\n".join(lines) + "\n"
