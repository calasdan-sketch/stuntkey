"""`stuntkey headless on|off|status`: may a question be answered in a terminal?

Normally stuntkey asks for your permission in a WINDOW of the operating system.
When no window can be opened the answer is NO. It used to ask in the terminal
instead (type a 4-digit code), but a terminal is not proof of a person: a program
with a shell - an AI agent - can start stuntkey inside a terminal of its own, read
the code and type it back.

Some people really do work on a computer with no desktop (over SSH, on a server,
in WSL without a display). They can accept the weaker terminal question
THEMSELVES, once, with `stuntkey headless on`:

  * where a window can be opened, that window asks (a program cannot click it);
  * where a desktop is running but no window could be opened, it is refused
    (taking DISPLAY away must not be a way round the window);
  * only where there is no desktop at all does it print the warning and ask for
    one whole sentence, typed.

Honest limit, said out loud by the command itself: on a computer with no desktop
there is nothing a person can do that a program running as that person cannot.
The opt-in there is a deliberate choice, not a lock. The hook refuses an AI agent
that tries to run `stuntkey headless on`.

Where it is kept: as one entry in the signed permission list
(~/.stuntkey/agent-consent.json, consent.py): HMAC-signed with a secret in the OS
keychain (a 0600 file only where there is none), with a counter so an old copy
put back does not verify. A file that was edited, planted or copied back counts
as OFF.
"""
from __future__ import annotations

import os
import sys

from . import consent as consent_mod

MARK = "(terminal-approval)"        # never a service name: recipes cannot be called this
COMMAND = "stuntkey headless on"
SENTENCE = "I accept that any program running as me can answer for me"

WINDOW_TEXT = (
    "Let stuntkey ask its permission questions in a TERMINAL when it cannot open a "
    "window like this one?\n\n"
    "This is weaker than a window. A program running as you (an AI agent with a shell, "
    "for one) can read a terminal and type the answer itself.\n\n"
    "Say Yes only if you use this computer without a desktop (over SSH, on a server). "
    "Undo any time: stuntkey headless off")

WARNING = """
  WARNING - read this before you go on.

  This computer has no desktop, so stuntkey cannot open a window to ask you.
  You are about to let it ask in a terminal instead (it shows a 4-digit code and
  you type it back).

  On this computer any program running as you could answer that question: an AI
  agent with a shell can open a terminal of its own, read the code and type it.
  A terminal cannot tell you and such a program apart. With this ON, treat every
  "a person approved it" on this computer as "a person or a program did".

  Leave it OFF unless you really work here without a desktop.
"""


def _mark_project() -> str:
    return consent_mod.consent_dir()


def enabled(consent_file: str | None = None, store=None) -> bool:
    """Has the person turned terminal answers on? False on any doubt (no file, a
    file that does not match its signature, an old copy, no signing secret)."""
    try:
        return consent_mod.consent_for(_mark_project(), MARK, consent_file, store) is not None
    except Exception:
        return False


def desktop_seen(environ=None) -> bool:
    """Could this computer have a desktop a window opens on? Windows and macOS:
    always. Linux: a display is named in the environment, OR a display socket
    exists (so a program that only removes DISPLAY from its environment is still
    told there is a desktop)."""
    if os.name == "nt" or sys.platform == "darwin":
        return True
    env = os.environ if environ is None else environ
    if env.get("DISPLAY") or env.get("WAYLAND_DISPLAY"):
        return True
    places = [("/tmp/.X11-unix", "X")]
    try:
        places.append((f"/run/user/{os.getuid()}", "wayland-"))
    except AttributeError:
        pass
    for folder, start in places:
        try:
            if any(name.startswith(start) for name in os.listdir(folder)):
                return True
        except OSError:
            continue
    return False


def _typed_sentence(read_line, out) -> bool:
    out.write(WARNING)
    out.write("\n  To turn it on, type this sentence exactly and press Enter (anything else cancels):\n"
              f"      {SENTENCE}\n")
    out.flush()
    typed = read_line("  : ")
    return typed is not None and typed.strip() == SENTENCE


def cmd_headless(args, window, read_line, out=None, consent_file: str | None = None,
                 store=None, desktop=None, ai_tool=None) -> int:
    """`stuntkey headless on|off|status`. The caller (cli.py) hands in the ways to
    reach the person, so this module imports nothing that asks (no import cycle):
    `window(text) -> True/False/None` is approve.dialog, `read_line(prompt) ->
    str|None` is approve.console_line (the console device, never standard input),
    `ai_tool() -> bool` is recipetrust.in_agent_context. `desktop` is for tests."""
    out = out or sys.stdout
    action = getattr(args, "headless_cmd", None) or "status"
    on = enabled(consent_file, store)
    if action == "status":
        if on:
            out.write("  Terminal answers are ON: when no window can be opened, stuntkey asks in the "
                      "terminal (a 4-digit code).\n  That is weaker than a window: a program running "
                      "as you could answer. Turn it off: stuntkey headless off\n")
        else:
            out.write("  Terminal answers are OFF (the safe setting): when no window can be opened, "
                      "the answer is no.\n  No desktop on this computer (SSH, a server)? "
                      f"You can turn them on yourself: {COMMAND}\n")
        return 0
    if action == "off":
        try:
            consent_mod.revoke(_mark_project(), MARK, consent_file, store)
        except OSError as e:
            out.write(f"error: it could NOT be turned off ({getattr(e, 'strerror', None) or e}).\n")
            return 1
        out.write("  Terminal answers are OFF. When no window can be opened, the answer is no.\n")
        return 0
    if ai_tool is not None and ai_tool():
        out.write("error: only you can turn this on, yourself. An AI tool cannot. Nothing changed.\n")
        return 1
    if on:
        out.write("  Terminal answers are already ON. Turn them off: stuntkey headless off\n")
        return 0
    answer = window(WINDOW_TEXT)
    if answer is None:                       # no window could be opened
        if (desktop or desktop_seen)():
            out.write("  Not turned on. A desktop is running on this computer, but stuntkey could not "
                      "open a window on it, and this setting is only turned on in a window there.\n"
                      "  Run this command in a terminal on the desktop itself. On Linux the window "
                      "needs `zenity` or `kdialog` (for example: sudo apt install zenity).\n")
            return 1
        if not _typed_sentence(read_line, out):
            out.write("  Not turned on. Nothing changed.\n")
            return 1
        how = "typed sentence"
    elif answer:
        how = "window"
    else:
        out.write("  Not turned on. Nothing changed.\n")
        return 1
    try:
        consent_mod.grant(_mark_project(), MARK, False, consent_file, None, store)
    except OSError as e:
        out.write("error: the setting could NOT be saved "
                  f"({getattr(e, 'strerror', None) or e}). Nothing changed.\n")
        return 1
    kind = consent_mod.integrity() if store is None else getattr(store, "kind", "")
    out.write(f"  Terminal answers are ON (confirmed by: {how}; signed, kept in {kind}).\n"
              "  From now on, when no window can be opened, stuntkey asks in the terminal with a "
              "4-digit code.\n  Remember: that is weaker than a window. "
              "Turn it off: stuntkey headless off\n")
    return 0
