"""Words that depend on the computer: Windows, macOS or Linux.

Every sentence a person reads must be true for THEIR computer: a Linux user is
never told to "sign out of Windows", open "Notepad" or look in "Credential
Manager". This module is the one place those words live; `status`, `test`,
`setup`, `get`, `fix`, `doctor`, the MCP server and the web door ask it.

`current()` reads `sys.platform` on the spot (a test can replace it). Every
helper takes an optional `plat` ("windows", "macos" or "linux") so a test can
ask for another computer's wording without pretending to be one.
"""
from __future__ import annotations

import sys

WINDOWS, MACOS, LINUX = "windows", "macos", "linux"

# Words that must never reach a person on a computer that is not Windows.
WINDOWS_WORDS = ("Windows", "Credential Manager", "Notepad", "Command Prompt",
                 "PowerShell")


def current() -> str:
    plat = sys.platform
    if plat.startswith("win") or plat in ("cygwin", "msys"):
        return WINDOWS
    if plat == "darwin":
        return MACOS
    return LINUX


def _p(plat: str | None) -> str:
    return plat or current()


def keychain_name(plat: str | None = None) -> str:
    """The safe place for keys, as this computer calls it."""
    return {WINDOWS: "Windows Credential Manager",
            MACOS: "macOS Keychain"}.get(_p(plat), "the system keyring (libsecret)")


def keychain_name_cap(plat: str | None = None) -> str:
    """keychain_name() with a capital first letter, for the start of a sentence."""
    name = keychain_name(plat)
    return name if name.startswith("macOS") else name[0].upper() + name[1:]


def text_editor(plat: str | None = None) -> str:
    return {WINDOWS: "Notepad", MACOS: "TextEdit"}.get(_p(plat), "a text editor (nano, for example)")


def terminal_list(plat: str | None = None) -> str:
    """For "run this in a normal terminal window (...)"."""
    return {WINDOWS: "Command Prompt or PowerShell",
            MACOS: "Terminal"}.get(_p(plat), "your terminal")


def terminal_place(plat: str | None = None) -> str:
    """Where to run a command that needs typing, with this computer's own names
    for it: Command Prompt or PowerShell on Windows, the Terminal app on a Mac, and
    no program name on Linux (there are too many to guess one)."""
    return {WINDOWS: "a normal terminal window (Command Prompt or PowerShell)",
            MACOS: "a normal terminal window (the Terminal app)"}.get(
                _p(plat), "a normal terminal window")


def no_typing(plat: str | None = None) -> str:
    """The ONE message for "this window cannot take typing" (a script, a pipe, an
    AI tool's shell). Nothing follows it: no second "cancelled." line."""
    return ("I cannot take typing in this window. Run this in "
            f"{terminal_place(plat)} and try again. Nothing was saved.")


def unlock_step(plat: str | None = None) -> str:
    """What to do when the keychain exists but did not answer."""
    p = _p(plat)
    if p == WINDOWS:
        return "Unlock your computer (sign out of Windows and back in if needed)"
    if p == MACOS:
        return "Unlock your Mac and its Keychain (log out and back in if needed)"
    return "Unlock your keyring (log out and back in if needed)"


def sign_in_again(plat: str | None = None) -> str:
    p = _p(plat)
    return {WINDOWS: "sign in to Windows again",
            MACOS: "log out of your Mac and back in"}.get(p, "log out and back in")


def install_keyring_step(plat: str | None = None) -> str:
    """How to get a keychain, in words for this computer."""
    p = _p(plat)
    if p == LINUX:
        return ("install libsecret-tools (Debian/Ubuntu: `sudo apt install libsecret-tools`; "
                "Fedora: `sudo dnf install libsecret`) and make sure a keyring such as "
                "GNOME Keyring is running")
    if p == MACOS:
        return "check that the `security` program runs in Terminal (macOS has one built in)"
    return "check that Credential Manager opens (Windows has one built in)"


def no_keychain_text(plat: str | None = None) -> str:
    p = _p(plat)
    if p == LINUX:
        return ("There is no OS keychain on this computer (`secret-tool` from "
                "libsecret-tools was not found).")
    if p == MACOS:
        return "There is no OS keychain I can use on this Mac (the `security` program was not found)."
    return "There is no OS keychain I can use on this computer (Credential Manager is not available)."


def vault_did_not_answer(plat: str | None = None) -> str:
    """For the proxy / MCP / web door: the keychain gave no answer."""
    p = _p(plat)
    return (f"{keychain_name_cap(p)} did not answer, so no call was made. "
            f"Unlock it ({sign_in_again(p)}) and retry.")


def mentions_windows(text: str) -> list:
    """The Windows-only words found in `text` (for tests and guards)."""
    return [w for w in WINDOWS_WORDS if w in text]
