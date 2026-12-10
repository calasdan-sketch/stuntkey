"""A key with a line break in it is never handed to an OS keychain tool.

macOS is given one line of commands on stdin (`security -i`); a line break in
the value would end that line, and what follows would run as more `security`
commands. Such a value can arrive from an imported file. No real keychain.
"""

import io
import json
import os
import tempfile
import types
import unittest
from unittest import mock

import _isolation  # noqa: F401
from stuntkey import cli as cli_mod
from stuntkey import connect as connect_mod
from stuntkey import connect_import, keychain, recipes, scrub

WORDS = ("This key has a line break in it, so it cannot be saved safely. "
         "Copy the key again, on one line.")
FAKE = "sk-test-" + "a1B2c3D4" * 5
INJECT = FAKE + '"\ndelete-generic-password -s "stuntkey:acme'


class Run:
    """subprocess.run stand-in: records argv and stdin, answers `stdout`."""

    def __init__(self, stdout=b""):
        self.calls, self.stdout = [], stdout

    def __call__(self, argv, **kw):
        self.calls.append((list(argv), kw.get("input")))
        return types.SimpleNamespace(returncode=0, stdout=self.stdout, stderr=b"")


class Base(unittest.TestCase):
    def setUp(self):
        fp = os.path.join(_isolation.mktemp(), "fp.json")
        for p in (mock.patch.dict(os.environ, {"STUNTKEY_KEYCHAIN": ""}),
                  mock.patch.object(scrub, "fingerprint_path", lambda: fp)):
            p.start()
            self.addCleanup(p.stop)


class EveryBackendRefusesALineBreak(Base):
    def test_no_tool_is_started_and_the_words_are_plain(self):
        for bad in (FAKE + "\n", FAKE + "\r", "a\r\nb", FAKE + "\0", INJECT):
            for backend in (keychain.MACOS, keychain.LINUX, keychain.WINDOWS):
                run = Run()
                ct = mock.Mock()
                with self.assertRaises(keychain.KeychainError) as cm:
                    keychain.store("acme", "ACME_API_KEY", bad, backend, run=run,
                                   ctypes_mod=ct)
                self.assertEqual(str(cm.exception), WORDS)
                self.assertEqual(run.calls, [], (backend, bad))
                ct.windll.advapi32.CredWriteW.assert_not_called()
                self.assertNotIn(FAKE, str(cm.exception))

    def test_refused_before_asking_which_keychain_there_is(self):
        with mock.patch.object(keychain, "detect_backend",
                               side_effect=AssertionError("asked")):
            with self.assertRaises(keychain.KeychainError) as cm:
                keychain.store("acme", "ACME_API_KEY", FAKE + "\n")
        self.assertEqual(str(cm.exception), WORDS)

    def test_the_test_keychain_refuses_it_too(self):
        with mock.patch.dict(os.environ, {"STUNTKEY_KEYCHAIN": "memory"}):
            with self.assertRaises(keychain.KeychainError):
                keychain.store("acme", "ACME_API_KEY", FAKE + "\n")
            self.assertIsNone(keychain.read("acme", "ACME_API_KEY"))

    def test_a_path_that_skips_store_is_refused_as_well(self):
        # _dispatch is what the signing-key code and anything else calls directly
        for fn, backend in ((keychain._macos, keychain.MACOS),
                            (keychain._secret_tool, keychain.LINUX)):
            run = Run()
            with self.assertRaises(keychain.KeychainError) as cm:
                keychain._dispatch("store", backend, "acme", "ACME_API_KEY", INJECT,
                                   run, None)
            self.assertEqual(str(cm.exception), WORDS)
            self.assertEqual(run.calls, [])

    def test_a_line_break_in_a_name_is_refused(self):
        for service, var in (("acme\nx", "ACME_API_KEY"), ("acme", "ACME\rKEY"),
                             ("acme", "ACME\0KEY")):
            run = Run()
            with self.assertRaises(keychain.KeychainError) as cm:
                keychain.store(service, var, FAKE, keychain.MACOS, run=run)
            self.assertIn("line break", str(cm.exception))
            self.assertEqual(run.calls, [])

    def test_reading_and_deleting_are_not_affected(self):
        run = Run(stdout=(FAKE + "\n").encode())
        self.assertEqual(keychain.read("acme", "ACME_API_KEY", keychain.MACOS, run=run),
                         FAKE)


def security_words(line: str) -> list[str]:
    """Split one `security -i` line the way a shell-style reader does: double
    quotes group, and a backslash inside them keeps the next character."""
    words, cur, quoted, i, started = [], "", False, 0, False
    while i < len(line):
        c = line[i]
        if quoted:
            if c == "\\" and i + 1 < len(line):
                cur += line[i + 1]
                i += 2
                continue
            if c == '"':
                quoted = False
            else:
                cur += c
        elif c == '"':
            quoted = started = True
        elif c in " \t":
            if started or cur:
                words.append(cur)
            cur, started = "", False
        else:
            cur += c
        i += 1
    if started or cur:
        words.append(cur)
    return words


class MacQuoting(Base):
    def stored_line(self, value, service="acme", var="ACME_API_KEY"):
        run = Run(stdout=(value + "\n").encode())
        keychain.store(service, var, value, keychain.MACOS, run=run)
        argv, stdin = run.calls[0]
        self.assertEqual(argv, ["security", "-i"])
        return stdin.decode("utf-8")

    def test_quotes_and_backslashes_stay_inside_the_one_value(self):
        for value in ('a"b', "a\\b", 'a\\"b', '"', "\\", 'end\\', 'x" -s "other',
                      "it's $HOME `id` #!", 'tab\there', "ключ-κλειδί", "  spaced  "):
            line = self.stored_line(value)
            self.assertEqual(line.count("\n"), 1, value)
            self.assertTrue(line.endswith("\n"))
            self.assertEqual(security_words(line[:-1]),
                             ["add-generic-password", "-U", "-a", "ACME_API_KEY",
                              "-s", "stuntkey:acme", "-w", value], value)

    def test_the_quote_helper(self):
        q = keychain._security_quote
        self.assertEqual(q('a"b\\c'), '"a\\"b\\\\c"')
        self.assertEqual(q("plain"), '"plain"')
        self.assertEqual(q(""), '""')
        self.assertEqual(q("\\"), '"\\\\"')
        self.assertEqual(q('"'), '"\\""')

    def test_a_quote_in_the_service_name_cannot_start_a_new_word(self):
        line = self.stored_line(FAKE, service='ac"me -w "x')
        self.assertEqual(security_words(line[:-1])[5], 'stuntkey:ac"me -w "x')

    def test_the_injection_from_the_report_never_reaches_security(self):
        run = Run()
        with self.assertRaises(keychain.KeychainError):
            keychain.store("acme", "ACME_API_KEY", INJECT, keychain.MACOS, run=run)
        self.assertEqual(run.calls, [])


class TheCallersSayItInWords(Base):
    def test_import_reports_the_name_and_the_reason_not_a_traceback(self):
        catalog = recipes.load_recipes()
        var = recipes.env_vars(catalog["openai"])[0]
        d = tempfile.mkdtemp(prefix="lb", dir=_isolation.mktemp())
        path = os.path.join(d, "keys.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump({var: FAKE + "\nadd-generic-password -s x -w y"}, f)
        args = mock.Mock(file=path, paste=False, yes=True, delete_source=True)
        out = io.StringIO()
        with mock.patch.dict(os.environ, {"STUNTKEY_KEYCHAIN": "memory"}):
            keychain._memory.clear()
            self.addCleanup(keychain._memory.clear)
            code = connect_import.cmd_import(args, catalog, out=out)
            self.assertEqual(keychain._memory, {})
        text = out.getvalue()
        self.assertEqual(code, 1, text)
        self.assertIn("could not save " + var, text)
        self.assertIn("This key has a line break in it", text)
        self.assertNotIn("Traceback", text)
        self.assertNotIn(FAKE, text)
        self.assertTrue(os.path.exists(path))   # never deleted when a key was not saved

    def test_connect_does_not_put_it_in_the_keychain_and_explains(self):
        recipe = {"service": "acme", "env_var": "ACME_API_KEY"}
        out = io.StringIO()
        store = cli_mod.keychain_store(recipe, os.path.join(_isolation.mktemp(), ".env"),
                                       out=out, backend=keychain.MACOS,
                                       interactive=lambda: False)
        with mock.patch("subprocess.run", side_effect=AssertionError("tool started")):
            with self.assertRaises(connect_mod.SaveDeclined) as cm:
                store("ACME_API_KEY", FAKE + "\n")
        self.assertIn("line break", str(cm.exception))
        self.assertNotIn(FAKE, str(cm.exception))


if __name__ == "__main__":
    unittest.main()
