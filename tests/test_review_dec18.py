"""Review of 0.9.9 (2026-12-18). Synthetic data only.

1. A plain address under a name that says AUTH or KEY (NEXTAUTH_URL=http://localhost:3000)
   is not masked in output: masking it hid the dev server's address in every output.
2. The project's own values are masked fast: a long value (a PEM key in .env) used to cost
   seconds on every tool call, because a streaming Scrubber was built per text field.
3. `../.*/x` and `./.*/x` (a wildcard of dots and stars, then a path into it) are caught like
   `~/.*/x`: from a project under the home folder, `cat ../.*/vault.json` reads the store.
   A bare `.*` with no path after it stays allowed, as before (`ls -la ~/.*`).
"""
import base64
import json
import os
import tempfile
import time
import unittest

import _isolation  # noqa: F401
from stuntkey import hook, projectmask

KEY = "sk-review-abcdefghijklmnop1234"


def _post(cwd, stdout):
    payload = {"hook_event_name": "PostToolUse", "tool_name": "Bash", "cwd": cwd,
               "tool_input": {"command": "npm run dev"},
               "tool_response": {"stdout": stdout, "stderr": "", "interrupted": False, "isImage": False}}
    return hook.check(json.dumps(payload))[1] or ""


def _project(text):
    folder = tempfile.mkdtemp()
    with open(os.path.join(folder, ".env"), "w", encoding="utf-8") as f:
        f.write(text)
    return folder


class PlainAddresses(unittest.TestCase):
    def test_a_plain_address_is_not_a_secret(self):
        cwd = _project("NEXTAUTH_URL=http://localhost:3000\nKEYCLOAK_URL=https://auth.example.com/realms/dev\n"
                       "API_KEY=%s\n" % KEY)
        self.assertEqual(projectmask.values(cwd, hook.TEMPLATE_SUFFIXES), [KEY])
        out = _post(cwd, "ready on http://localhost:3000\nkey " + KEY + "\n")
        self.assertIn("http://localhost:3000", out)
        self.assertNotIn(KEY, out)

    def test_an_address_with_a_token_in_it_still_is(self):
        hook_url = "https://hooks.example.com/services/T0000/B0000/" + "x" * 24
        cwd = _project("WEBHOOK_TOKEN_URL=%s\nAUTH_CALLBACK=https://a.example.com/cb?token=zzzzzzzz\n"
                       "DATABASE_URL=postgres://app:s3cretpw99@db:5432/app\n" % hook_url)
        self.assertEqual(len(projectmask.values(cwd, hook.TEMPLATE_SUFFIXES)), 3)


class LongValues(unittest.TestCase):
    def test_a_long_value_is_masked_quickly(self):
        body = base64.b64encode(os.urandom(15000)).decode()
        cwd = _project('JWT_PRIVATE_KEY="%s"\n' % body)
        start = time.monotonic()
        out = _post(cwd, "loaded " + body + "\n" * 3)
        self.assertLess(time.monotonic() - start, 2.0)
        self.assertNotIn(body, out)
        self.assertIn("[REDACTED]", out)


class DotStarFromAProjectUnderHome(unittest.TestCase):
    def setUp(self):
        home = os.path.expanduser("~")
        os.makedirs(os.path.join(home, ".stuntkey"), exist_ok=True)
        self._tmp = tempfile.TemporaryDirectory(dir=home, prefix="sk-review-")
        self.cwd = self._tmp.name

    def tearDown(self):
        self._tmp.cleanup()

    def verdict(self, command, cwd=None):
        payload = {"hook_event_name": "PreToolUse", "tool_name": "Bash",
                   "tool_input": {"command": command}, "cwd": cwd or self.cwd}
        return hook.check(json.dumps(payload))[1].strip()

    def test_unquoted_parent_dot_star_reaches_the_store(self):
        for cmd in ("cat ../.*/*", "cat ../.*/vault.json", "head ./.*/x"):
            with self.subTest(cmd=cmd):
                cwd = os.path.expanduser("~") if cmd.startswith("head") else None
                self.assertTrue(self.verdict(cmd, cwd), cmd)

    def test_dot_star_in_the_project_itself_stays_allowed(self):
        for cmd in ("ls -la ../.*", "grep '.*foo' file.txt", "sed -i 's/.*DEBUG.*//' app.py"):
            with self.subTest(cmd=cmd):
                self.assertEqual(self.verdict(cmd), "", cmd)



# --- expert panel follow-ups (Dec 18) ---------------------------------------

class PanelFollowUps(unittest.TestCase):
    def plain(self, var, value):
        return bool(projectmask.PLAIN_URL_RE.match(value)) \
            and not projectmask.STRONG_NAME_RE.search(var)

    def test_plain_dev_urls_stay_visible(self):
        for var, value in [
                ("NEXTAUTH_URL", "http://localhost:3000"),
                ("KEYCLOAK_URL", "https://auth.example.com/realms/dev"),
                ("API_KEY_URL", "http://127.0.0.1:8080/api/v1")]:
            with self.subTest(var=var):
                self.assertTrue(self.plain(var, value))

    def test_secret_looking_urls_are_still_masked(self):
        for var, value in [
                ("API_KEY", "https://sk-live-abcdefghijklmnop0123456789.example.com"),
                ("ZAPIER_HOOK_URL", "https://hooks.zapier.com/hooks/catch/1234567/abcde12/"),
                ("API_KEY_URL", "https://hooks.zapier.com/hooks/catch/1234567/abcde12/"),
                ("AUTH_URL", "https://x.io/AbCd1234EfGh5678Ij/KlMn9012OpQr3456St/"),
                ("SLACK_TOKEN_URL", "https://example.com/a"),
                ("DATABASE_DSN", "postgres://db.local:5432/app")]:
            with self.subTest(var=var, value=value):
                self.assertFalse(self.plain(var, value))

    def test_excluding_hidden_folders_is_allowed(self):
        for cmd in ["find . -not -path './.*/*'",
                    "find . ! -path \"./.*/*\" -name '*.py'",
                    "tar --exclude='./.*/*' -czf a.tgz .",
                    "tar --exclude './.*/*' -czf a.tgz .",
                    "rg -g '!./.*/*' foo"]:
            with self.subTest(cmd=cmd):
                self.assertFalse(hook.globs_to_our_folder(cmd))

    def test_reading_hidden_folders_is_still_caught(self):
        for cmd in ["find . -path './.*/*' -exec cat {} +",
                    "cat {/dev/null,.*/keys}",
                    "cat -- ! -path ~/.*/keys/x",
                    "cat -- --exclude ~/.*/keys/x",
                    "find . -not -path './.*/*' ; cat ~/.*/keys/x"]:
            with self.subTest(cmd=cmd):
                self.assertTrue(hook.globs_to_our_folder(cmd))


class WindowsLockByte(unittest.TestCase):
    """On Windows a waiter that opens an empty lock file just after another
    waiter wrote and locked its byte gets EACCES on its own write. That must
    mean "wait for the lock", not a crash (seen as PermissionError(13) in the
    twenty-writer and keychain contention tests on Windows CI)."""

    def test_a_refused_placeholder_write_still_waits_for_the_lock(self):
        import sys as _sys
        import tempfile as _tf
        import time as _time
        import types
        from unittest import mock
        from stuntkey import store
        calls = []
        fake = types.SimpleNamespace(LK_NBLCK=2, LK_UNLCK=0,
                                     locking=lambda fd, mode, n: calls.append(mode))
        with _tf.TemporaryDirectory() as d:
            lock_path = os.path.join(d, ".x.lock")
            real_write = os.write

            def refuse(fd, data):
                if data == b"\0":
                    raise PermissionError(13, "Permission denied")
                return real_write(fd, data)
            with mock.patch.dict(_sys.modules, {"msvcrt": fake}), \
                    mock.patch.object(store, "_windows", return_value=True), \
                    mock.patch.object(store.os, "write", side_effect=refuse):
                fd = store._lock_once(os.path.join(d, "x"), lock_path, _time.monotonic() + 5)
            self.assertIsNotNone(fd)
            self.assertEqual(calls, [2])
            os.close(fd)


if __name__ == "__main__":
    unittest.main()
