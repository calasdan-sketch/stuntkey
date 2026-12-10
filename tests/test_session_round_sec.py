"""Round 15 (security): `revoke --all` cannot be undone by putting an old copy of the session file
back; the store folder and session files are owner-only; the proxy refuses a Content-Length that is
not plain digits and header values with line breaks.

Safety: synthetic keys only; HOME etc. redirected by `import _isolation`; the keychain is the
in-memory one; every folder is a temp dir."""
import http.client
import os
import shutil
import socket
import stat
import time
import unittest

import _isolation  # noqa: F401
from test_r14_proxy import _Base, CANARY, Upstream
from stuntkey import session as sess


class RevokeAllCannotBeUndone(_Base):
    def test_revoke_all_leaves_a_signed_tombstone_with_a_higher_counter(self):
        self.start()
        before = sess.load_file(self.guard.path, self.guard.key)
        self.assertEqual(sess.revoke(self.home), 1)
        after = sess.load_file(self.guard.path, self.guard.key)
        self.assertIsNotNone(after)
        self.assertGreater(after["gen"], before["gen"])
        self.assertIn("*", after["revoked"])
        self.assertEqual(self.post("openai", self.tokens["openai"])[0], 401)

    def test_a_restored_copy_is_refused_before_the_proxy_has_looked(self):
        self.start()
        path = self.guard.path
        backup = path + ".copy"
        shutil.copy2(path, backup)
        old = os.stat(path)
        sess.revoke(self.home)                      # the proxy has NOT made a request since
        shutil.copyfile(backup, path)               # put the old file (valid signature, same counter) back
        os.utime(path, ns=(old.st_atime_ns, old.st_mtime_ns))      # `cp -p`: even the time is the same
        status, text = self.post("openai", self.tokens["openai"])
        self.assertEqual(status, 401)
        self.assertEqual(Upstream.hits, [])

    def test_a_restored_copy_after_the_file_was_deleted(self):
        self.start()
        path = self.guard.path
        backup = path + ".copy"
        shutil.copy2(path, backup)
        os.remove(path)
        os.replace(backup, path)                    # a new file, old content, same counter
        self.assertEqual(self.post("openai", self.tokens["openai"])[0], 401)

    def test_a_hard_link_put_back_is_refused_too(self):
        self.start()
        path = self.guard.path
        link = path + ".hard"
        try:
            os.link(path, link)
        except (OSError, NotImplementedError, AttributeError):
            self.skipTest("no hard links here")
        sess.revoke(self.home)
        os.remove(path)
        os.link(link, path)
        self.assertEqual(self.post("openai", self.tokens["openai"])[0], 401)

    def test_a_missing_file_ends_the_run_at_the_next_look(self):
        self.start()
        os.remove(self.guard.path)
        self.assertIn("switched off", self.guard.ended() or "")

    def test_revoke_one_service_still_works_and_keeps_the_run_alive(self):
        self.start()
        self.assertEqual(sess.revoke(self.home, "openai"), 1)
        self.assertEqual(self.post("openai", self.tokens["openai"])[0], 401)
        self.assertEqual(self.post("anthropic", self.tokens["anthropic"], "/v1/messages")[0], 200)

    def test_the_tombstone_is_not_listed_as_a_live_run(self):
        self.start()
        sess.revoke(self.home)
        rows = sess.list_sessions(self.home, prune=False)
        self.assertTrue(all(r.get("state") != "active" for r in rows), rows)

    def test_a_forged_file_is_deleted_by_revoke_all(self):
        os.makedirs(sess.sessions_dir(self.home), exist_ok=True)
        junk = os.path.join(sess.sessions_dir(self.home), "99999.json")
        with open(junk, "w") as f:
            f.write("{}")
        sess.revoke(self.home)
        self.assertFalse(os.path.exists(junk))


@unittest.skipIf(os.name == "nt", "owner-only modes are a POSIX thing")
class OwnerOnly(_Base):
    def test_store_folder_and_session_files_are_owner_only(self):
        os.chmod(self.home, 0o755)                  # an existing folder made the old way
        self.start()
        self.assertEqual(stat.S_IMODE(os.stat(self.home).st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(os.stat(sess.sessions_dir(self.home)).st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(os.stat(self.guard.path).st_mode), 0o600)
        sess.revoke(self.home, "openai")            # a rewritten file keeps the mode
        self.assertEqual(stat.S_IMODE(os.stat(self.guard.path).st_mode), 0o600)
        sess.revoke(self.home)
        self.assertEqual(stat.S_IMODE(os.stat(self.guard.path).st_mode), 0o600)


class RequestHead(_Base):
    def raw(self, head: bytes, body: bytes = b""):
        s = socket.create_connection(("127.0.0.1", self.port), 5)
        s.settimeout(5)
        s.sendall(head + body)
        data = b""
        try:
            while True:
                chunk = s.recv(4096)
                if not chunk:
                    break
                data += chunk
        except socket.timeout:
            pass
        s.close()
        return data.split(b"\r\n")[0], data

    def request(self, extra: bytes, length: bytes = b"2"):
        tok = self.tokens["openai"].encode()
        return (b"POST /openai/v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n"
                b"Authorization: Bearer " % self.port + tok + b"\r\nContent-Type: application/json\r\n"
                b"Content-Length: " + length + b"\r\n" + extra + b"Connection: close\r\n\r\n")

    def test_a_plain_length_still_works(self):
        self.start()
        line, _ = self.raw(self.request(b"", b"2"), b"{}")
        self.assertIn(b" 200 ", line)

    def test_length_with_an_underscore_or_sign_or_space_is_refused(self):
        self.start()
        for bad in (b"1_0", b"+2", b"-0", b"0x2", b"2.0", b"\xd9\xa2", b"1 0"):
            with self.subTest(length=bad):
                line, data = self.raw(self.request(b"", bad), b"{}")
                self.assertIn(b" 400 ", line, bad)
        self.assertEqual(Upstream.hits, [])

    def test_a_header_value_with_a_line_break_is_refused(self):
        self.start()
        for extra in (b"X-Folded: a\r\n b\r\n", b"X-Folded: a\r\n\tb\r\n", b"Content-Type: x\r\n y\r\n"):
            with self.subTest(extra=extra):
                line, data = self.raw(self.request(extra), b"{}")
                self.assertIn(b" 400 ", line, extra)
        self.assertEqual(Upstream.hits, [])

    def test_the_connect_route_refuses_them_too(self):
        self.start(tunnel={})
        s = socket.create_connection(("127.0.0.1", self.port), 5)
        s.settimeout(5)
        s.sendall(b"CONNECT api.github.com:443 HTTP/1.1\r\nHost: api.github.com:443\r\nX-F: a\r\n b\r\n\r\n")
        line = s.recv(4096).split(b"\r\n")[0]
        s.close()
        self.assertIn(b" 400 ", line)


if __name__ == "__main__":
    unittest.main()
