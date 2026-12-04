"""Launch round: the TLS settings for calls that carry a key are built by hand, so
SSLKEYLOGFILE, SSL_CERT_FILE and SSL_CERT_DIR from the environment are not obeyed, and
the computer's own trusted roots still load. The pretend API is a local TLS listener
with a certificate made for the test; no real network."""
import http.client
import os
import shutil
import ssl
import subprocess
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

import _isolation
from stuntkey import broker

HOST = "api.stuntkey-test.example"


class Hello(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")


class Settings(unittest.TestCase):
    def test_the_key_log_variable_is_not_obeyed(self):
        log = os.path.join(_isolation.mktemp(), "keys.log")
        with mock.patch.dict(os.environ, {"SSLKEYLOGFILE": log}):
            usual = ssl.create_default_context()
            ours = broker.tls_context(fresh=True)
        self.assertEqual(usual.keylog_filename, log)        # what Python does by default
        self.assertIsNone(ours.keylog_filename)

    def test_the_chain_and_the_name_are_checked(self):
        ctx = broker.tls_context(fresh=True)
        self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(ctx.check_hostname)
        self.assertGreaterEqual(ctx.minimum_version, ssl.TLSVersion.TLSv1_2)

    def test_the_computers_own_roots_load_whatever_the_variables_say(self):
        """Roots from the built-in places are there, with the variables pointing at
        nothing useful. (Skipped where this Python has no store of its own.)"""
        paths = ssl.get_default_verify_paths()
        if os.name != "nt" and not (os.path.isfile(paths.openssl_cafile or "")
                                    or os.path.isdir(paths.openssl_capath or "")):
            self.skipTest("this Python's OpenSSL has no built-in certificate place")
        empty = _isolation.mktemp()
        junk = os.path.join(empty, "none.pem")
        open(junk, "w").close()
        with mock.patch.dict(os.environ, {"SSL_CERT_FILE": junk, "SSL_CERT_DIR": empty}):
            probe = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            self.assertGreaterEqual(broker._system_roots(probe), 1)
            if os.path.isfile(paths.openssl_cafile or "") or os.name == "nt":
                self.assertGreater(probe.cert_store_stats()["x509_ca"], 0)

    def test_every_connection_that_carries_a_key_uses_it(self):
        conn = broker._Pinned("api.example.com", ip="203.0.113.5")
        self.assertIs(conn._context, broker.tls_context())
        self.assertIsNone(conn._context.keylog_filename)


@unittest.skipUnless(shutil.which("openssl"), "needs the openssl program to make a certificate")
class APlantedRoot(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = _isolation.mktemp()
        cls.cert, cls.key = os.path.join(cls.dir, "ca.pem"), os.path.join(cls.dir, "key.pem")
        made = subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", cls.key,
             "-out", cls.cert, "-days", "2", "-subj", f"/CN={HOST}",
             "-addext", f"subjectAltName=DNS:{HOST}"], capture_output=True, text=True)
        if made.returncode != 0:
            raise unittest.SkipTest("this openssl could not make the test certificate")
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), Hello)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(cls.cert, cls.key)
        cls.srv.socket = tls.wrap_socket(cls.srv.socket, server_side=True)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.port = cls.srv.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def get(self, context):
        conn = broker._Pinned(HOST, ip="127.0.0.1", port=self.port, timeout=10, context=context)
        try:
            conn.request("GET", "/")
            return conn.getresponse().read()
        finally:
            conn.close()

    def test_a_root_named_in_ssl_cert_file_is_trusted_by_default_but_not_by_us(self):
        log = os.path.join(self.dir, "keys.log")
        with mock.patch.dict(os.environ, {"SSL_CERT_FILE": self.cert, "SSLKEYLOGFILE": log}):
            # the hole: Python's usual settings take the root from the variable
            self.assertEqual(self.get(ssl.create_default_context()), b"ok")
            self.assertTrue(os.path.getsize(log) > 0, "the usual settings wrote no key log")
            os.remove(log)
            with self.assertRaises((ssl.SSLCertVerificationError, OSError)) as cm:
                self.get(broker.tls_context(fresh=True))
            self.assertIsInstance(cm.exception, ssl.SSLError)
            self.assertFalse(os.path.exists(log), "a key log was written")

    def test_a_root_in_ssl_cert_dir_is_not_trusted_either(self):
        with mock.patch.dict(os.environ, {"SSL_CERT_DIR": self.dir}):
            with self.assertRaises(ssl.SSLError):
                self.get(broker.tls_context(fresh=True))

    def test_a_brokered_stream_to_it_is_refused_as_a_network_error(self):
        with mock.patch.dict(os.environ, {"SSL_CERT_FILE": self.cert}):
            with mock.patch.object(broker, "_TLS", None):
                connect = lambda host, timeout: broker._Pinned(
                    host, ip="127.0.0.1", port=self.port, timeout=timeout)
                with self.assertRaises(broker.BrokerError) as cm:
                    broker.open_stream(HOST, "127.0.0.1", "GET", "/", {}, None, 10, connect)
        self.assertEqual(cm.exception.code, 7)
        self.assertIn("network error", str(cm.exception))


if __name__ == "__main__":
    unittest.main()
