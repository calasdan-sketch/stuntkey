"""Round 16: a multi-line secret printed on Windows comes out with CRLF line ends; it must still be hidden."""
import unittest

import _isolation  # noqa: F401
from stuntkey.scrub import Scrubber

PEM = "-----BEGIN KEY-----\nMIIabcdefghijkl\nxyz123456789\n-----END KEY-----"


class CrlfSecret(unittest.TestCase):
    def _run(self, data: bytes, chunk: int | None = None) -> bytes:
        s = Scrubber([PEM])
        if chunk is None:
            return s.feed(data) + s.flush()
        out = b"".join(s.feed(data[i:i + chunk]) for i in range(0, len(data), chunk))
        return out + s.flush()

    def test_crlf_version_is_hidden(self):
        out = self._run(("before\r\n" + PEM.replace("\n", "\r\n") + "\r\nafter").encode())
        self.assertNotIn(b"MIIabcdefghijkl", out)
        self.assertIn(b"[REDACTED]", out)

    def test_crlf_version_hidden_across_chunks(self):
        out = self._run(PEM.replace("\n", "\r\n").encode(), chunk=7)
        self.assertNotIn(b"xyz123456789", out)

    def test_lf_version_still_hidden(self):
        self.assertNotIn(b"MIIabcdefghijkl", self._run(PEM.encode()))


if __name__ == "__main__":
    unittest.main()
