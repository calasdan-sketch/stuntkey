"""Round 15: a big, harmless file write must not be refused for being slow, and the
speed-up must not make the check weaker."""
import io
import json
import time
import unittest
from unittest import mock

import _isolation  # noqa: F401
from stuntkey import hook as hook_mod


def _write(content):
    return json.dumps({"tool_name": "Write", "tool_input": {"file_path": "/a/b.py", "content": content}})


def _run(text):
    out = io.StringIO()
    code = hook_mod.cmd_check(stdin=io.StringIO(text), out=out, err=io.StringIO())
    return code, out.getvalue()


def _varied(size):
    return "".join("def f%d(x):\n    return x + %d  # note\n" % (i, i) for i in range(size // 20))[:size]


class BigWrites(unittest.TestCase):
    def test_a_big_varied_file_passes_in_time(self):
        body = _varied(1_200_000)
        start = time.monotonic()
        code, out = _run(_write(body))
        self.assertEqual((code, out), (0, ""))
        self.assertLess(time.monotonic() - start, hook_mod.HOOK_BUDGET)

    def test_a_repeated_piece_is_read_once(self):
        with mock.patch.object(hook_mod, "steals_key", wraps=hook_mod.steals_key) as spy:
            self.assertEqual(_run(_write("a" * 1_200_000)), (0, ""))
        self.assertLessEqual(spy.call_count, 3)

    def test_a_leak_after_padding_is_still_caught(self):
        for pad in ("a" * 900_000, _varied(900_000)):
            code, out = _run(_write(pad + "\nprint(os.environ)\n"))
            self.assertIn("deny", out)

    def test_a_leak_inside_a_repeated_pad_is_still_caught(self):
        body = ("x = 1\n" * 4000 + "print(os.environ)\n") * 40
        self.assertIn("deny", _run(_write(body))[1])

    def test_a_small_call_gets_no_extra_time(self):
        seen = []
        real = hook_mod._check

        def spy(text):
            seen.append(hook_mod._DEADLINE[0] - time.monotonic())
            return real(text)
        with mock.patch.object(hook_mod, "_check", spy):
            _run(_write("x = 1"))
        self.assertLessEqual(seen[0], hook_mod.HOOK_BUDGET)


if __name__ == "__main__":
    unittest.main()
