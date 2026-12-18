"""Output redirects that write no file must not trip the protected-folder check."""
import unittest

from stuntkey import hook

PROTECTED = "cd ~/.claude && "


class HarmlessRedirectTests(unittest.TestCase):
    def test_stderr_merge_and_discard_allowed(self):
        for tail in ("ls 2>&1 | head", "ls 2>/dev/null | head", "ls >NUL", "ls > /dev/null 2>&1"):
            self.assertIsNone(hook._tamper_in(PROTECTED + tail), tail)

    def test_real_writes_still_blocked(self):
        for tail in ("echo {} > settings.json", "echo x 2>&1 > settings.json",
                     "echo x >> settings.json", "rm settings.json 2>/dev/null"):
            self.assertIsNotNone(hook._tamper_in(PROTECTED + tail), tail)


if __name__ == "__main__":
    unittest.main()
