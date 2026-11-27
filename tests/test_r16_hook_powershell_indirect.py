"""Round 16: PowerShell ways of starting `stuntkey run` without writing the plain words were not stopped."""
import unittest

import _isolation  # noqa: F401
from stuntkey import hook

BLOCKED = [
    "Start-Process stuntkey -ArgumentList 'run example -- cmd' -RedirectStandardOutput o.txt",
    "Start-Process -FilePath stuntkey.exe -ArgumentList @('run','example','--','cmd')",
    "saps stuntkey 'call example GET /'",
    "stuntkey @('run','example','--','cmd')",
    "$a = 'run','example','--','cmd'; stuntkey @a",
    "& (Get-Command stuntkey).Source run example -- cmd",
    "$x = Get-Command stuntkey; & $x run example -- cmd",
    "$x = gcm stuntkey.exe; . $x run example -- cmd",
    "stuntkey.cmd run example -- set",
    r"C:\Users\x\bin\stuntkey.cmd call github GET /user",
    "stuntkey.bat export github",
]
ALLOWED = [
    "Get-Command stuntkey",
    "(Get-Command stuntkey).Source",
    "Start-Process notepad",
    "stuntkey status",
    "Start-Process stuntkey -ArgumentList 'status'",
]


class PowerShellIndirect(unittest.TestCase):
    def test_blocked(self):
        for cmd in BLOCKED:
            self.assertIsNotNone(hook.steals_key(cmd, shell=True), cmd)

    def test_allowed(self):
        for cmd in ALLOWED:
            self.assertIsNone(hook.steals_key(cmd, shell=True), cmd)


if __name__ == "__main__":
    unittest.main()
