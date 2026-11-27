"""Round 16: inline Python that imports stuntkey's command-line module could call main(['run', ...])
and was not stopped; any inline import of stuntkey is now refused. `python -m stuntkey` stays allowed."""
import unittest

import _isolation  # noqa: F401
from stuntkey import hook

BLOCKED = [
    "python -c \"import stuntkey.cli as c;c.main(['run','example','--','cmd'])\"",
    "python -c \"from stuntkey import cli; cli.main(['run','x','--','env'])\"",
    "python -c \"import os, stuntkey.cli\"",
    "python -c \"__import__('stuntkey.cli').cli.main(['status'])\"",
    "python -c \"import importlib; importlib.import_module('stuntkey.cli')\"",
    "py -3 -c \"import stuntkey.cmds\"",
]
ALLOWED = [
    "python -m stuntkey status",
    "python -c \"print('hello')\"",
    "python -m unittest discover",
    "pip install stuntkey",
    "python -c \"import stuntkey; print(stuntkey.__version__)\"",
    "python -c \"from stuntkey import __version__; print(__version__)\"",
]


class InlineImport(unittest.TestCase):
    def test_blocked(self):
        for cmd in BLOCKED:
            self.assertEqual(hook.inline_python_internals(cmd), hook.INLINE_PY_REASON, cmd)

    def test_allowed(self):
        for cmd in ALLOWED:
            self.assertIsNone(hook.inline_python_internals(cmd), cmd)


if __name__ == "__main__":
    unittest.main()
