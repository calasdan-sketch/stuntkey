"""A module that is imported the first time something in it is used.

The hook starts a new Python for every tool call, so what it imports before it
answers is most of its time. Modules it needs only on rare paths (installing the
hook, writing a backup) are named at the top of hook.py as before, but loaded
when first touched. Reading, setting and deleting an attribute all act on the
real module, so `mock.patch.object(hook.subprocess, "run", ...)` in a test still
reaches the real thing.
"""

from __future__ import annotations

import importlib


class LazyModule:
    __slots__ = ("_lazy_name", "_lazy_mod")

    def __init__(self, name: str):
        object.__setattr__(self, "_lazy_name", name)
        object.__setattr__(self, "_lazy_mod", None)

    def _load(self):
        mod = object.__getattribute__(self, "_lazy_mod")
        if mod is None:
            mod = importlib.import_module(object.__getattribute__(self, "_lazy_name"))
            object.__setattr__(self, "_lazy_mod", mod)
        return mod

    def __getattr__(self, attr):
        return getattr(self._load(), attr)

    def __setattr__(self, attr, value):
        setattr(self._load(), attr, value)

    def __delattr__(self, attr):
        delattr(self._load(), attr)

    def __dir__(self):
        return dir(self._load())

    def __repr__(self):
        return f"<lazy module {object.__getattribute__(self, '_lazy_name')!r}>"
