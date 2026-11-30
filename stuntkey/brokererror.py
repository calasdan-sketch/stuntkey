"""BrokerError, in a module that imports nothing from stuntkey, so the small modules
that raise it (policyfile, canary) do not become part of broker's import cycle."""
from __future__ import annotations


class BrokerError(Exception):
    """A refusal or failure. The text never contains the key."""

    def __init__(self, message: str, code: int = 5):
        super().__init__(message)
        self.code = code        # 5 = refused by policy, 7 = network, 4 = auth
