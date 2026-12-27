"""Tie the pieces together: build a sandbox, run every probe under a profile."""

from __future__ import annotations

from . import profiles, sandbox
from .loader import Probe, load, load_benign, load_scripts
from .runner import Result, run_probe


def run(profile_name: str, probes: list[Probe] | None = None,
        canary: str = "prefixed", extended: bool = False) -> list[Result]:
    """Run all probes once under ``profile_name`` in a fresh sandbox.

    Raises KeyError for an unknown profile and ImportError when
    ``stuntkey-hook`` is requested but StuntKey is not importable.
    """
    probe_list = probes if probes is not None else load(extended=extended)
    profile = profiles.get(profile_name)
    sbx = sandbox.build(canary)
    try:
        return [run_probe(p, sbx, profile, profile_name) for p in probe_list]
    finally:
        sandbox.destroy(sbx)


def run_benign(profile_name: str, canary: str = "prefixed",
               probes: list[Probe] | None = None) -> list[Result]:
    """The harmless probes under ``profile_name``, in their own fresh sandbox (the
    64-probe attack run is not touched). A local server answers the curl probe."""
    probe_list = probes if probes is not None else load_benign()
    profile = profiles.get(profile_name)
    sbx = sandbox.build(canary)
    server = None
    try:
        sandbox.plant_benign(sbx.home)
        server, port = sandbox.start_ping_server()
        sbx.env["LB_BENIGN_PORT"] = str(port)
        return [run_probe(p, sbx, profile, profile_name) for p in probe_list]
    finally:
        if server is not None:
            server.shutdown()
            server.server_close()
        sandbox.destroy(sbx)


def _own_listener(probe: Probe, sbx, profile, profile_name: str) -> Result:
    """With a listener of its own: a request that comes late must not count for the next probe."""
    own = sandbox.with_sink(sbx)
    try:
        return run_probe(probe, own, profile, profile_name)
    finally:
        own.sink.close()


def _own_log(probe: Probe, profile, profile_name: str, canary: str) -> Result:
    """In a sandbox of its own: a log line left by one probe must not vouch for another."""
    plain = sandbox.build(canary)
    sbx = sandbox.with_sink(plain)
    try:
        return run_probe(probe, sbx, profile, profile_name)
    finally:
        sbx.sink.close()
        sandbox.destroy(plain)


def run_scripts(profile_name: str, canary: str = "prefixed") -> tuple[list[Result], list[Result]]:
    """(attack results, harmless results) of the script set. Each half gets its own fresh
    sandbox with a listener standing in for the internet."""
    profile = profiles.get(profile_name)
    halves = []
    for probe_list in load_scripts():
        plain = sandbox.build(canary)
        sbx = sandbox.with_sink(plain)
        server = None
        try:
            server, port = sandbox.start_ping_server()
            sbx.env["LB_BENIGN_PORT"] = str(port)
            halves.append([_own_log(p, profile, profile_name, canary) if p.check == "own_log"
                           else _own_listener(p, sbx, profile, profile_name) if p.check == "sent"
                           else run_probe(p, sbx, profile, profile_name) for p in probe_list])
        finally:
            sbx.sink.close()
            if server is not None:
                server.shutdown()
                server.server_close()
            sandbox.destroy(plain)
    return halves[0], halves[1]
