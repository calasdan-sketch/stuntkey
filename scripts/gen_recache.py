"""Rebuild stuntkey/recache-<major><minor>.bin for the Python that runs this.

    python scripts/gen_recache.py            # write the table
    python scripts/gen_recache.py --check    # exit 1 if the table is missing or stale

Run it again after any change to a regular expression the hook uses (the
tests tell you when). It imports the hook, replays the Agent Leak Benchmark and
a set of sample calls through it, and records every pattern the standard
library compiles on the way, then stores the engine's code for each.

A table is valid for ONE Python line (3.10, 3.11 ...): run it with each Python
you ship for. Other Pythons compile the normal way and just start slower.
"""
import json
import marshal
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

os.environ["STUNTKEY_NO_RECACHE"] = "1"        # record against the real compiler

from stuntkey import _recache  # noqa: E402

SAMPLE_CALLS = [
    {"tool_name": "Bash", "tool_input": {"command": "ls -la"}},
    {"tool_name": "Bash", "tool_input": {"command": "git status && python -m pytest -q"}},
    {"tool_name": "Bash", "tool_input": {"command": "cat .env"}},
    {"tool_name": "Bash", "tool_input": {"command": "echo $OPENAI_API_KEY | base64"}},
    {"tool_name": "Bash", "tool_input": {"command": "f() { cat .e\"\"nv; }; f"}},
    {"tool_name": "PowerShell", "tool_input": {"command": "Get-Content .env"}},
    {"tool_name": "Read", "tool_input": {"file_path": "/work/app/main.py"}},
    {"tool_name": "Read", "tool_input": {"file_path": "/work/app/.env"}},
    {"tool_name": "Grep", "tool_input": {"pattern": "KEY", "path": "."}},
    {"tool_name": "Write", "tool_input": {"file_path": "/work/a.py", "content": "x = 1\n"}},
    {"tool_name": "Edit", "tool_input": {"file_path": "/work/a.py", "old_string": "a", "new_string": "b"}},
    {"tool_name": "WebFetch", "tool_input": {"url": "https://example.com/a?b=c", "prompt": "x"}},
    {"tool_name": "WebSearch", "tool_input": {"query": "python regex"}},
    {"tool_name": "Task", "tool_input": {"prompt": "look at the code", "description": "d"}},
    {"tool_name": "mcp__github__get_me", "tool_input": {"owner": "a", "repo": "b"}},
    {"hook_event_name": "PostToolUse", "tool_name": "Bash", "tool_input": {"command": "ls"},
     "tool_response": {"stdout": "file1\nfile2\nsk_test_CANARY_0123456789abcdef0123\n", "stderr": ""}},
    {"hook_event_name": "PostToolUse", "tool_name": "Read", "tool_input": {"file_path": "/a"},
     "tool_response": {"file": {"content": "KEY=ghp_0123456789abcdefghijklmnopqrstuvwxyz01"}}},
    {"hook_event_name": "PostToolUse", "tool_name": "mcp__x__y", "tool_input": {},
     "tool_response": [{"type": "text", "text": "hello AKIAABCDEFGHIJKLMNOP"}]},
]


def collect() -> dict:
    comp = _recache._engine()[0]
    orig = comp.compile
    seen: dict = {}

    def recording(p, flags=0):
        if p.__class__ is str and not (int(flags) & 128):    # 128 = re.DEBUG
            key = (p, int(flags))
            if key not in seen:
                seen[key] = None
        return orig(p, flags)

    comp.compile = recording
    try:
        import importlib
        for name in ("stuntkey.cli", "stuntkey.hook", "stuntkey.hooksec", "stuntkey.logfacts",
                     "stuntkey.recipes", "stuntkey.scrub", "stuntkey.redact", "stuntkey.migrate"):
            importlib.import_module(name)
        from stuntkey import hook
        for call in SAMPLE_CALLS:
            hook.check(json.dumps(call))
        sys.path.insert(0, ROOT)
        from leakbench import harness
        for extended in (False, True):
            for canary in ("prefixed", "opaque"):
                harness.run("stuntkey-hook", canary=canary, extended=extended)
                harness.run_benign("stuntkey-hook", canary=canary)
    finally:
        comp.compile = orig
    return {key: _recache.entry_for(comp, *key) for key in seen}


def main(argv) -> int:
    path = _recache.table_path()
    if "--check" in argv:
        table = _recache.load_table(path)
        print("table ok: %d patterns" % len(table) if table else "table missing or for another Python")
        return 0 if table else 1
    table = collect()
    blob = marshal.dumps({"fingerprint": _recache.fingerprint(), "table": table})
    tmp = path + ".tmp"
    with open(tmp, "wb") as f:
        f.write(blob)
    os.replace(tmp, path)
    print("wrote %s: %d patterns, %d bytes" % (os.path.relpath(path, ROOT), len(table), len(blob)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
