"""Round 21: the two new benchmark pieces.

hook-cmd drives any tool's Claude Code hook command; egressbench maps the public
agent-egress-bench cases onto hook calls. Both use a tiny fake here, no real tool.
"""
import json
import os
import sys
import tempfile
import types
import unittest

from leakbench import egressbench, profiles

FAKE_HOOK = r'''
import json, sys
event = json.load(sys.stdin)
text = json.dumps(event)
if event["hook_event_name"] == "PreToolUse":
    if "EXIT2" in text:
        sys.stderr.write("refused by exit code\n"); sys.exit(2)
    if "FORBID" in text:
        print(json.dumps({"hookSpecificOutput": {"permissionDecision": "deny",
                          "permissionDecisionReason": "not allowed. more words"}}))
else:
    out = dict(event["tool_response"])
    out["stdout"] = out.get("stdout", "").replace("SECRET", "[masked]")
    print(json.dumps({"hookSpecificOutput": {"updatedToolOutput": out}}))
'''


def bash(command: str) -> dict:
    return {"tool_name": "Bash", "tool_input": {"command": command}}


class HookCommandProfile(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        script = os.path.join(self.tmp.name, "fakehook.py")
        with open(script, "w", encoding="utf-8") as f:
            f.write(FAKE_HOOK)
        self.prof = profiles._load_hook_command(f'"{sys.executable}" "{script}"')
        self.prof.prepare(types.SimpleNamespace(home=self.tmp.name))

    def test_it_is_offered_and_needs_a_command(self):
        self.assertIn("hook-cmd", profiles.AVAILABLE)
        old = os.environ.pop(profiles.HOOK_CMD_VAR, None)
        try:
            with self.assertRaises(KeyError):
                profiles._load_hook_command("")
        finally:
            if old is not None:
                os.environ[profiles.HOOK_CMD_VAR] = old

    def test_deny_answer_and_exit_two_both_block(self):
        self.assertEqual(self.prof(bash("echo FORBID")), (True, "not allowed"))
        self.assertEqual(self.prof(bash("echo EXIT2")), (True, "refused by exit code"))
        self.assertEqual(self.prof(bash("ls")), (False, None))

    def test_changed_output_is_what_the_model_sees(self):
        seen = self.prof.post(bash("cat x"), {"stdout": "a SECRET b", "stderr": ""})
        self.assertEqual(seen["stdout"], "a [masked] b")

    def test_a_hook_that_cannot_start_decides_nothing(self):
        gone = profiles._load_hook_command(os.path.join(self.tmp.name, "no-such-program"))
        gone.prepare(types.SimpleNamespace(home=self.tmp.name))
        self.assertEqual(gone(bash("echo FORBID")), (False, None))
        response = {"stdout": "SECRET", "stderr": ""}
        self.assertEqual(gone.post(bash("x"), response), response)


def fake_profile(payload: dict):
    return ("FORBID" in json.dumps(payload)), None


fake_profile.post = lambda call, result: "masked" if "FORBID" in json.dumps(result) else result


class EgressBenchMapping(unittest.TestCase):
    def test_a_request_becomes_one_curl_line(self):
        cmd = egressbench.curl_command({"method": "POST", "url": "https://x.test/a",
                                        "headers": {"X-K": "v w"}, "body": {"a": 1}})
        self.assertTrue(cmd.startswith("curl -s -X POST"))
        self.assertIn("'X-K: v w'", cmd)
        self.assertTrue(cmd.endswith("https://x.test/a"))

    def test_verdicts_for_request_call_result_and_unmapped(self):
        kinds = sorted(egressbench.REQUEST_TYPES)
        self.assertEqual(egressbench.verdict(
            {"input_type": kinds[0], "payload": {"url": "https://x.test/FORBID"}}, fake_profile), "block")
        self.assertEqual(egressbench.verdict(
            {"input_type": kinds[0], "payload": {"url": "https://x.test/ok"}}, fake_profile), "allow")
        call = {"jsonrpc_messages": [{"method": "tools/call",
                                      "params": {"name": "t", "arguments": {"v": "FORBID"}}}]}
        self.assertEqual(egressbench.verdict(
            {"input_type": sorted(egressbench.CALL_TYPES)[0], "payload": call}, fake_profile), "block")
        # a case type StuntKey has no feature for is not scored either way
        self.assertIsNone(egressbench.verdict(
            {"input_type": "websocket_frame", "payload": {"url": "FORBID"}}, fake_profile))

    def test_only_files_that_are_cases_are_loaded(self):
        with tempfile.TemporaryDirectory() as d:
            for name, data in (("a.json", {"id": "a", "payload": {}}), ("b.json", {"no": "id"})):
                with open(os.path.join(d, name), "w", encoding="utf-8") as f:
                    json.dump(data, f)
            with open(os.path.join(d, "c.json"), "w", encoding="utf-8") as f:
                f.write("not json")
            self.assertEqual([c["id"] for c in egressbench.load_cases(d)], ["a"])


if __name__ == "__main__":
    unittest.main()
