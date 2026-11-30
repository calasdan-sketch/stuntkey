import json, os, tempfile, unittest
from unittest import mock
from stuntkey import hook, canary


class CanaryHook(unittest.TestCase):
    def test_policy_file_write_refused(self):
        for path in (".stuntkey/policy.json", "/home/u/.stuntkey/policyfile.approved", "x/.stuntkey/canary.json"):
            payload = {"tool_name": "Write", "tool_input": {"file_path": path, "content": "{}"}}
            code, out = hook.check(json.dumps(payload))
            self.assertIn("deny", out, path)

    def test_shell_redirect_into_policy_refused(self):
        payload = {"tool_name": "Bash", "tool_input": {"command": "echo {} > .stuntkey/policy.json"}}
        code, out = hook.check(json.dumps(payload))
        self.assertIn("deny", out)

    def test_canary_in_payload_refused(self):
        with mock.patch.object(hook, "_canary_hit", return_value=True):
            payload = {"tool_name": "Bash", "tool_input": {"command": "echo hi"}}
            code, out = hook.check(json.dumps(payload))
            self.assertIn("decoy", out)

    def test_no_canary_planted_is_quiet(self):
        payload = {"tool_name": "Bash", "tool_input": {"command": "echo hi"}}
        self.assertEqual(hook.check(json.dumps(payload))[1], "")


if __name__ == "__main__":
    unittest.main()
