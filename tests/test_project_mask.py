"""A value from the project's own keys file, printed by a program the agent
ran, is masked in the output (asked about on r/SideProject)."""
import json
import os
import tempfile
import unittest

from stuntkey import hook, projectmask

KEYS_FILE = ".env"
ODD = "hunter2-db-pass-0099"
URL = "postgres://app:s3cretpw99@db.internal:5432/app"


def _project(lines, name=KEYS_FILE):
    folder = tempfile.mkdtemp()
    with open(os.path.join(folder, name), "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    return folder


def _post(cwd, stdout):
    payload = {"hook_event_name": "PostToolUse", "tool_name": "Bash", "cwd": cwd,
               "tool_input": {"command": "pytest -q"},
               "tool_response": {"stdout": stdout, "stderr": "", "interrupted": False,
                                 "isImage": False}}
    return hook.check(json.dumps(payload))[1] or ""


class ProjectValues(unittest.TestCase):
    def test_secret_names_and_password_urls_are_picked(self):
        cwd = _project(["DB_PASSWORD=" + ODD, "DATABASE_URL=" + URL,
                        "NODE_ENV=development", "API_KEY=short", "PORT=3000"])
        self.assertEqual(sorted(projectmask.values(cwd, hook.TEMPLATE_SUFFIXES)), sorted([ODD, URL]))

    def test_templates_and_missing_folders_add_nothing(self):
        cwd = _project(["DB_PASSWORD=" + ODD], name=KEYS_FILE + ".example")
        self.assertEqual(projectmask.values(cwd, hook.TEMPLATE_SUFFIXES), [])
        self.assertEqual(projectmask.values(os.path.join(cwd, "nope")), [])


class OutputIsMasked(unittest.TestCase):
    def test_a_printed_value_is_hidden(self):
        cwd = _project(["DB_PASSWORD=" + ODD])
        out = _post(cwd, "E  could not log in with " + ODD)
        self.assertIn("[REDACTED]", out)
        self.assertNotIn(ODD, out)

    def test_ordinary_output_is_left_alone(self):
        cwd = _project(["DB_PASSWORD=" + ODD, "NODE_ENV=development"])
        self.assertEqual(_post(cwd, "3 passed in development mode"), "")

    def test_another_project_is_not_affected(self):
        _project(["DB_PASSWORD=" + ODD])
        self.assertEqual(_post(tempfile.mkdtemp(), "value " + ODD), "")


if __name__ == "__main__":
    unittest.main()
