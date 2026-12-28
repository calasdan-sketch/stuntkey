"""A value from the project's own keys file, printed by a program the agent
ran, is masked in the output (asked about on r/SideProject)."""
import json
import os
import secrets
import shutil
import tempfile
import time
import unittest
from unittest import mock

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


class TheRestOfTheProject(unittest.TestCase):
    def setUp(self):
        self.top = tempfile.mkdtemp(prefix="skpm")
        self.addCleanup(shutil.rmtree, self.top, True)
        self.made = "q7" + secrets.token_hex(12)

    def put(self, where, text):
        path = os.path.join(self.top, *where.split("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
        return os.path.dirname(path)

    def seen(self, cwd, root=None):
        with mock.patch.dict(os.environ, {"CLAUDE_PROJECT_DIR": root or self.top}):
            return _post(cwd, "it said " + self.made)

    def test_a_keys_file_above_below_and_beside(self):
        api, web = self.put("api/main.py", ""), self.put("web/index.js", "")
        for where in (KEYS_FILE, "api/" + KEYS_FILE, "deploy/prod.env"):
            self.put(where, "APP_SECRET=" + self.made + "\n")
            for cwd in (self.top, api, web):
                out = self.seen(cwd)
                self.assertIn("[REDACTED]", out, (where, cwd))
                self.assertNotIn(self.made, out)
            os.remove(os.path.join(self.top, *where.split("/")))
        self.assertEqual(self.seen(api), "")

    def test_a_config_file(self):
        for name, text in (("config.json", '{"db": {"apiKey": "%s"}}'), ("app/settings.yaml", "client-secret: %s\n"),
                           ("appsettings.Production.json", '{"ApiKey": "%s"}'), ("secrets.toml", 'token = "%s"\n')):
            self.put(name, text % self.made)
            self.assertNotEqual(self.seen(self.top), "", name)
            os.remove(os.path.join(self.top, *name.split("/")))

    def test_ordinary_settings_are_not_hidden(self):
        words = "a-long-ordinary-name"
        self.put("config.json", json.dumps({"apiKey": words, "cacheKey": self.made, "name": self.made}))
        self.put("config.example.json", json.dumps({"apiKey": self.made}))
        self.assertEqual(projectmask.project_values(self.top, self.top), [])

    def test_what_is_not_the_project_is_not_read(self):
        inside = self.put("project/src/a.py", "")
        project = os.path.dirname(inside)
        self.put(KEYS_FILE, "APP_SECRET=" + self.made + "\n")                      # above the project
        self.put("project/node_modules/x/" + KEYS_FILE, "APP_SECRET=" + self.made + "\n")
        self.assertEqual(self.seen(inside, project), "")
        # a project folder the call is not in says nothing about it
        self.assertEqual(projectmask.project_values(inside, os.path.join(self.top, "proj")), [])

    def test_a_home_folder_is_not_walked(self):
        self.put("other/" + KEYS_FILE, "APP_SECRET=" + self.made + "\n")
        with mock.patch.dict(os.environ, {"HOME": self.top, "USERPROFILE": self.top}):
            self.assertEqual(projectmask.project_values(self.top, self.top), [])
        self.assertEqual(projectmask.project_values(self.top, self.top), [self.made])

    def test_a_big_project_costs_little(self):
        for n in range(projectmask.WALK_FOLDERS + 50):
            os.makedirs(os.path.join(self.top, f"d{n}"))
        folders = list(projectmask._project_folders(self.top, self.top, time.perf_counter() + 60))
        self.assertEqual(len(folders), projectmask.WALK_FOLDERS)
        self.assertEqual(list(projectmask._project_folders(self.top, self.top, 0)), [self.top])


if __name__ == "__main__":
    unittest.main()
