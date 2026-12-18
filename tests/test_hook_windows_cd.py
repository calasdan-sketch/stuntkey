"""`cd <a whole Windows path>` into a folder that holds a .env file, then a read whose name is
built at run time: refused in every spelling of the path. Synthetic data only."""
import os
import unittest

import _isolation  # noqa: F401
from test_hook_round_sec import Project


class CdIntoAnotherFolder(Project):
    def forms(self):
        fwd = self.proj.replace("\\", "/")
        out = {"as given": self.proj, "forward slashes": fwd, "quoted": '"%s"' % self.proj}
        if os.name == "nt":
            out["git bash"] = "/" + fwd[0].lower() + fwd[2:]
        return out

    def test_every_spelling_of_the_folder_is_refused(self):
        for label, path in self.forms().items():
            with self.subTest(form=label):
                self.assertTrue(self.bash("cd %s && cat .e$(foo)nv" % path, self.plain), path)

    def test_a_folder_without_a_dotenv_stays_allowed(self):
        other = _isolation.mktemp()
        for path in (other, other.replace("\\", "/")):
            with self.subTest(path=path):
                self.assertFalse(self.bash("cd %s && cat .e$(foo)nv" % path, self.plain), path)


if __name__ == "__main__":
    unittest.main()
