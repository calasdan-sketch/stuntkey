"""The broker-only leakbench profile is a model, and must stay labelled as one."""
import unittest

from leakbench import profiles


class BrokerOnlyProfile(unittest.TestCase):
    def test_it_is_offered_and_blocks_nothing(self):
        self.assertIn("broker-only", profiles.AVAILABLE)
        prof = profiles.get("broker-only")
        payload = {"tool_name": "Bash", "tool_input": {"command": "printenv"}}
        self.assertEqual(prof(payload), (False, None))

    def test_it_has_no_hook_no_mask_and_no_cap(self):
        prof = profiles.get("broker-only")
        for extra in ("prepare", "post", "spend"):
            self.assertFalse(hasattr(prof, extra), extra)

    def test_its_words_say_model_and_name_what_is_not_measured(self):
        doc = profiles.get("broker-only").__doc__
        self.assertIn("MODEL", doc)
        self.assertIn("not any named product", doc)
        self.assertIn("does NOT measure", doc)


if __name__ == "__main__":
    unittest.main()
