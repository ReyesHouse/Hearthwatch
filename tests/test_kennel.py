"""The regression kennel as a unit test: a release can't pass the test suite while any known trick slips through."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import run_kennel  # noqa: E402


class TestKennel(unittest.TestCase):
    def test_every_case_gets_its_expected_verdict(self):
        out = run_kennel.run()
        self.assertEqual(out["failed"], [], out["failed"])

    def test_no_fox_is_ever_green_or_yellow(self):
        for r in run_kennel.run()["results"]:
            if r["kind"] == "fox":
                with self.subTest(case=r["id"]):
                    self.assertIn(r["verdict"], ("RED", "INCOMPLETE"))

    def test_the_kennel_has_both_foxes_and_controls(self):
        kinds = {r["kind"] for r in run_kennel.run()["results"]}
        self.assertTrue({"fox", "benign"} <= kinds)


if __name__ == "__main__":
    unittest.main()
