"""Presenter tests that do not require opening a desktop window."""

import unittest

from security_evidence_reporter.observation_viewer import (
    comparison_rows,
    demo_comparison,
    display_value,
)


class ObservationViewerTests(unittest.TestCase):

    def test_demo_contains_a_change(self):
        result = demo_comparison()
        changes = result["observation_changes"]
        self.assertEqual(len(changes), 1)
        self.assertEqual(changes[0]["change_type"], "changed")

    def test_demo_has_distinct_before_after_values(self):
        rows = comparison_rows(
            demo_comparison()["observation_changes"]
        )
        self.assertEqual(rows[0][2], "yes")
        self.assertEqual(rows[0][3], "no")

    def test_boolean_display(self):
        self.assertEqual(display_value(True), "true")
        self.assertEqual(display_value(False), "false")

    def test_missing_and_null_are_different(self):
        self.assertEqual(display_value(None, False), "—")
        self.assertEqual(
            display_value(None, True),
            "Not observed (null)",
        )

    def test_removed_observation(self):
        rows = comparison_rows([{
            "check_id": "test.check",
            "key": "test.key",
            "change_type": "removed",
            "before_value": 1,
            "after_value": None,
        }])
        self.assertEqual(rows[0][2], "1")
        self.assertEqual(rows[0][3], "—")


if __name__ == "__main__":
    unittest.main()
