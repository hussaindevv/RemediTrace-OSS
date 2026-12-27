"""Non-GUI presenter tests for the embedded comparison panel."""

import unittest

from security_evidence_reporter.observation_panel import (
    count_changes,
    presentation_rows,
)
from security_evidence_reporter.observation_viewer import (
    demo_comparison,
)


class ObservationPanelTests(unittest.TestCase):

    def test_counts_demo_change(self):
        changes = demo_comparison()["observation_changes"]
        self.assertEqual(count_changes(changes)["changed"], 1)

    def test_empty_comparison_has_zero_counts(self):
        counts = count_changes([])
        self.assertTrue(all(value == 0 for value in counts.values()))

    def test_unknown_change_type_is_rejected(self):
        with self.assertRaises(ValueError):
            count_changes([{"change_type": "unexpected"}])

    def test_provenance_change_is_explained(self):
        changes = [{
            "check_id": "test.check",
            "key": "test.key",
            "before_value": "yes",
            "after_value": "yes",
            "change_type": "unchanged",
            "provenance_changed": True,
        }]
        rows = presentation_rows(changes)
        self.assertIn("source changed", rows[0][4])


if __name__ == "__main__":
    unittest.main()
