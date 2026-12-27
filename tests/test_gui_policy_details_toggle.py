"""Tests for policy details button labels."""

import unittest

from security_evidence_reporter.gui import (
    policy_details_toggle_label,
)


class PolicyDetailsToggleTests(unittest.TestCase):

    def test_visible_details_offer_hide(self):
        self.assertEqual(
            policy_details_toggle_label(True),
            "Hide technical details",
        )

    def test_hidden_details_offer_show(self):
        self.assertEqual(
            policy_details_toggle_label(False),
            "Show technical details",
        )


if __name__ == "__main__":
    unittest.main()
