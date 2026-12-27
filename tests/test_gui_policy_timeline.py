"""Tests for desktop historical policy preview integration."""

import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from security_evidence_reporter.gui import SecurityDashboard


class PolicyPreviewGUITests(unittest.TestCase):

    def make_view(
        self,
        before="/tmp/before.json",
        after="/tmp/after.json",
        check="linux.selinux.enforcement",
        expected="enforcing",
    ):
        return SimpleNamespace(
            before_picker=SimpleNamespace(
                currentData=lambda: before
            ),
            after_picker=SimpleNamespace(
                currentData=lambda: after
            ),
            policy_check_picker=SimpleNamespace(
                currentData=lambda: check
            ),
            policy_expected_value=SimpleNamespace(
                text=lambda: expected
            ),
            policy_preview_result=SimpleNamespace(
                setPlainText=MagicMock()
            ),
        )

    def output(self, view):
        return view.policy_preview_result.setPlainText.call_args.args[0]

    def test_different_saved_assessments_required(self):
        view = self.make_view(after="/tmp/before.json")

        with patch(
            "security_evidence_reporter.gui.compare_saved_policy_timeline"
        ) as backend:
            SecurityDashboard.run_policy_timeline_preview(view)

        backend.assert_not_called()
        self.assertIn("two different", self.output(view))

    def test_invalid_count_is_refused(self):
        view = self.make_view(
            check="linux.disk.luks_presence",
            expected="not-a-count",
        )

        with patch(
            "security_evidence_reporter.gui.compare_saved_policy_timeline"
        ) as backend:
            SecurityDashboard.run_policy_timeline_preview(view)

        backend.assert_not_called()
        self.assertIn("REFUSED", self.output(view))

    def test_valid_result_uses_verified_backend(self):
        view = self.make_view()

        result = SimpleNamespace(
            before_fingerprint="match",
            after_fingerprint="match",
            policy_changes=[
                SimpleNamespace(
                    before_status="FAIL",
                    after_status="PASS",
                    result_changed=True,
                )
            ],
            fact_changes=[
                SimpleNamespace(change_type="value_changed")
            ],
        )

        with patch(
            "security_evidence_reporter.gui.compare_saved_policy_timeline",
            return_value=result,
        ) as backend:
            SecurityDashboard.run_policy_timeline_preview(view)

        backend.assert_called_once()

        args, _ = backend.call_args
        self.assertEqual(args[0], Path("/tmp/before.json"))
        self.assertEqual(args[1], Path("/tmp/after.json"))
        self.assertEqual(args[2][0].expected_value, "enforcing")

        rendered = self.output(view)
        self.assertIn("Before: FAIL", rendered)
        self.assertIn("After: PASS", rendered)
        self.assertIn("NOT AUTHENTICATED", rendered)
        self.assertIn("NOT CRYPTOGRAPHICALLY VERIFIED", rendered)

    def test_backend_refusal_does_not_display_private_details(self):
        view = self.make_view()

        with patch(
            "security_evidence_reporter.gui.compare_saved_policy_timeline",
            side_effect=ValueError("Private /home/example/path"),
        ):
            SecurityDashboard.run_policy_timeline_preview(view)

        rendered = self.output(view)
        self.assertIn("REFUSED", rendered)
        self.assertNotIn("/home/example/path", rendered)

    def test_input_change_invalidates_old_result(self):
        view = self.make_view()

        SecurityDashboard.invalidate_policy_timeline_preview(view)

        self.assertIn(
            "Choose two saved assessments",
            self.output(view),
        )


if __name__ == "__main__":
    unittest.main()
