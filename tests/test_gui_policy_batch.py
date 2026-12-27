"""Multi-policy desktop integration tests."""

import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from security_evidence_reporter.gui import (
    SecurityDashboard,
    parse_gui_policy_set,
)


class PolicyBatchTests(unittest.TestCase):

    def make_view(self, rules):
        return SimpleNamespace(
            before_picker=SimpleNamespace(
                currentData=lambda: "/tmp/before.json"
            ),
            after_picker=SimpleNamespace(
                currentData=lambda: "/tmp/after.json"
            ),
            policy_batch_editor=SimpleNamespace(
                toPlainText=lambda: rules
            ),
            policy_preview_result=SimpleNamespace(
                setPlainText=MagicMock()
            ),
        )

    def output(self, view):
        return (
            view.policy_preview_result
            .setPlainText.call_args.args[0]
        )

    def test_multiple_typed_rules(self):
        rules = parse_gui_policy_set(
            "linux.selinux.enforcement=enforcing\n"
            "linux.disk.luks_presence=1"
        )
        self.assertEqual(len(rules), 2)
        self.assertEqual(rules[0].expected_value, "enforcing")
        self.assertEqual(rules[1].expected_value, 1)

    def test_duplicate_rules_rejected(self):
        with self.assertRaises(ValueError):
            parse_gui_policy_set(
                "linux.selinux.enforcement=enforcing\n"
                "linux.selinux.enforcement=permissive"
            )

    def test_invalid_rules_rejected(self):
        for value in (
            "",
            "not_a_real_check=something",
            "linux.disk.luks_presence=not_a_number",
            "linux.selinux.enforcement",
        ):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    parse_gui_policy_set(value)

    def test_policy_set_uses_verified_backend(self):
        view = self.make_view(
            "linux.selinux.enforcement=enforcing\n"
            "linux.disk.luks_presence=1"
        )

        def fake_backend(before, after, rules):
            self.assertEqual(before, Path("/tmp/before.json"))
            self.assertEqual(after, Path("/tmp/after.json"))
            self.assertEqual(len(rules), 2)

            return SimpleNamespace(
                before_fingerprint="match",
                after_fingerprint="match",
                policy_changes=[
                    SimpleNamespace(
                        policy_id=rule.policy_id,
                        before_status="NOT_EVALUATED",
                        after_status="PASS",
                        result_changed=True,
                    )
                    for rule in rules
                ],
                fact_changes=[],
            )

        with patch(
            "security_evidence_reporter.gui."
            "compare_saved_policy_timeline",
            side_effect=fake_backend,
        ) as backend:
            SecurityDashboard.run_policy_set_preview(view)

        backend.assert_called_once()
        output = self.output(view)
        self.assertIn("Policies evaluated: 2", output)
        self.assertIn("After: PASS", output)
        self.assertIn("NOT AUTHENTICATED", output)

    def test_backend_error_is_redacted(self):
        view = self.make_view(
            "linux.selinux.enforcement=enforcing"
        )

        with patch(
            "security_evidence_reporter.gui."
            "compare_saved_policy_timeline",
            side_effect=ValueError(
                "Private /home/example/secret"
            ),
        ):
            SecurityDashboard.run_policy_set_preview(view)

        output = self.output(view)
        self.assertIn("REFUSED", output)
        self.assertNotIn("/home/example/secret", output)


if __name__ == "__main__":
    unittest.main()
