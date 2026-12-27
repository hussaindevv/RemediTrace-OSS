"""Session 24Q live policy GUI tests."""

import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from security_evidence_reporter.gui import (
    LivePolicyJob,
    SecurityDashboard,
    evaluate_live_policy_rows,
    parse_gui_policy_set,
)


RULES = (
    "linux.selinux.enforcement=enforcing\n"
    "linux.disk.luks_presence=1"
)


def fake_preview(rules, statuses):
    return SimpleNamespace(evaluations=[
        SimpleNamespace(
            policy_id=rule.policy_id,
            version=rule.version,
            status=SimpleNamespace(value=status),
        )
        for rule, status in zip(rules, statuses)
    ])


class LivePolicyGUITests(unittest.TestCase):

    def test_multiple_rules_use_live_backend(self):
        rules = parse_gui_policy_set(RULES)

        with patch(
            "security_evidence_reporter.gui.capture_live_preview",
            return_value=fake_preview(
                rules, ["pass", "fail"]
            ),
        ) as scan:
            rows = evaluate_live_policy_rows(rules)

        scan.assert_called_once()
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0][2], "PASS")
        self.assertEqual(rows[1][2], "FAIL")

    def test_unavailable_evidence_is_not_pass(self):
        rules = parse_gui_policy_set(
            "linux.selinux.enforcement=enforcing"
        )

        with patch(
            "security_evidence_reporter.gui.capture_live_preview",
            return_value=fake_preview(
                rules, ["not_evaluated"]
            ),
        ):
            rows = evaluate_live_policy_rows(rules)

        self.assertEqual(rows[0][2], "NOT_EVALUATED")

    def test_missing_result_rejected(self):
        rules = parse_gui_policy_set(RULES)

        with patch(
            "security_evidence_reporter.gui.capture_live_preview",
            return_value=SimpleNamespace(evaluations=[]),
        ):
            with self.assertRaises(ValueError):
                evaluate_live_policy_rows(rules)

    def test_wrong_policy_identity_rejected(self):
        rules = parse_gui_policy_set(RULES)

        preview = fake_preview(
            rules, ["pass", "pass"]
        )
        preview.evaluations[0].policy_id = "wrong"

        with patch(
            "security_evidence_reporter.gui.capture_live_preview",
            return_value=preview,
        ):
            with self.assertRaises(ValueError):
                evaluate_live_policy_rows(rules)

    def test_unexpected_status_rejected(self):
        rules = parse_gui_policy_set(
            "linux.selinux.enforcement=enforcing"
        )

        with patch(
            "security_evidence_reporter.gui.capture_live_preview",
            return_value=fake_preview(rules, ["unknown"]),
        ):
            with self.assertRaises(ValueError):
                evaluate_live_policy_rows(rules)

    def test_worker_hides_private_exception(self):
        rules = parse_gui_policy_set(
            "linux.selinux.enforcement=enforcing"
        )
        job = LivePolicyJob(rules, 7)
        received = []

        job.signals.completed.connect(received.append)

        with patch(
            "security_evidence_reporter.gui.evaluate_live_policy_rows",
            side_effect=ValueError(
                "Private /home/example/secret"
            ),
        ):
            job.run()

        self.assertEqual(received, [(7, None)])

    def test_invalid_input_does_not_launch_worker(self):
        view = SimpleNamespace(
            _live_policy_busy=False,
            _live_policy_revision=0,
            policy_batch_editor=SimpleNamespace(
                toPlainText=lambda: "not_a_check=value"
            ),
            policy_live_table=SimpleNamespace(
                setRowCount=MagicMock(),
                hide=MagicMock(),
            ),
            policy_live_hint=SimpleNamespace(
                setText=MagicMock(),
            ),
        )

        # Supply the real dashboard invalidation behavior
        # to this lightweight test object.
        view.invalidate_live_policy_results = (
            lambda: SecurityDashboard.invalidate_live_policy_results(
                view
            )
        )

        with patch(
            "security_evidence_reporter.gui.QThreadPool"
        ) as threadpool:
            SecurityDashboard.run_live_policy_scan(view)

        threadpool.globalInstance.assert_not_called()
        self.assertIn(
            "Invalid policy set",
            view.policy_live_hint.setText.call_args.args[0],
        )


if __name__ == "__main__":
    unittest.main()
