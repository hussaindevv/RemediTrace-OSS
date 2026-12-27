"""Tests for the friendly GUI policy builder."""

import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock

from security_evidence_reporter.gui import SecurityDashboard


class PolicyBuilderTests(unittest.TestCase):

    def make_view(
        self,
        check="linux.selinux.enforcement",
        expected="enforcing",
        existing="",
    ):
        return SimpleNamespace(
            policy_quick_picker=SimpleNamespace(
                currentData=lambda: check
            ),
            policy_quick_expected=SimpleNamespace(
                text=lambda: expected,
                clear=MagicMock(),
            ),
            policy_batch_editor=SimpleNamespace(
                toPlainText=lambda: existing,
                setPlainText=MagicMock(),
            ),
            policy_add_hint=SimpleNamespace(
                setText=MagicMock(),
            ),
        )

    def test_add_first_rule(self):
        view = self.make_view()
        SecurityDashboard.add_policy_rule_from_picker(view)

        view.policy_batch_editor.setPlainText.assert_called_once_with(
            "linux.selinux.enforcement=enforcing"
        )
        view.policy_quick_expected.clear.assert_called_once()

    def test_append_second_rule(self):
        view = self.make_view(
            check="linux.disk.luks_presence",
            expected="1",
            existing="linux.selinux.enforcement=enforcing",
        )
        SecurityDashboard.add_policy_rule_from_picker(view)

        value = view.policy_batch_editor.setPlainText.call_args.args[0]
        self.assertEqual(len(value.splitlines()), 2)
        self.assertIn("linux.disk.luks_presence=1", value)

    def test_duplicate_rejected(self):
        view = self.make_view(
            existing="linux.selinux.enforcement=enforcing"
        )
        SecurityDashboard.add_policy_rule_from_picker(view)

        view.policy_batch_editor.setPlainText.assert_not_called()
        view.policy_quick_expected.clear.assert_not_called()

    def test_invalid_count_rejected(self):
        view = self.make_view(
            check="linux.disk.luks_presence",
            expected="abc",
        )
        SecurityDashboard.add_policy_rule_from_picker(view)

        view.policy_batch_editor.setPlainText.assert_not_called()

    def test_blank_expectation_rejected(self):
        view = self.make_view(expected="  ")
        SecurityDashboard.add_policy_rule_from_picker(view)

        view.policy_batch_editor.setPlainText.assert_not_called()

    def test_seventh_rule_rejected(self):
        existing = "\n".join([
            "linux.selinux.enforcement=enforcing",
            "linux.disk.luks_presence=1",
            "linux.firewalld.service=active",
            "linux.firewalld.runtime_zones=1",
            "linux.ssh.server_state=true",
            "linux.ssh.exposure_configuration=true",
        ])
        view = self.make_view(
            check="linux.selinux.enforcement",
            existing=existing,
        )
        SecurityDashboard.add_policy_rule_from_picker(view)

        view.policy_batch_editor.setPlainText.assert_not_called()


if __name__ == "__main__":
    unittest.main()
