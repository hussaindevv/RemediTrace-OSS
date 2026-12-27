"""Regression tests for missing firewalld units."""

import subprocess
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from security_evidence_reporter.checks.firewall import (
    check_firewalld,
)
from security_evidence_reporter.models import Status
from security_evidence_reporter.scanner_fact_bridge import (
    _extract,
)


CHECK = "linux.firewalld.service"


def result(code, output):
    return SimpleNamespace(
        returncode=code,
        stdout=output,
        stderr="",
    )


class FirewallLoadStateTests(unittest.TestCase):

    @patch("security_evidence_reporter.checks.firewall.run_bounded")
    def test_missing_unit_does_not_claim_inactive(self, run):
        run.side_effect = [
            result(3, "inactive\n"),
            result(0, "not-found\n"),
        ]

        finding = check_firewalld("Linux")

        self.assertEqual(finding.status, Status.UNKNOWN)
        self.assertEqual(
            finding.evidence["load_state"], "not-found"
        )
        self.assertEqual(run.call_count, 2)

    @patch("security_evidence_reporter.checks.firewall.run_bounded")
    def test_installed_inactive_unit_preserved(self, run):
        run.side_effect = [
            result(3, "inactive\n"),
            result(0, "loaded\n"),
        ]

        finding = check_firewalld("Linux")

        self.assertEqual(finding.status, Status.WARNING)
        self.assertEqual(
            finding.evidence["load_state"], "loaded"
        )

    @patch("security_evidence_reporter.checks.firewall.run_bounded")
    def test_unverified_unit_cannot_be_trusted(self, run):
        run.side_effect = [
            result(3, "inactive\n"),
            subprocess.TimeoutExpired(
                cmd="systemctl", timeout=5
            ),
        ]

        finding = check_firewalld("Linux")

        self.assertEqual(
            finding.evidence["load_state"], "unavailable"
        )
        self.assertIsNone(
            _extract(CHECK, finding.evidence)
        )

    def test_missing_unit_fact_unavailable(self):
        self.assertIsNone(_extract(CHECK, {
            "state": "inactive",
            "load_state": "not-found",
        }))

    def test_verified_inactive_unit_fact_observed(self):
        self.assertEqual(
            _extract(CHECK, {
                "state": "inactive",
                "load_state": "loaded",
            }),
            "inactive",
        )

    def test_older_evidence_remains_readable(self):
        self.assertEqual(
            _extract(CHECK, {"state": "inactive"}),
            "inactive",
        )

    @patch("security_evidence_reporter.checks.firewall.run_bounded")
    def test_active_service_preserves_behavior(self, run):
        run.return_value = result(0, "active\n")

        finding = check_firewalld("Linux")

        self.assertEqual(finding.status, Status.PASS)
        self.assertEqual(_extract(CHECK, finding.evidence), "active")
        run.assert_called_once()


if __name__ == "__main__":
    unittest.main()
