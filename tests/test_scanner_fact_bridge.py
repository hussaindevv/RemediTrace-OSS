"""Tests for the legacy-to-typed scanner evidence bridge."""

import copy
import unittest
from unittest.mock import patch

from security_evidence_reporter.fact_policy import FactState
from security_evidence_reporter.check_registry import list_check_specs

import security_evidence_reporter.scanner_fact_bridge as bridge


STAMP = "2026-11-19T10:00:00+00:00"

EVIDENCE = {
    "linux.firewalld.service": {"state": "active"},
    "linux.disk.luks_presence": {"luks_device_count": "2"},
    "linux.ssh.server_state": {
        "unit.sshd.service": "active",
    },
    "linux.selinux.enforcement": {"mode": "enforcing"},
    "linux.firewalld.runtime_zones": {
        "inspection": "completed",
        "active_zone_count": "3",
    },
    "linux.ssh.exposure_configuration": {
        "activation_reported": "yes",
    },
}


def example():
    return {
        "schema_version": 1,
        "assessment_id": (
            "00000000-0000-4000-8000-000000000001"
        ),
        "created_at": STAMP,
        "system": {
            "os": "Linux",
            "release": "synthetic",
            "architecture": "x86_64",
            "hostname": "synthetic-test-host",
        },
        "findings": [
            {
                "check_id": spec.check_id,
                "title": spec.title,
                "status": "unknown",
                "summary": "Synthetic test evidence",
                "evidence": copy.deepcopy(
                    EVIDENCE[spec.check_id]
                ),
                "recommendation": "Review the observation",
            }
            for spec in list_check_specs()
        ],
    }


class ScannerFactBridgeTests(unittest.TestCase):

    def setUp(self):
        self.report = example()

    def facts(self):
        return bridge.observations_from_assessment(self.report)

    def by_id(self):
        return {
            fact.check_id: fact
            for fact in self.facts()
        }

    def test_six_registered_checks(self):
        self.assertEqual(len(self.facts()), 6)

    def test_firewall_state_is_typed(self):
        self.assertEqual(
            self.by_id()["linux.firewalld.service"].value,
            "active",
        )

    def test_luks_device_count_is_integer(self):
        value = self.by_id()[
            "linux.disk.luks_presence"
        ].value
        self.assertEqual(value, 2)
        self.assertIs(type(value), int)

    def test_ssh_positive_activation(self):
        self.assertIs(
            self.by_id()[
                "linux.ssh.server_state"
            ].value,
            True,
        )

    def test_selinux_mode(self):
        self.assertEqual(
            self.by_id()[
                "linux.selinux.enforcement"
            ].value,
            "enforcing",
        )

    def test_firewall_zone_count(self):
        self.assertEqual(
            self.by_id()[
                "linux.firewalld.runtime_zones"
            ].value,
            3,
        )

    def test_ssh_inspection_positive(self):
        self.assertIs(
            self.by_id()[
                "linux.ssh.exposure_configuration"
            ].value,
            True,
        )

    def test_missing_evidence_is_unavailable(self):
        self.report["findings"][0]["evidence"] = {}

        fact = self.by_id()["linux.firewalld.service"]

        self.assertIs(fact.state, FactState.UNAVAILABLE)
        self.assertIsNone(fact.value)

    def test_no_false_ssh_inactive_conclusion(self):
        self.report["findings"][2]["evidence"] = {
            "unit.sshd.service": "inactive",
        }

        fact = self.by_id()["linux.ssh.server_state"]

        self.assertIs(fact.state, FactState.UNAVAILABLE)

    def test_unknown_status_does_not_erase_fact(self):
        fact = self.by_id()["linux.disk.luks_presence"]

        self.assertIs(fact.state, FactState.OBSERVED)
        self.assertEqual(fact.value, 2)

    def test_malformed_count_is_unavailable(self):
        self.report["findings"][1]["evidence"] = {
            "luks_device_count": "-1"
        }

        fact = self.by_id()["linux.disk.luks_presence"]

        self.assertIs(fact.state, FactState.UNAVAILABLE)

    def test_input_is_not_modified(self):
        original = copy.deepcopy(self.report)

        self.facts()

        self.assertEqual(self.report, original)

    def test_legacy_schema_stays_version_one(self):
        self.facts()

        self.assertEqual(self.report["schema_version"], 1)
        self.assertNotIn("observations", self.report)

    def test_live_capture_runs_assessment_once(self):
        with patch.object(
            bridge,
            "create_assessment",
            return_value=self.report,
        ) as scanner:
            result = bridge.capture_live()

        scanner.assert_called_once_with()
        self.assertEqual(len(result.observations), 6)
        self.assertIs(
            result.legacy_assessment,
            self.report,
        )


if __name__ == "__main__":
    unittest.main()
