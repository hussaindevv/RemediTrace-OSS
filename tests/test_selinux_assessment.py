"""Ensure all six Linux checks join the normal assessment."""

import unittest
from unittest.mock import patch

from security_evidence_reporter.assessment import create_assessment
from security_evidence_reporter.models import Finding, Status


class TestAssessmentIntegration(unittest.TestCase):
    def test_assessment_contains_six_distinct_findings(self):
        def fake_finding(check_id):
            return Finding(
                check_id=check_id, title=check_id, status=Status.PASS,
                summary="Test observation", evidence={"source": "test"},
                recommendation="Test recommendation",
            )

        with patch("security_evidence_reporter.assessment.platform.system", return_value="Linux"), \
             patch("security_evidence_reporter.assessment.check_firewalld", return_value=fake_finding("firewall")), \
             patch("security_evidence_reporter.assessment.check_encryption", return_value=fake_finding("encryption")), \
             patch("security_evidence_reporter.assessment.check_ssh", return_value=fake_finding("ssh")), \
             patch("security_evidence_reporter.assessment.check_selinux", return_value=fake_finding("linux.selinux.enforcement")), \
             patch("security_evidence_reporter.assessment.check_firewall_config", return_value=fake_finding("linux.firewalld.runtime_zones")), \
             patch("security_evidence_reporter.assessment.check_ssh_inspection", return_value=fake_finding("linux.ssh.exposure_configuration")):
            assessment = create_assessment()

        ids = {finding["check_id"] for finding in assessment["findings"]}
        self.assertEqual(len(assessment["findings"]), 6)
        self.assertEqual(ids, {
            "firewall", "encryption", "ssh", "linux.selinux.enforcement",
            "linux.firewalld.runtime_zones", "linux.ssh.exposure_configuration",
        })
        self.assertEqual(assessment["schema_version"], 1)


if __name__ == "__main__":
    unittest.main()
