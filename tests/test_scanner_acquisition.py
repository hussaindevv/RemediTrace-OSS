"""Narrow scanner regressions, with no live system queries."""
import subprocess
import unittest
from pathlib import Path
from unittest.mock import patch

from security_evidence_reporter.checks.firewall_config import _zone_details, check_firewall_config
from security_evidence_reporter.checks.ssh_inspection import _unit_state
from security_evidence_reporter.checks.firewall import check_firewalld
from security_evidence_reporter.scanner_fact_bridge import _extract
from release_tools.desktop import _data_home


class ScannerAcquisitionTests(unittest.TestCase):
    def test_ipv6_rich_rule_preserved(self):
        details = _zone_details('public\n  rich rules:\n    rule family="ipv6" source address="2001:db8::/32" accept\n  services: ssh\n')
        self.assertIn("2001:db8::/32", details["rich rules"])
        self.assertEqual(details["services"], "ssh")

    def test_zero_zones_observed_without_security_pass(self):
        with patch("security_evidence_reporter.checks.firewall_config._run", side_effect=[
                subprocess.CompletedProcess([], 0, "running", ""),
                subprocess.CompletedProcess([], 0, "", "")]):
            finding = check_firewall_config("Linux")
        self.assertEqual(finding.status.value, "unknown")
        self.assertEqual(_extract(finding.check_id, finding.evidence), 0)

    def test_firewalld_nonzero_active_not_a_fact(self):
        with patch("security_evidence_reporter.checks.firewall.run_bounded",
                   return_value=subprocess.CompletedProcess([], 1, "active", "")):
            finding = check_firewalld("Linux")
        self.assertEqual(finding.status.value, "unknown")
        self.assertIsNone(_extract(finding.check_id, finding.evidence))

    def test_ssh_nonzero_active_not_confirmed(self):
        evidence = {}
        with patch("security_evidence_reporter.checks.ssh_inspection._run",
                   return_value=subprocess.CompletedProcess([], 1, "active", "")):
            self.assertEqual(_unit_state("ssh.service", evidence), "unknown")

    def test_relative_xdg_home_ignored(self):
        with patch.dict("os.environ", {"XDG_DATA_HOME": "relative"}):
            self.assertEqual(_data_home(), Path.home() / ".local" / "share")


if __name__ == "__main__":
    unittest.main()
