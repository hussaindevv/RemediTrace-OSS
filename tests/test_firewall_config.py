"""Tests for read-only firewalld runtime-zone evidence collection."""

import subprocess
import unittest
from unittest.mock import patch

from security_evidence_reporter.checks.firewall_config import (
    _active_zones,
    _zone_details,
    check_firewall_config,
)
from security_evidence_reporter.models import Status


def cp(command, output, code=0):
    return subprocess.CompletedProcess(command, code, output, "")


class TestFirewallRuntimeZones(unittest.TestCase):
    def test_other_os_not_applicable_and_never_calls_command(self):
        with patch("security_evidence_reporter.checks.firewall_config.run_bounded") as run:
            finding = check_firewall_config("Windows")
        self.assertEqual(finding.status, Status.NOT_APPLICABLE)
        run.assert_not_called()

    def test_one_zone_collects_services_ports_and_target_without_security_verdict(self):
        with patch("security_evidence_reporter.checks.firewall_config._run", side_effect=[
            cp("state", "running\n"),
            cp("zones", "public\n  interfaces: wlp0s20f3\n"),
            cp("list", "public (active)\n  target: default\n  services: ssh dhcpv6-client\n  ports: 8080/tcp\n  masquerade: no\n"),
        ]) as run:
            finding = check_firewall_config("Linux")
        self.assertEqual(finding.status, Status.UNKNOWN)
        self.assertEqual(finding.evidence["active_zones"], "public")
        self.assertEqual(finding.evidence["zone_01_public.services"], "ssh dhcpv6-client")
        self.assertEqual(finding.evidence["zone_01_public.ports"], "8080/tcp")
        self.assertEqual(finding.evidence["zone_01_public.target"], "default")
        self.assertEqual(finding.evidence["inspection"], "completed")
        self.assertEqual(finding.evidence["security_verdict"], "not evaluated")
        self.assertEqual(run.call_args_list[2].args, ("--zone=public", "--list-all"))

    def test_multiple_active_zones_are_collected(self):
        with patch("security_evidence_reporter.checks.firewall_config._run", side_effect=[
            cp("state", "running"),
            cp("zones", "public\n interfaces: enp0s3\nwork\n sources: 192.168.0.0/24\n"),
            cp("public", "public\n  services: ssh\n  ports:\n"),
            cp("work", "work\n  services: mdns\n  ports: 1234/udp\n"),
        ]):
            finding = check_firewall_config("Linux")
        self.assertEqual(finding.evidence["active_zone_count"], "2")
        self.assertEqual(finding.evidence["zone_02_work.ports"], "1234/udp")
        self.assertEqual(finding.evidence["zone_01_public.ports"], "(none)")

    def test_no_active_zones_is_unverified(self):
        with patch("security_evidence_reporter.checks.firewall_config._run", side_effect=[
            cp("state", "running"), cp("zones", "\n")
        ]) as run:
            finding = check_firewall_config("Linux")
        self.assertEqual(finding.status, Status.UNKNOWN)
        self.assertEqual(finding.evidence["active_zone_count"], "0")
        self.assertEqual(run.call_count, 2)

    def test_not_running_warns_but_does_not_assert_unprotected(self):
        with patch("security_evidence_reporter.checks.firewall_config._run", return_value=cp("state", "not running\n", 252)) as run:
            finding = check_firewall_config("Linux")
        self.assertEqual(finding.status, Status.WARNING)
        self.assertIn("Another firewall provider", finding.summary)
        run.assert_called_once_with("--state")

    def test_missing_firewall_cmd_is_unknown(self):
        with patch("security_evidence_reporter.checks.firewall_config._run", side_effect=FileNotFoundError):
            finding = check_firewall_config("Linux")
        self.assertEqual(finding.status, Status.UNKNOWN)
        self.assertEqual(finding.evidence["state_query_error"], "FileNotFoundError")

    def test_state_timeout_is_unknown(self):
        with patch("security_evidence_reporter.checks.firewall_config._run", side_effect=subprocess.TimeoutExpired(["firewall-cmd", "--state"], 5)):
            finding = check_firewall_config("Linux")
        self.assertEqual(finding.status, Status.UNKNOWN)
        self.assertEqual(finding.evidence["state_query_error"], "TimeoutExpired")

    def test_unrecognized_state_is_unknown(self):
        with patch("security_evidence_reporter.checks.firewall_config._run", return_value=cp("state", "maybe", 0)) as run:
            finding = check_firewall_config("Linux")
        self.assertEqual(finding.status, Status.UNKNOWN)
        run.assert_called_once_with("--state")

    def test_active_zones_command_fails_without_partial_success(self):
        with patch("security_evidence_reporter.checks.firewall_config._run", side_effect=[
            cp("state", "running"), cp("zones", "", 13)
        ]):
            finding = check_firewall_config("Linux")
        self.assertEqual(finding.status, Status.UNKNOWN)
        self.assertEqual(finding.evidence["zones_query_return_code"], "13")

    def test_invalid_zone_header_is_not_used_as_argument(self):
        with patch("security_evidence_reporter.checks.firewall_config._run", side_effect=[
            cp("state", "running"), cp("zones", "public;rm -rf /\n")
        ]) as run:
            finding = check_firewall_config("Linux")
        self.assertEqual(finding.status, Status.UNKNOWN)
        self.assertEqual(run.call_count, 2)
        self.assertIn("unfamiliar", finding.summary)

    def test_zone_detail_failure_is_incomplete(self):
        with patch("security_evidence_reporter.checks.firewall_config._run", side_effect=[
            cp("state", "running"), cp("zones", "public\nwork\n"),
            cp("public", "public\n  services: ssh\n"),
            cp("work", "", 5),
        ]):
            finding = check_firewall_config("Linux")
        self.assertEqual(finding.status, Status.UNKNOWN)
        self.assertEqual(finding.evidence["inspection"], "incomplete")
        self.assertEqual(finding.evidence["unreadable_zones"], "work")
        self.assertEqual(finding.evidence["zone_01_public.services"], "ssh")

    def test_zone_output_without_fields_is_not_completed(self):
        with patch("security_evidence_reporter.checks.firewall_config._run", side_effect=[
            cp("state", "running"), cp("zones", "public\n"), cp("list", "bad output\n")
        ]):
            finding = check_firewall_config("Linux")
        self.assertEqual(finding.evidence["inspection"], "incomplete")

    def test_more_than_twelve_active_zones_is_bounded(self):
        zones = "\n".join(f"zone{i}" for i in range(13))
        with patch("security_evidence_reporter.checks.firewall_config._run", side_effect=[
            cp("state", "running"), cp("zones", zones)
        ]) as run:
            finding = check_firewall_config("Linux")
        self.assertEqual(finding.status, Status.UNKNOWN)
        self.assertEqual(finding.evidence["zone_limit"], "12")
        self.assertEqual(run.call_count, 2)

    def test_rich_rules_multiline_are_recorded(self):
        details = _zone_details(
            "public (active)\n  services: ssh\n  rich rules:\n"
            "    rule family=ipv4 source address=10.0.0.0/8 accept\n"
            "    rule family=ipv6 log prefix=blocked drop\n"
        )
        self.assertIn("family=ipv4", details["rich rules"])
        self.assertIn("family=ipv6", details["rich rules"])

    def test_read_only_cli_invocation_never_uses_shell(self):
        with patch("security_evidence_reporter.checks.firewall_config.run_bounded", return_value=cp("state", "running")) as run:
            from security_evidence_reporter.checks.firewall_config import _run
            _run("--state")
        run.assert_called_once_with(
            ["firewall-cmd", "--state"], timeout=5
        )

    def test_zone_parser_rejects_unexpected_headers(self):
        with self.assertRaises(ValueError):
            _active_zones("public;danger\n")


    def test_fedora_default_zone_annotation_is_accepted(self):
        output = "FedoraWorkstation (default)\n  interfaces: wlp61s0\n"
        self.assertEqual(_active_zones(output), ["FedoraWorkstation"])

    def test_active_and_default_annotations_are_supported(self):
        output = (
            "FedoraWorkstation (default, active)\n  interfaces: wlan0\n"
            "work (active)\n  interfaces: eth0\n"
        )
        self.assertEqual(_active_zones(output), ["FedoraWorkstation", "work"])
        self.assertEqual(_active_zones("work (active, default)\n"), ["work"])

    def test_bad_annotation_rejected_before_running_zone_command(self):
        with patch("security_evidence_reporter.checks.firewall_config._run", side_effect=[
            cp("state", "running"),
            cp("zones", "public (anything)\n"),
        ]) as run:
            finding = check_firewall_config("Linux")
        self.assertEqual(finding.status, Status.UNKNOWN)
        self.assertEqual(run.call_count, 2)
        with self.assertRaises(ValueError):
            _active_zones("public (default, default)\n")

    def test_exact_fedora_output_collects_runtime_evidence(self):
        active_output = "FedoraWorkstation (default)\n  interfaces: wlp61s0\n"
        detail_output = (
            "FedoraWorkstation (default, active)\n"
            "  target: default\n"
            "  ingress-priority: 0\n"
            "  egress-priority: 0\n"
            "  icmp-block-inversion: no\n"
            "  interfaces: wlp61s0\n"
            "  sources: \n"
            "  services: dhcpv6-client samba-client ssh\n"
            "  ports: 1025-65535/udp 1025-65535/tcp\n"
            "  protocols: \n"
            "  forward: yes\n"
            "  masquerade: no\n"
            "  forward-ports: \n"
            "  source-ports: \n"
            "  icmp-blocks: \n"
            "  rich rules: \n"
        )
        with patch("security_evidence_reporter.checks.firewall_config._run", side_effect=[
            cp("state", "running\n"),
            cp("zones", active_output),
            cp("detail", detail_output),
        ]) as run:
            finding = check_firewall_config("Linux")
        self.assertEqual(finding.status, Status.UNKNOWN)
        self.assertEqual(finding.evidence["active_zones"], "FedoraWorkstation")
        self.assertEqual(finding.evidence["inspection"], "completed")
        self.assertEqual(finding.evidence["zone_01_FedoraWorkstation.services"],
                         "dhcpv6-client samba-client ssh")
        self.assertEqual(finding.evidence["zone_01_FedoraWorkstation.ports"],
                         "1025-65535/udp 1025-65535/tcp")
        self.assertEqual(finding.evidence["zone_01_FedoraWorkstation.ingress-priority"], "0")
        self.assertEqual(finding.evidence["zone_01_FedoraWorkstation.forward"], "yes")
        self.assertEqual(run.call_args_list[2].args, ("--zone=FedoraWorkstation", "--list-all"))

    def test_unrecognized_detail_field_not_merged_into_other_field(self):
        details = _zone_details("public\n  target: default\n  custom-field: hello\n  ports: 8080/tcp\n")
        self.assertEqual(details["target"], "default")
        self.assertEqual(details["ports"], "8080/tcp")


if __name__ == "__main__":
    unittest.main()
