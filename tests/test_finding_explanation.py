"""Regression tests for display-only evidence explanations."""
import copy
import unittest

from security_evidence_reporter.finding_explanation import explain_finding


class FindingExplanationTests(unittest.TestCase):
    def explain(self, check_id="linux.ssh.exposure_configuration", status="unknown", **evidence):
        finding = {"check_id": check_id, "status": status, "evidence": evidence}
        original = copy.deepcopy(finding)
        result = explain_finding(finding)
        self.assertEqual(finding, original)
        return result

    def test_permission_denied(self):
        result = self.explain(sshd_T_status="nonzero_exit:1", sshd_T_error_excerpt="/etc/ssh/sshd_config: Permission denied", tcp_listener_query="completed")
        self.assertIn("permission denied", result)
        self.assertIn("external reachability", result)
        self.assertNotIn("/etc/", result)

    def test_permission_excerpt_without_failure_not_inferred(self):
        self.assertNotIn("permission denied", self.explain(sshd_T_error_excerpt="Permission denied"))

    def test_config_completed(self):
        self.assertIn("per-connection rules remain unverified", self.explain(sshd_T_status="completed"))

    def test_firewall_collected(self):
        result = self.explain("linux.firewalld.runtime_zones", inspection="completed", zone_count_query="completed", active_zone_count="1")
        self.assertIn("Runtime zone evidence collected", result)
        self.assertIn("security verdict not evaluated", result)

    def test_zero_zones(self):
        result = self.explain("linux.firewalld.runtime_zones", inspection="completed", zone_count_query="completed", active_zone_count="0")
        self.assertIn("no zones reported", result)
        self.assertNotIn("Runtime zone evidence collected", result)

    def test_incomplete_zone(self):
        result = self.explain("linux.firewalld.runtime_zones", inspection="incomplete", **{"zone_01_public.error": "OutputLimitExceeded"})
        self.assertIn("inspection was incomplete", result)
        self.assertIn("partial output was rejected", result)

    def test_budget_not_started(self):
        self.assertIn("Collection skipped", self.explain(scan_budget_status="not_started"))

    def test_budget_discarded(self):
        self.assertIn("observations were discarded", self.explain(scan_budget_status="expired_during_check"))

    def test_timeout(self):
        self.assertIn("exceeded its time limit", self.explain(sshd_T_status="query_error:TimeoutExpired"))

    def test_output_and_encoding(self):
        result = self.explain(sshd_T_status="query_error:OutputLimitExceeded", tcp_listener_query="query_error:UnicodeDecodeError")
        self.assertIn("partial output was rejected", result)
        self.assertIn("invalid text", result)

    def test_pass_scope_and_fallback(self):
        result = self.explain("linux.selinux.enforcement", "pass", command_error="FileNotFoundError", source="selinuxfs")
        self.assertIn("not an overall security certification", result)
        self.assertIn("not found", result)

    def test_not_applicable(self):
        self.assertIn("not a PASS", self.explain(status="not_applicable"))

    def test_historical_and_malformed(self):
        self.assertIn("No conclusive", explain_finding({"status": "unknown", "evidence": []}))
        result = self.explain(sshd_T_status={"bad": 1}, tcp_listener_query=[1], error="<b>untrusted</b>")
        self.assertNotIn("untrusted", result)
        self.assertIn("No conclusive", result)

    def test_ssh_state_scope(self):
        self.assertIn("do not establish SSH absence", self.explain("linux.ssh.server_state", "pass"))


if __name__ == "__main__":
    unittest.main()
