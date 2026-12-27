"""Tests for data-driven, non-executing remediation guidance."""

import unittest
from unittest.mock import patch

from security_evidence_reporter.guidance import build_guidance, format_guidance


CHECKS = (
    "linux.firewalld.service",
    "linux.disk.luks_presence",
    "linux.ssh.server_state",
    "linux.selinux.enforcement",
    "linux.firewalld.runtime_zones",
    "linux.ssh.exposure_configuration",
)


def finding(check_id="linux.selinux.enforcement", status="pass"):
    return {
        "check_id": check_id,
        "title": "Example finding",
        "status": status,
        "summary": "Observed local state",
        "evidence": {},
    }


class GuidanceTests(unittest.TestCase):
    def test_01_all_six_controls_have_unique_guidance(self):
        self.assertEqual(len(CHECKS), len(set(CHECKS)))
        for check in CHECKS:
            with self.subTest(check=check):
                result = build_guidance(finding(check))
                self.assertNotIn("No check-specific", result["limitations"])
                self.assertTrue(result["why_it_matters"])
                self.assertTrue(result["verification_commands"])

    def test_02_pass_never_claims_system_secure(self):
        result = build_guidance(finding(status="pass"))
        self.assertEqual(result["focus"], "MAINTAIN & VALIDATE")
        self.assertIn("avoid claiming", result["next_action"])

    def test_03_warning_recommends_review(self):
        self.assertEqual(build_guidance(finding(status="warning"))["focus"], "REVIEW RECOMMENDED")

    def test_04_fail_recommends_review(self):
        self.assertEqual(build_guidance(finding(status="fail"))["focus"], "REVIEW RECOMMENDED")

    def test_05_unknown_requires_evidence(self):
        self.assertIn("COLLECT", build_guidance(finding(status="unknown"))["focus"])

    def test_06_not_applicable_is_not_pass(self):
        g = build_guidance(finding(status="not_applicable"))
        self.assertIn("instead of treating this as PASS", g["next_action"])

    def test_07_generic_checks_have_safe_fallback(self):
        g = build_guidance(finding("custom.some_new_check", "unknown"))
        self.assertEqual(g["verification_commands"], [])
        self.assertIn("No check-specific", g["limitations"])

    def test_08_reject_missing_check_id(self):
        with self.assertRaises(ValueError):
            build_guidance({"status": "pass"})

    def test_09_reject_bad_status(self):
        with self.assertRaises(ValueError):
            build_guidance(finding(status="excellent"))

    def test_10_reject_non_dict(self):
        with self.assertRaises(ValueError):
            build_guidance([])

    def test_11_input_not_modified(self):
        data = finding()
        before = repr(data)
        build_guidance(data)
        self.assertEqual(repr(data), before)

    def test_12_command_does_not_modify_firewall(self):
        commands = build_guidance(finding("linux.firewalld.runtime_zones"))["verification_commands"]
        self.assertTrue(all("--add-" not in c and "--remove-" not in c for c in commands))

    def test_13_no_shell_command_execution(self):
        with patch("subprocess.run", side_effect=AssertionError("called subprocess")):
            build_guidance(finding())

    def test_14_ssh_not_guaranteed_safe(self):
        g = build_guidance(finding("linux.ssh.exposure_configuration"))
        self.assertIn("not fully verified", g["limitations"])

    def test_15_selinux_not_disable_shortcut(self):
        g = build_guidance(finding("linux.selinux.enforcement", "warning"))
        self.assertIn("Do not disable", g["what_to_review"])

    def test_16_firewall_exposure_not_inferred(self):
        g = build_guidance(finding("linux.firewalld.runtime_zones", "unknown"))
        self.assertIn("not proof", g["why_it_matters"])

    def test_17_plaintext_format_has_all_sections(self):
        text = format_guidance(build_guidance(finding()))
        for word in ("Next action:", "Why it matters:", "What to review:", "Evidence to retain:", "Limits:"):
            self.assertIn(word, text)
        self.assertIn("getenforce", text)

    def test_18_bad_title_falls_back_to_check_id(self):
        data = finding()
        data["title"] = None
        self.assertEqual(build_guidance(data)["title"], data["check_id"])


if __name__ == "__main__":
    unittest.main()
