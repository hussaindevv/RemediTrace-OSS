"""Definition fingerprints, policy preflight and batch result binding."""
import contextlib
from dataclasses import replace
import io
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from security_evidence_reporter.fact_policy import PolicyRule
from security_evidence_reporter.policy_pack import policy_pack_sha256
from security_evidence_reporter import scanner_policy_preview as preview
from security_evidence_reporter import live_policy_set_cli as cli
from security_evidence_reporter.live_policy_validation import validate_live_rules


class PolicyReproducibilityTests(unittest.TestCase):
    def setUp(self):
        self.a = PolicyRule("local.zzz", "1.0.0", "linux.disk.luks_presence",
                            "luks_device_count", "limited_legacy_scan", 1)
        self.b = PolicyRule("local.aaa", "1.0.0", "linux.selinux.enforcement",
                            "selinux_mode", "limited_legacy_scan", "enforcing")

    def test_digest_order_independent(self):
        self.assertEqual(policy_pack_sha256([self.a, self.b]),
                         policy_pack_sha256([self.b, self.a]))

    def test_digest_shape_and_repeatability(self):
        value = policy_pack_sha256([self.a])
        self.assertRegex(value, r"^[0-9a-f]{64}$")
        self.assertEqual(value, policy_pack_sha256((self.a,)))

    def test_expectation_changes_digest(self):
        self.assertNotEqual(policy_pack_sha256([self.a]),
                            policy_pack_sha256([replace(self.a, expected_value=2)]))

    def test_value_type_changes_digest(self):
        self.assertNotEqual(policy_pack_sha256([self.a]),
                            policy_pack_sha256([replace(self.a, expected_value=True)]))

    def test_all_identity_fields_bound(self):
        for field, value in (("policy_id", "local.other"), ("version", "1.0.1"),
                             ("check_id", "other.check"), ("fact_id", "other_fact"),
                             ("scope", "other_scope")):
            with self.subTest(field=field):
                self.assertNotEqual(policy_pack_sha256([self.a]),
                                    policy_pack_sha256([replace(self.a, **{field: value})]))

    def test_duplicate_digest_ids_refused(self):
        with self.assertRaises(ValueError):
            policy_pack_sha256([self.a, self.a])

    def test_empty_pack_digest(self):
        self.assertRegex(policy_pack_sha256([]), r"^[0-9a-f]{64}$")

    def test_duplicate_live_ids_refused_before_scan(self):
        with patch.object(preview, "create_assessment") as scan:
            with self.assertRaises(ValueError):
                preview.capture_live_preview([self.a, replace(self.b, policy_id=self.a.policy_id)])
        scan.assert_not_called()

    def test_duplicate_live_checks_refused(self):
        with self.assertRaises(ValueError):
            validate_live_rules([self.a, replace(self.a, policy_id="local.other")])

    def result(self, rule, status):
        return SimpleNamespace(policy_id=rule.policy_id, version=rule.version,
                               status=SimpleNamespace(value=status))

    def invoke(self, results):
        output, errors = io.StringIO(), io.StringIO()
        with patch.object(cli, "capture_live_preview", return_value=SimpleNamespace(evaluations=results)), \
             contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
            code = cli.run_rules([self.a, self.b])
        return code, output.getvalue(), errors.getvalue()

    def test_reordered_results_bound_to_correct_rule(self):
        code, out, err = self.invoke([self.result(self.b, "fail"), self.result(self.a, "pass")])
        self.assertEqual(code, 0, err)
        self.assertIn("linux.disk.luks_presence: PASS", out)
        self.assertIn("linux.selinux.enforcement: FAIL", out)
        self.assertIn("Policy definitions SHA-256: " + policy_pack_sha256([self.a, self.b]), out)

    def test_duplicate_result_refused(self):
        code, out, _ = self.invoke([self.result(self.a, "pass"), self.result(self.a, "pass")])
        self.assertEqual(code, 2)
        self.assertEqual(out, "")

    def test_wrong_result_version_refused(self):
        code, out, _ = self.invoke([self.result(replace(self.a, version="2.0.0"), "pass"), self.result(self.b, "fail")])
        self.assertEqual(code, 2)
        self.assertEqual(out, "")

    def test_unknown_result_identity_refused(self):
        code, out, _ = self.invoke([self.result(replace(self.a, policy_id="local.other"), "pass"), self.result(self.b, "fail")])
        self.assertEqual(code, 2)
        self.assertEqual(out, "")


if __name__ == "__main__":
    unittest.main()
