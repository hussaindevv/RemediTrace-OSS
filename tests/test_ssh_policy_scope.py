"""26C.2: positive-only SSH policy evidence and guidance."""
import unittest
from security_evidence_reporter.scanner_fact_bridge import _extract, FACT_IDS
from security_evidence_reporter.scanner_policy_preview import evaluate_assessment_preview
from security_evidence_reporter.fact_policy import PolicyRule, PolicyStatus
from security_evidence_reporter.live_policy_validation import accepted_expectation, validate_live_rules
from tests.test_scanner_fact_bridge import example

SERVER = "linux.ssh.server_state"
EXPOSURE = "linux.ssh.exposure_configuration"
UNIT = "unit.sshd.service"


def active():
    return {UNIT: "active", UNIT + ".returncode": "0",
            UNIT + ".load_state": "loaded", UNIT + ".active_state": "active",
            UNIT + ".sub_state": "running", "activation_reported": "yes"}


class SSHPolicyScopeTests(unittest.TestCase):
    def test_new_positive(self):
        for check in (SERVER, EXPOSURE):
            self.assertIs(_extract(check, active()), True)

    def test_inconsistent_active_state(self):
        ev = active()
        ev[UNIT + ".active_state"] = "inactive"
        for check in (SERVER, EXPOSURE):
            self.assertIsNone(_extract(check, ev))

    def test_missing_unit_not_positive(self):
        ev = active()
        ev[UNIT + ".load_state"] = "not-found"
        for check in (SERVER, EXPOSURE):
            self.assertIsNone(_extract(check, ev))

    def test_nonzero_not_positive(self):
        ev = active()
        ev[UNIT + ".returncode"] = "1"
        for check in (SERVER, EXPOSURE):
            self.assertIsNone(_extract(check, ev))

    def test_missing_substate_not_positive(self):
        ev = active()
        del ev[UNIT + ".sub_state"]
        for check in (SERVER, EXPOSURE):
            self.assertIsNone(_extract(check, ev))

    def test_explicit_refusal_not_positive(self):
        ev = active()
        ev[UNIT + ".reason"] = "invalid_unit_properties"
        for check in (SERVER, EXPOSURE):
            self.assertIsNone(_extract(check, ev))

    def test_exposure_requires_positive_summary(self):
        ev = active()
        ev["activation_reported"] = "not confirmed"
        self.assertIsNone(_extract(EXPOSURE, ev))

    def test_legacy_positive_remains_readable(self):
        self.assertIs(_extract(SERVER, {UNIT: "active"}), True)
        self.assertIs(_extract(EXPOSURE, {"activation_reported": "yes"}), True)

    def test_false_rule_remains_valid_but_never_passes(self):
        for check in (SERVER, EXPOSURE):
            rule = PolicyRule(policy_id="test.ssh", version="1.0.0", check_id=check,
                              fact_id=FACT_IDS[check], scope="limited_legacy_scan", expected_value=False)
            validate_live_rules([rule])
            report = example()
            finding = next(f for f in report["findings"] if f["check_id"] == check)
            for evidence, expected in ((active(), PolicyStatus.FAIL),
                                       ({UNIT: "inactive"}, PolicyStatus.NOT_EVALUATED)):
                finding["evidence"] = evidence
                preview = evaluate_assessment_preview(report, [rule])
                self.assertEqual(preview.evaluations[0].status, expected)

    def test_guidance_explains_false_limit(self):
        for check in (SERVER, EXPOSURE):
            self.assertIn("false can FAIL but cannot PASS", accepted_expectation(check))


if __name__ == "__main__":
    unittest.main()
