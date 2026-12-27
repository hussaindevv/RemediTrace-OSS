"""Tests use disposable synthetic evidence only."""

import hashlib
import json
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from security_evidence_reporter.fact_policy import (
    PolicyRule,
    PolicyStatus,
)
from security_evidence_reporter.integrity import fingerprint_path
from security_evidence_reporter.scanner_fact_bridge import FACT_IDS
from security_evidence_reporter.verified_scanner_policy import (
    evaluate_verified_saved_assessment,
)
from tests.test_scanner_fact_bridge import example


class VerifiedScannerPolicyTests(unittest.TestCase):

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)

        self.path = Path(temp.name) / "synthetic.json"
        self.report = example()

        self.rule = PolicyRule(
            policy_id="example.disk.device_count",
            version="1.0.0",
            check_id="linux.disk.luks_presence",
            fact_id=FACT_IDS["linux.disk.luks_presence"],
            scope="limited_legacy_scan",
            expected_value=2,
        )

        self.save()

    def save(self):
        raw = json.dumps(
            self.report,
            sort_keys=True,
        ).encode("utf-8")

        self.path.write_bytes(raw)

        fingerprint_path(self.path).write_text(
            hashlib.sha256(raw).hexdigest(),
            encoding="ascii",
        )

    def evaluate(self, rules=None):
        if rules is None:
            rules = [self.rule]

        return evaluate_verified_saved_assessment(
            self.path,
            rules,
        )

    def test_valid_fingerprint_allows_preview(self):
        result = self.evaluate()
        self.assertEqual(result.fingerprint_status, "match")
        self.assertEqual(
            result.preview.evaluations[0].status,
            PolicyStatus.PASS,
        )

    def test_different_expected_value_fails_rule(self):
        changed = replace(self.rule, expected_value=3)
        result = self.evaluate([changed])

        self.assertEqual(
            result.preview.evaluations[0].status,
            PolicyStatus.FAIL,
        )

    def test_missing_fingerprint_rejected(self):
        fingerprint_path(self.path).unlink()

        with self.assertRaises(ValueError):
            self.evaluate()

    def test_tampered_assessment_rejected(self):
        self.path.write_bytes(
            self.path.read_bytes() + b" "
        )

        with self.assertRaises(ValueError):
            self.evaluate()

    def test_malformed_fingerprint_rejected(self):
        fingerprint_path(self.path).write_text(
            "invalid-fingerprint",
            encoding="ascii",
        )

        with self.assertRaises(ValueError):
            self.evaluate()

    def test_missing_fact_not_evaluated(self):
        self.report["findings"][1]["evidence"] = {}
        self.save()

        result = self.evaluate()

        self.assertEqual(
            result.preview.evaluations[0].status,
            PolicyStatus.NOT_EVALUATED,
        )

    def test_invalid_json_rejected(self):
        self.path.write_bytes(b"{invalid-json")

        with self.assertRaises(ValueError):
            self.evaluate()

    def test_original_files_unchanged(self):
        before_json = self.path.read_bytes()
        before_hash = fingerprint_path(
            self.path
        ).read_bytes()

        self.evaluate()

        self.assertEqual(
            self.path.read_bytes(),
            before_json,
        )
        self.assertEqual(
            fingerprint_path(self.path).read_bytes(),
            before_hash,
        )

    def test_policy_version_preserved(self):
        result = self.evaluate()

        self.assertEqual(
            result.preview.evaluations[0].version,
            "1.0.0",
        )

    def test_fingerprint_does_not_prove_origin(self):
        result = self.evaluate()

        self.assertEqual(
            result.authenticity_status,
            "not_verified",
        )

    def test_no_live_scanner_execution(self):
        with patch(
            "security_evidence_reporter."
            "scanner_policy_preview.create_assessment"
        ) as scan:
            self.evaluate()

        scan.assert_not_called()

    def test_invalid_policy_value_rejected(self):
        invalid = replace(
            self.rule,
            expected_value=True,
        )

        with self.assertRaises(ValueError):
            self.evaluate([invalid])

    def test_duplicate_policies_rejected(self):
        with self.assertRaises(ValueError):
            self.evaluate([self.rule, self.rule])

    def test_legacy_schema_preserved(self):
        result = self.evaluate()

        self.assertEqual(
            result.preview.schema_version,
            1,
        )
        self.assertEqual(
            len(result.preview.observations),
            6,
        )
        self.assertNotIn(
            "observations",
            self.report,
        )


if __name__ == "__main__":
    unittest.main()
