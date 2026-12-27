"""Generated policy identity, legacy import and result-order regression tests."""
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from security_evidence_reporter.generated_policy import generated_rule
from security_evidence_reporter.policy_set_parser import parse_gui_policy_set
from security_evidence_reporter.policy_set_storage import encode_policy_set, decode_policy_set, load_policy_set
from security_evidence_reporter.policy_pack import policy_pack_sha256
from security_evidence_reporter.live_policy_set_cli import parse_rules
from security_evidence_reporter.gui import evaluate_live_policy_rows

A = "linux.selinux.enforcement=enforcing"
B = "linux.disk.luks_presence=1"


class StablePolicyIdentityTests(unittest.TestCase):
    def setUp(self):
        self.rules = parse_gui_policy_set(A + "\n" + B)
        self.raw = encode_policy_set(self.rules, parse_gui_policy_set)

    def legacy(self):
        doc = json.loads(self.raw)
        doc["schema_version"] = 1
        for i, rule in enumerate(doc["rules"], 1):
            rule["policy_id"] = f"remeditrace_gui_set_{i}"
        return doc

    def decode(self, doc):
        return decode_policy_set(json.dumps(doc).encode(), parse_gui_policy_set)

    def test_reordering_stable(self):
        reversed_rules = parse_gui_policy_set(B + "\n" + A)
        self.assertEqual(self.rules, list(reversed(reversed_rules)))
        self.assertEqual(policy_pack_sha256(self.rules), policy_pack_sha256(reversed_rules))

    def test_gui_cli_same_identity(self):
        self.assertEqual(self.rules, parse_rules([A, B]))

    def test_edited_expectation_new_identity(self):
        self.assertNotEqual(self.rules[1].policy_id, parse_gui_policy_set(B[:-1] + "2")[0].policy_id)

    def test_typed_identity(self):
        args = ("linux.test", "test_fact", "local_host")
        self.assertNotEqual(generated_rule(*args, True).policy_id, generated_rule(*args, 1).policy_id)

    def test_id_format(self):
        self.assertRegex(self.rules[0].policy_id, r"^remeditrace\.rule\.[0-9a-f]{64}$")

    def test_new_schema_round_trip(self):
        self.assertEqual(json.loads(self.raw)["schema_version"], 2)
        self.assertEqual(parse_gui_policy_set(decode_policy_set(self.raw, parse_gui_policy_set)), self.rules)

    def test_legacy_file_loads_without_write(self):
        raw = json.dumps(self.legacy()).encode()
        with tempfile.TemporaryDirectory() as folder:
            p = Path(folder) / "old.json"
            p.write_bytes(raw)
            text, legacy = load_policy_set(p, parse_gui_policy_set, with_legacy=True)
            self.assertTrue(legacy)
            self.assertEqual(parse_gui_policy_set(text), self.rules)
            self.assertEqual(p.read_bytes(), raw)

    def test_legacy_wrong_id_refused(self):
        doc = self.legacy()
        doc["rules"][0]["policy_id"] = "local.other"
        with self.assertRaises(ValueError):
            self.decode(doc)

    def test_legacy_wrong_version_refused(self):
        doc = self.legacy()
        doc["rules"][0]["version"] = "2.0.0"
        with self.assertRaises(ValueError):
            self.decode(doc)

    def test_new_schema_wrong_identity_refused(self):
        doc = json.loads(self.raw)
        doc["rules"][0]["expected_value"] = "disabled"
        with self.assertRaises(ValueError):
            self.decode(doc)

    def test_legacy_wrong_type_refused(self):
        doc = self.legacy()
        doc["rules"][1]["expected_value"] = "1"
        with self.assertRaises(ValueError):
            self.decode(doc)

    def test_gui_reordered_results(self):
        def result(rule, status):
            return SimpleNamespace(policy_id=rule.policy_id, version=rule.version,
                                   status=SimpleNamespace(value=status))
        evaluations = [result(self.rules[1], "fail"), result(self.rules[0], "pass")]
        with patch("security_evidence_reporter.gui.capture_live_preview", return_value=SimpleNamespace(evaluations=evaluations)):
            rows = evaluate_live_policy_rows(self.rules)
        self.assertEqual([row[2] for row in rows], ["PASS", "FAIL"])

    def test_gui_duplicate_result_refused(self):
        result = SimpleNamespace(policy_id=self.rules[0].policy_id, version="1.0.0", status=SimpleNamespace(value="pass"))
        with patch("security_evidence_reporter.gui.capture_live_preview", return_value=SimpleNamespace(evaluations=[result, result])):
            with self.assertRaises(ValueError):
                evaluate_live_policy_rows(self.rules)


if __name__ == "__main__":
    unittest.main()
