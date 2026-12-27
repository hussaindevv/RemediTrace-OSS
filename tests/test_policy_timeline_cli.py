"""End-to-end CLI tests with disposable synthetic assessments."""

import hashlib
import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout, redirect_stderr
from pathlib import Path
from unittest.mock import patch

from security_evidence_reporter.integrity import fingerprint_path
from security_evidence_reporter.policy_timeline_cli import main
from tests.test_scanner_fact_bridge import example


class PolicyTimelineCLITests(unittest.TestCase):

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)

        root = Path(temp.name)
        self.before_path = root / "before.json"
        self.after_path = root / "after.json"

        self.before = example()
        self.after = json.loads(json.dumps(self.before))

        self.after["assessment_id"] = (
            "00000000-0000-4000-8000-000000000002"
        )
        self.after["created_at"] = "2026-11-19T11:00:00+00:00"

        self.after["findings"][1]["evidence"] = {
            "luks_device_count": "3",
        }

        self.save()

    def write(self, path, report):
        raw = json.dumps(report, sort_keys=True).encode("utf-8")
        path.write_bytes(raw)
        fingerprint_path(path).write_text(
            hashlib.sha256(raw).hexdigest(),
            encoding="ascii",
        )

    def save(self):
        self.write(self.before_path, self.before)
        self.write(self.after_path, self.after)

    def run_cli(self, check="linux.disk.luks_presence",
                expected="2", extra=()):
        output = io.StringIO()
        errors = io.StringIO()

        args = [
            str(self.before_path),
            str(self.after_path),
            "--check", check,
            "--expect", expected,
            *extra,
        ]

        with redirect_stdout(output), redirect_stderr(errors):
            code = main(args)

        return code, output.getvalue(), errors.getvalue()

    def test_successful_comparison(self):
        code, output, _ = self.run_cli()
        self.assertEqual(code, 0)
        self.assertIn("Before rule result: pass", output)
        self.assertIn("After rule result: fail", output)

    def test_identical_rule_result(self):
        self.after["findings"][1]["evidence"] = {
            "luks_device_count": "2",
        }
        self.save()

        code, output, _ = self.run_cli()

        self.assertEqual(code, 0)
        self.assertIn("Rule outcome changed: no", output)

    def test_selinux_text_expectation(self):
        code, output, _ = self.run_cli(
            "linux.selinux.enforcement",
            "enforcing",
        )
        self.assertEqual(code, 0)
        self.assertIn("Before rule result: pass", output)

    def test_ssh_boolean_true(self):
        code, output, _ = self.run_cli(
            "linux.ssh.server_state",
            "true",
        )
        self.assertEqual(code, 0)
        self.assertIn("Before rule result: pass", output)

    def test_ssh_boolean_false(self):
        code, output, _ = self.run_cli(
            "linux.ssh.server_state",
            "false",
        )
        self.assertEqual(code, 0)
        self.assertIn("Before rule result: fail", output)

    def test_invalid_boolean_rejected(self):
        code, _, error = self.run_cli(
            "linux.ssh.server_state",
            "yes",
        )
        self.assertEqual(code, 2)
        self.assertIn("refused", error)

    def test_negative_count_rejected(self):
        self.assertEqual(self.run_cli(expected="-1")[0], 2)

    def test_fractional_count_rejected(self):
        self.assertEqual(self.run_cli(expected="2.5")[0], 2)

    def test_invalid_mode_rejected(self):
        code, _, _ = self.run_cli(
            "linux.selinux.enforcement",
            "magic_mode",
        )
        self.assertEqual(code, 2)

    def test_missing_fingerprint_rejected(self):
        fingerprint_path(self.before_path).unlink()
        self.assertEqual(self.run_cli()[0], 2)

    def test_tampered_assessment_rejected(self):
        with self.after_path.open("ab") as file:
            file.write(b" ")

        self.assertEqual(self.run_cli()[0], 2)

    def test_invalid_json_rejected(self):
        self.before_path.write_bytes(b"{invalid")
        self.assertEqual(self.run_cli()[0], 2)

    def test_different_hostname_rejected(self):
        self.after["system"]["hostname"] = "different-host"
        self.save()
        self.assertEqual(self.run_cli()[0], 2)

    def test_missing_observation_not_evaluated(self):
        self.after["findings"][1]["evidence"] = {}
        self.save()

        code, output, _ = self.run_cli()
        self.assertEqual(code, 0)
        self.assertIn(
            "After rule result: not_evaluated",
            output,
        )

    def test_no_live_scanner_execution(self):
        with patch(
            "security_evidence_reporter."
            "scanner_policy_preview.create_assessment"
        ) as scan:
            code, _, _ = self.run_cli()

        self.assertEqual(code, 0)
        scan.assert_not_called()

    def test_input_files_unchanged(self):
        paths = [
            self.before_path,
            self.after_path,
            fingerprint_path(self.before_path),
            fingerprint_path(self.after_path),
        ]

        original = {p: p.read_bytes() for p in paths}
        self.assertEqual(self.run_cli()[0], 0)

        for path in paths:
            self.assertEqual(path.read_bytes(), original[path])

    def test_no_hostname_disclosed_in_summary(self):
        code, output, _ = self.run_cli()
        self.assertEqual(code, 0)
        self.assertNotIn("synthetic-test-host", output)


if __name__ == "__main__":
    unittest.main()
