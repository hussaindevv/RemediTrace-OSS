"""Regression tests for offline collector policy evaluation."""

import contextlib
import io
import json
import unittest

from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch

from security_evidence_reporter import collector_policy_cli as cli
from security_evidence_reporter.collector_envelope import write_envelope
from security_evidence_reporter.policy_set_storage import save_policy_set
from security_evidence_reporter.policy_set_parser import parse_gui_policy_set
from security_evidence_reporter.assessment import create_assessment
from security_evidence_reporter.models import Finding, Status


CHECKS = (
    "linux.firewalld.service",
    "linux.disk.luks_presence",
    "linux.ssh.server_state",
    "linux.selinux.enforcement",
    "linux.firewalld.runtime_zones",
    "linux.ssh.exposure_configuration",
)


def fixture():
    findings = []

    for check in CHECKS:
        observed = check == "linux.selinux.enforcement"

        findings.append(Finding(
            check_id=check,
            title="Synthetic test finding",
            status=Status.PASS if observed else Status.UNKNOWN,
            summary="Synthetic test observation.",
            recommendation="Review available evidence.",
            evidence=(
                {"mode": "enforcing"}
                if observed
                else {"error": "test_fixture"}
            ),
        ))

    with patch(
        "security_evidence_reporter.assessment._run_registered_checks",
        return_value=findings,
    ):
        return create_assessment()


class CollectorPolicyTests(unittest.TestCase):

    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)

        self.root = Path(directory.name)
        self.evidence = self.root / "evidence.json"
        self.policy = self.root / "policy.json"

        write_envelope(self.evidence, fixture())

        self.rules = parse_gui_policy_set(
            "linux.selinux.enforcement=enforcing\n"
            "linux.ssh.server_state=false"
        )

        save_policy_set(
            self.policy,
            self.rules,
            parse_gui_policy_set,
        )

    def invoke(self, allow_unsigned=True):
        output = io.StringIO()
        errors = io.StringIO()

        args = [
            "--evidence", str(self.evidence),
            "--policy", str(self.policy),
        ]

        if allow_unsigned:
            args.append("--allow-unsigned")

        with (
            contextlib.redirect_stdout(output),
            contextlib.redirect_stderr(errors),
        ):
            code = cli.main(args)

        return code, output.getvalue(), errors.getvalue()

    def test_unsigned_requires_explicit_permission(self):
        with patch.object(cli, "read_envelope") as read:
            code, output, errors = self.invoke(False)

        self.assertEqual(code, 2)
        read.assert_not_called()
        self.assertIn("--allow-unsigned", errors)

    def test_real_evaluation_without_live_collection(self):
        with (
            patch(
                "security_evidence_reporter.assessment.create_assessment"
            ) as scan,
            patch(
                "security_evidence_reporter.scanner_policy_preview.create_assessment"
            ) as preview_scan,
        ):
            code, output, errors = self.invoke()

        self.assertEqual(code, 0, errors)
        scan.assert_not_called()
        preview_scan.assert_not_called()
        self.assertIn(
            "linux.selinux.enforcement: PASS", output
        )
        self.assertIn(
            "linux.ssh.server_state: NOT_EVALUATED", output
        )
        self.assertIn(
            "Authentication: NOT VERIFIED", output
        )

    def test_mismatch_is_not_concealed(self):
        self.policy.unlink()

        rules = parse_gui_policy_set(
            "linux.selinux.enforcement=disabled"
        )

        save_policy_set(
            self.policy, rules, parse_gui_policy_set
        )

        code, output, errors = self.invoke()

        self.assertEqual(code, 0, errors)
        self.assertIn(
            "linux.selinux.enforcement: FAIL", output
        )

    def test_invalid_evidence_refused(self):
        self.evidence.write_text("{invalid")

        with patch.object(
            cli, "evaluate_assessment_preview"
        ) as evaluate:
            code, output, errors = self.invoke()

        self.assertEqual(code, 2)
        evaluate.assert_not_called()

    def test_invalid_policy_refused(self):
        self.policy.write_text("{invalid")

        with patch.object(
            cli, "evaluate_assessment_preview"
        ) as evaluate:
            code, output, errors = self.invoke()

        self.assertEqual(code, 2)
        evaluate.assert_not_called()

    def test_fake_authentication_claim_refused(self):
        doc = json.loads(self.evidence.read_text())
        doc["authentication"] = "verified"
        self.evidence.write_text(json.dumps(doc))

        with patch.object(
            cli, "evaluate_assessment_preview"
        ) as evaluate:
            code, output, errors = self.invoke()

        self.assertEqual(code, 2)
        evaluate.assert_not_called()

    def test_mismatched_policy_identity_refused(self):
        preview = SimpleNamespace(evaluations=[
            SimpleNamespace(
                policy_id="incorrect",
                version=rule.version,
                status=SimpleNamespace(value="pass"),
            )
            for rule in self.rules
        ])

        with patch.object(
            cli,
            "evaluate_assessment_preview",
            return_value=preview,
        ):
            code, output, errors = self.invoke()

        self.assertEqual(code, 2)
        self.assertNotIn(": PASS", output)

    def test_incomplete_evaluation_refused(self):
        with patch.object(
            cli,
            "evaluate_assessment_preview",
            return_value=SimpleNamespace(evaluations=[]),
        ):
            code, output, errors = self.invoke()

        self.assertEqual(code, 2)
        self.assertIn("REFUSED", errors)


if __name__ == "__main__":
    unittest.main()
