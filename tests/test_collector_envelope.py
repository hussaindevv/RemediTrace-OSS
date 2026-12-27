"""Tests for standalone unsigned evidence collection."""

import contextlib
import io
import json
import stat
import unittest

from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from security_evidence_reporter import collector_cli as cli
from security_evidence_reporter import collector_envelope as envelope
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
    findings = [
        Finding(
            check_id=check_id,
            title="Synthetic test observation",
            status=Status.UNKNOWN,
            summary="Synthetic evidence unavailable.",
            recommendation="Review available evidence.",
            evidence={"error": "test_fixture"},
        )
        for check_id in CHECKS
    ]

    with patch(
        "security_evidence_reporter.assessment._run_registered_checks",
        return_value=findings,
    ):
        return create_assessment()


class CollectorEnvelopeTests(unittest.TestCase):

    def setUp(self):
        self.assessment = fixture()

        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)

        self.path = Path(directory.name) / "evidence.json"

    def invoke(self, args):
        output = io.StringIO()
        errors = io.StringIO()

        with (
            contextlib.redirect_stdout(output),
            contextlib.redirect_stderr(errors),
        ):
            code = cli.main(args)

        return code, output.getvalue(), errors.getvalue()

    def test_round_trip_preserves_assessment(self):
        data = envelope.encode_envelope(self.assessment)
        document = envelope.decode_envelope(data)

        self.assertEqual(
            document["assessment"], self.assessment
        )
        self.assertEqual(
            document["authentication"], "unsigned"
        )

    def test_unsupported_version_refused(self):
        data = envelope.encode_envelope(self.assessment)
        document = json.loads(data)
        document["schema_version"] = 999

        with self.assertRaises(ValueError):
            envelope.decode_envelope(
                json.dumps(document).encode()
            )

    def test_fake_authentication_claim_refused(self):
        document = json.loads(
            envelope.encode_envelope(self.assessment)
        )
        document["authentication"] = "verified"

        with self.assertRaises(ValueError):
            envelope.decode_envelope(
                json.dumps(document).encode()
            )

    def test_duplicate_json_keys_refused(self):
        with self.assertRaises(ValueError):
            envelope.decode_envelope(
                b'{"format":1,"format":2}'
            )

    def test_oversized_evidence_refused(self):
        with self.assertRaises(ValueError):
            envelope.decode_envelope(
                b" " * (envelope.MAX_BYTES + 1)
            )

    def test_private_evidence_file(self):
        envelope.write_envelope(
            self.path, self.assessment
        )

        self.assertEqual(
            stat.S_IMODE(self.path.stat().st_mode),
            0o600,
        )

        self.assertEqual(
            envelope.read_envelope(self.path)["assessment"],
            self.assessment,
        )

    def test_existing_file_never_overwritten(self):
        self.path.write_bytes(b"original contents")

        with self.assertRaises(FileExistsError):
            envelope.write_envelope(
                self.path, self.assessment
            )

        self.assertEqual(
            self.path.read_bytes(), b"original contents"
        )

    def test_symlink_evidence_refused(self):
        target = self.path.parent / "target.json"

        envelope.write_envelope(
            target, self.assessment
        )

        self.path.symlink_to(target)

        with self.assertRaises(OSError):
            envelope.read_envelope(self.path)

    def test_collection_runs_existing_scanner_once(self):
        with patch(
            "security_evidence_reporter.assessment.create_assessment",
            return_value=self.assessment,
        ) as scan:
            code, output, errors = self.invoke([
                "collect",
                "--output", str(self.path),
            ])

        self.assertEqual(code, 0, errors)
        scan.assert_called_once()
        self.assertTrue(self.path.is_file())
        self.assertIn("UNSIGNED", output)

    def test_inspection_does_not_rescan(self):
        envelope.write_envelope(
            self.path, self.assessment
        )

        with patch(
            "security_evidence_reporter.assessment.create_assessment"
        ) as scan:
            code, output, errors = self.invoke([
                "inspect",
                "--file", str(self.path),
            ])

        self.assertEqual(code, 0, errors)
        scan.assert_not_called()
        self.assertIn("STRUCTURE: VALID", output)
        self.assertIn("NOT VERIFIED", output)


if __name__ == "__main__":
    unittest.main()
