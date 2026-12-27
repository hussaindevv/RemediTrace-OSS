"""Signed offline policy evaluation with disposable synthetic keys."""
import base64
import contextlib
import io
import json
import os
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from security_evidence_reporter import collector_policy_cli as cli
from security_evidence_reporter.collector_envelope import encode_envelope
from security_evidence_reporter.collector_signing import (
    generate_signing_key, key_fingerprint, sign_evidence,
)
from security_evidence_reporter.collector_trust import enroll_public_key
from security_evidence_reporter.policy_set_parser import parse_gui_policy_set
from security_evidence_reporter.policy_set_storage import save_policy_set


class SignedPolicyTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        self.store = root / "trust"
        self.evidence = root / "evidence.json"
        self.policy = root / "policy.json"
        self.private = generate_signing_key()
        public = self.private.public_key()
        self.pin = key_fingerprint(public)
        keyfile = root / "public.raw"
        keyfile.write_bytes(public.public_bytes_raw())
        enroll_public_key(self.store, keyfile, self.pin)

        assessment = {
            "schema_version": 1,
            "assessment_id": "synthetic-signed-test",
            "created_at": "2026-11-24T00:00:00+00:00",
            "system": {"os": "Linux", "hostname": "synthetic",
                       "release": "test", "architecture": "x86_64"},
            "findings": [{
                "check_id": "linux.selinux.enforcement",
                "title": "Synthetic SELinux", "status": "pass",
                "summary": "Synthetic evidence",
                "evidence": {"mode": "enforcing", "source": "getenforce"},
                "recommendation": "Synthetic test only",
            }],
        }
        self.payload = encode_envelope(assessment)
        self.signed = sign_evidence(self.payload, self.private)
        self.evidence.write_bytes(self.signed)
        rules = parse_gui_policy_set("linux.selinux.enforcement=enforcing")
        save_policy_set(self.policy, rules, parse_gui_policy_set)

    def invoke(self, extra=None):
        args = ["--evidence", str(self.evidence), "--policy", str(self.policy)]
        if extra is None:
            extra = ["--trust-store", str(self.store), "--fingerprint", self.pin]
        output, errors = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
            code = cli.main(args + extra)
        return code, output.getvalue(), errors.getvalue()

    def refused(self, extra=None):
        with patch.object(cli, "evaluate_assessment_preview") as evaluate:
            code, output, errors = self.invoke(extra)
        self.assertEqual(code, 2, errors)
        self.assertNotIn(": PASS", output)
        self.assertNotIn("SIGNATURE VERIFIED", output)
        self.assertIn("REFUSED", errors)
        evaluate.assert_not_called()

    def test_valid_signed_policy_no_scan(self):
        with patch("security_evidence_reporter.scanner_policy_preview.create_assessment") as scan:
            code, output, errors = self.invoke()
        self.assertEqual(code, 0, errors)
        scan.assert_not_called()
        self.assertIn("SIGNATURE VERIFIED AGAINST ENROLLED KEY", output)
        self.assertIn("linux.selinux.enforcement: PASS", output)
        self.assertIn(self.pin, output)
        self.assertIn("freshness are not established", output)
        self.assertEqual(self.evidence.read_bytes(), self.signed)

    def test_tampered_payload(self):
        doc = json.loads(self.signed)
        doc["payload"] = base64.b64encode(self.payload + b" ").decode()
        self.evidence.write_text(json.dumps(doc))
        self.refused()

    def test_tampered_signature(self):
        doc = json.loads(self.signed)
        sig = bytearray(base64.b64decode(doc["signature"]))
        sig[0] ^= 1
        doc["signature"] = base64.b64encode(sig).decode()
        self.evidence.write_text(json.dumps(doc))
        self.refused()

    def test_wrong_signer(self):
        self.evidence.write_bytes(sign_evidence(self.payload, generate_signing_key()))
        self.refused()

    def test_unenrolled_fingerprint(self):
        self.refused(["--trust-store", str(self.store), "--fingerprint", "0" * 64])

    def test_unsigned_rejected_in_signed_mode(self):
        self.evidence.write_bytes(self.payload)
        self.refused()

    def test_signed_rejected_in_unsigned_mode(self):
        self.refused(["--allow-unsigned"])

    def test_no_authentication_mode(self):
        self.refused([])

    def test_conflicting_modes(self):
        self.refused(["--allow-unsigned", "--trust-store", str(self.store),
                      "--fingerprint", self.pin])

    def test_incomplete_signed_mode(self):
        self.refused(["--trust-store", str(self.store)])
        self.refused(["--fingerprint", self.pin])

    def test_invalid_policy(self):
        self.policy.write_text("{invalid")
        self.refused()

    def test_symlink_evidence(self):
        original = self.evidence.with_name("original.json")
        self.evidence.rename(original)
        self.evidence.symlink_to(original)
        self.refused()

    @unittest.skipUnless(hasattr(os, "mkfifo"), "Linux FIFO required")
    def test_fifo_evidence(self):
        self.evidence.unlink()
        os.mkfifo(self.evidence)
        self.refused()


if __name__ == "__main__":
    unittest.main()
