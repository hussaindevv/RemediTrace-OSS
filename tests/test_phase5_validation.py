"""Phase 5 trust boundary and actual source archive checks."""
import base64
import json
import os
import unittest
import zipfile
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import x25519
from security_evidence_reporter import collector_identity as identity
from security_evidence_reporter import collector_signing as signing
from security_evidence_reporter.collector_envelope import encode_envelope
from security_evidence_reporter.collector_trust import enroll_public_key
from security_evidence_reporter.collector_policy_cli import load_signed_document
from security_evidence_reporter.signed_evidence_panel import verification_result
from security_evidence_reporter.policy_set_storage import save_policy_set
from security_evidence_reporter.policy_set_parser import parse_gui_policy_set
from release_tools.build import build_release


class PhaseFiveValidationTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.private = signing.generate_signing_key()
        self.public = self.private.public_key()
        self.pin = signing.key_fingerprint(self.public)
        self.store = self.root / "trust"
        public_file = self.root / "public.raw"
        public_file.write_bytes(self.public.public_bytes_raw())
        enroll_public_key(self.store, public_file, self.pin)
        self.payload = encode_envelope({
            "schema_version": 1,
            "assessment_id": "synthetic-phase-five",
            "created_at": "2026-11-24T00:00:00+00:00",
            "system": {"os": "Linux", "hostname": "synthetic"},
            "findings": [{"check_id": "linux.selinux.enforcement",
                          "status": "pass", "evidence": {"mode": "enforcing"}}],
        })
        self.evidence = self.root / "signed.json"
        self.signed = signing.sign_evidence(self.payload, self.private)
        self.evidence.write_bytes(self.signed)

    def test_signature_for_other_domain_refused(self):
        container = json.loads(self.signed)
        signature = self.private.sign(b"unrelated-protocol:" + self.payload)
        container["signature"] = base64.b64encode(signature).decode("ascii")
        self.evidence.write_text(json.dumps(container))
        with self.assertRaises(ValueError):
            load_signed_document(self.evidence, self.store, self.pin)

    def test_authentic_but_invalid_inner_document_refused(self):
        payload = b'{"not_an_assessment":true}'
        container = json.loads(self.signed)
        container["payload"] = base64.b64encode(payload).decode("ascii")
        container["signature"] = base64.b64encode(
            self.private.sign(signing.DOMAIN + payload)).decode("ascii")
        self.evidence.write_text(json.dumps(container))
        with self.assertRaises(ValueError):
            load_signed_document(self.evidence, self.store, self.pin)

    def test_signed_schema_boolean_refused(self):
        container = json.loads(self.signed)
        container["schema_version"] = True
        self.evidence.write_text(json.dumps(container))
        with self.assertRaises(ValueError):
            load_signed_document(self.evidence, self.store, self.pin)

    def test_trust_removed_after_initial_verification(self):
        load_signed_document(self.evidence, self.store, self.pin)
        (self.store / (self.pin + ".pub")).unlink()
        with self.assertRaises(FileNotFoundError):
            load_signed_document(self.evidence, self.store, self.pin)

    def test_trust_replacement_never_evaluates(self):
        key = self.store / (self.pin + ".pub")
        key.write_bytes(signing.generate_signing_key().public_key().public_bytes_raw())
        with patch("security_evidence_reporter.signed_evidence_panel.evaluate_document_policy") as evaluate:
            level, message = verification_result(
                str(self.evidence), str(self.store), self.pin, str(self.root / "policy.json"))
        self.assertEqual(level, "problem")
        evaluate.assert_not_called()

    def test_verified_signature_does_not_hide_policy_failure(self):
        policy = self.root / "policy.json"
        save_policy_set(policy, parse_gui_policy_set("linux.selinux.enforcement=disabled"),
                        parse_gui_policy_set)
        level, message = verification_result(str(self.evidence), str(self.store),
                                             self.pin, str(policy))
        self.assertEqual(level, "unverified")
        self.assertIn("Signature verified", message)
        self.assertIn("linux.selinux.enforcement: FAIL", message)
        self.assertIn("Mismatched: 1", message)

    def test_encrypted_wrong_key_algorithm_refused(self):
        directory = self.root / "identity"
        password = b"disposable synthetic passphrase"
        identity.initialize_identity(directory, passphrase=password)
        other = x25519.X25519PrivateKey.generate().private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(password))
        (directory / identity.KEY_NAME).write_bytes(other)
        with self.assertRaises(ValueError):
            identity.load_identity(directory, passphrase=password)

    def test_malformed_encrypted_key_refused(self):
        directory = self.root / "identity"
        password = b"disposable synthetic passphrase"
        identity.initialize_identity(directory, passphrase=password)
        (directory / identity.KEY_NAME).write_bytes(
            identity.ENCRYPTED_HEADER + b"invalid\n-----END ENCRYPTED PRIVATE KEY-----\n")
        with self.assertRaises(ValueError):
            identity.load_identity(directory, passphrase=password)

    def test_release_includes_signing_dependency_and_modules(self):
        project = Path(__file__).resolve().parents[1]
        expected = [line for line in
                    (project / "requirements-collector-signing.txt").read_text().splitlines()
                    if line.startswith("cryptography==")]
        self.assertEqual(len(expected), 1)
        archive, _ = build_release(project, self.root / "source.zip")
        with zipfile.ZipFile(archive) as package:
            self.assertIsNone(package.testzip())
            members = package.namelist()
            top = members[0].split("/", 1)[0] + "/"
            deps = package.read(top + "requirements-linux.txt").decode().splitlines()
            self.assertIn(expected[0], deps)
            for module in ("collector_identity", "collector_signing", "collector_trust",
                           "collector_policy_cli", "signed_evidence_panel"):
                self.assertIn(top + "security_evidence_reporter/" + module + ".py", members)
            self.assertFalse(any(name.endswith(".key") or name.endswith(".pem")
                                 or "/.venv/" in name or "/assessments/" in name
                                 for name in members))


if __name__ == "__main__":
    unittest.main()
