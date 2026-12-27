"""Signed verification panel regression tests with disposable keys."""
import base64
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from security_evidence_reporter.collector_envelope import encode_envelope
from security_evidence_reporter.collector_signing import (
    generate_signing_key, key_fingerprint, sign_evidence,
)
from security_evidence_reporter.collector_trust import enroll_public_key
from security_evidence_reporter.signed_evidence_panel import verification_result
from security_evidence_reporter.policy_set_parser import parse_gui_policy_set
from security_evidence_reporter.policy_set_storage import save_policy_set
from security_evidence_reporter.collector_identity import initialize_identity, export_public_key, collect_signed


class SignedEvidencePanelTests(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.store = self.root / "trust"
        self.evidence = self.root / "signed.json"
        private = generate_signing_key()
        public = private.public_key()
        self.pin = key_fingerprint(public)
        public_path = self.root / "public.raw"
        public_path.write_bytes(public.public_bytes_raw())
        enroll_public_key(self.store, public_path, self.pin)
        self.payload = encode_envelope({
            "schema_version": 1, "assessment_id": "synthetic",
            "created_at": "2026-11-24T00:00:00+00:00",
            "system": {"os": "Linux", "hostname": "synthetic"},
            "findings": [{"check_id": "linux.selinux.enforcement",
                          "status": "unknown", "evidence": {}}],
        })
        self.signed = sign_evidence(self.payload, private)
        self.evidence.write_bytes(self.signed)
        self.policy = self.root / "policy.json"
        save_policy_set(self.policy, parse_gui_policy_set("linux.selinux.enforcement=enforcing"), parse_gui_policy_set)

    def verify(self, pin=None):
        return verification_result(str(self.evidence), str(self.store),
                                   self.pin if pin is None else pin)

    def test_verified_snapshot_no_scan_or_write(self):
        with patch("security_evidence_reporter.assessment.create_assessment") as scan:
            level, message = self.verify()
        self.assertEqual(level, "good")
        self.assertIn("Recorded findings: 1", message)
        self.assertIn("freshness are not established", message)
        scan.assert_not_called()
        self.assertEqual(self.evidence.read_bytes(), self.signed)

    def test_unsigned_refused(self):
        self.evidence.write_bytes(self.payload)
        self.assertEqual(self.verify()[0], "problem")

    def test_tampered_payload_refused(self):
        data = json.loads(self.signed)
        data["payload"] = base64.b64encode(self.payload + b" ").decode()
        self.evidence.write_text(json.dumps(data))
        self.assertEqual(self.verify()[0], "problem")

    def test_unenrolled_key_refused(self):
        self.assertEqual(self.verify("0" * 64)[0], "problem")

    def test_invalid_fingerprint_refused(self):
        with patch("security_evidence_reporter.signed_evidence_panel.load_signed_document") as load:
            self.assertEqual(self.verify("../secret")[0], "problem")
        load.assert_not_called()

    def test_missing_dependency_explained(self):
        with patch("security_evidence_reporter.signed_evidence_panel.load_signed_document",
                   side_effect=ImportError):
            level, message = self.verify()
        self.assertEqual(level, "problem")
        self.assertIn("dependency unavailable", message)

    def test_symlink_refused(self):
        target = self.root / "original.json"
        self.evidence.rename(target)
        self.evidence.symlink_to(target)
        self.assertEqual(self.verify()[0], "problem")

    def test_signed_policy_unavailable_is_not_pass(self):
        level, message = verification_result(str(self.evidence), str(self.store), self.pin, str(self.policy))
        self.assertEqual(level, "unverified")
        self.assertIn("SIGNATURE", message.upper())
        self.assertIn("NOT_EVALUATED", message)
        self.assertIn("Not evaluated: 1", message)

    def test_bad_signature_never_evaluated(self):
        self.evidence.write_bytes(self.payload)
        with patch("security_evidence_reporter.signed_evidence_panel.evaluate_document_policy") as evaluate:
            level, message = verification_result(str(self.evidence), str(self.store), self.pin, str(self.policy))
        self.assertEqual(level, "problem")
        evaluate.assert_not_called()

    def test_invalid_policy_refused(self):
        self.policy.write_text("{invalid")
        level, message = verification_result(str(self.evidence), str(self.store), self.pin, str(self.policy))
        self.assertEqual(level, "problem")
        self.assertNotIn("OFFLINE POLICY OUTCOMES", message)

    def test_encrypted_collector_to_reviewer(self):
        password = b"disposable synthetic test phrase"
        identity = self.root / "identity"
        fingerprint = initialize_identity(identity, passphrase=password)
        public = self.root / "new-public.raw"
        export_public_key(identity, public, passphrase=password)
        store = self.root / "new-trust"
        enroll_public_key(store, public, fingerprint)
        output = self.root / "new-signed.json"
        assessment = {
            "schema_version": 1, "assessment_id": "synthetic-e2e",
            "created_at": "2026-11-24T00:00:00+00:00",
            "system": {"os": "Linux", "hostname": "synthetic"},
            "findings": [{"check_id": "linux.selinux.enforcement",
                          "status": "pass", "evidence": {"mode": "enforcing"}}],
        }
        with patch("security_evidence_reporter.assessment.create_assessment", return_value=assessment) as scan:
            collect_signed(identity, output, fingerprint, passphrase=password)
            level, message = verification_result(str(output), str(store), fingerprint, str(self.policy))
        scan.assert_called_once()
        self.assertEqual(level, "good")
        self.assertIn("linux.selinux.enforcement: PASS", message)

    def test_offscreen_widget_verifies_and_invalidates(self):
        script = """
import sys
import time
from PySide6.QtWidgets import QApplication
from security_evidence_reporter.signed_evidence_panel import SignedEvidencePanel
app = QApplication([])
from security_evidence_reporter.gui import ModernContextLineEdit
panel = SignedEvidencePanel(line_edit_factory=ModernContextLineEdit)
for edit in (panel.evidence, panel.store, panel.fingerprint):
    assert isinstance(edit, ModernContextLineEdit)
    assert edit.objectName() == "signedEvidenceInput"
    assert "#101f35" in edit.styleSheet()
    assert "border-radius: 9px" in edit.styleSheet()
    assert edit.accessibleName()
assert panel.verify_button.objectName() == "primaryButton"
assert not panel.verify_button.isEnabled()
panel.evidence.setText(sys.argv[1])
panel.store.setText(sys.argv[2])
panel.fingerprint.setText(sys.argv[3])
assert panel.verify_button.isEnabled()
panel.verify_button.click()
deadline = time.monotonic() + 5.0
while panel.busy and time.monotonic() < deadline:
    app.processEvents()
    time.sleep(0.01)
app.processEvents()
assert not panel.busy, "Background verification timed out"
assert panel.feedback.property("result") == "good", panel.feedback.text()
assert not panel.evaluate_button.isEnabled()
panel.policy.setText(sys.argv[4])
assert panel.evaluate_button.isEnabled()
panel.evaluate_button.click()
deadline = time.monotonic() + 5.0
while panel.busy and time.monotonic() < deadline:
    app.processEvents()
    time.sleep(0.01)
app.processEvents()
assert not panel.busy, "Background verification timed out"
assert panel.feedback.property("result") == "unverified", panel.feedback.text()
assert "NOT_EVALUATED" in panel.feedback.text()
panel.policy.clear()
assert panel.feedback.property("result") == "neutral"
assert not panel.evaluate_button.isEnabled()
panel.fingerprint.setText("bad")
assert panel.feedback.property("result") == "neutral"
assert not panel.verify_button.isEnabled()
"""
        env = dict(os.environ, QT_QPA_PLATFORM="offscreen")
        result = subprocess.run([sys.executable, "-c", script, str(self.evidence),
                                 str(self.store), self.pin, str(self.policy)], env=env,
                                capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("Signal source has been deleted", result.stderr)
        self.assertNotIn("Error calling Python override", result.stderr)


if __name__ == "__main__":
    unittest.main()
