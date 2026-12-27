"""Persistent collector identity tests using disposable local keys."""
import os
import stat
import unittest
import contextlib
import io
import getpass
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from security_evidence_reporter import collector_identity as identity
from security_evidence_reporter.collector_signing import verify_evidence, generate_signing_key
from security_evidence_reporter.collector_envelope import decode_envelope
from security_evidence_reporter.collector_trust import enroll_public_key, load_trusted_key


class CollectorIdentityTests(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.directory = self.root / "identity"
        self.password = b"synthetic test passphrase only"
        self.pin = identity.initialize_identity(self.directory, passphrase=self.password)
        self.key = self.directory / identity.KEY_NAME
        self.output = self.root / "signed.json"
        self.sample = {
            "schema_version": 1, "assessment_id": "synthetic",
            "created_at": "2026-11-24T00:00:00+00:00",
            "system": {"hostname": "synthetic", "os": "Linux"},
            "findings": [],
        }

    def test_persistent_fingerprint(self):
        self.assertEqual(identity.identity_fingerprint(self.directory, passphrase=self.password), self.pin)

    def test_permissions(self):
        self.assertEqual(stat.S_IMODE(self.directory.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(self.key.stat().st_mode), 0o600)

    def test_no_replacement(self):
        original = self.key.read_bytes()
        with self.assertRaises(FileExistsError):
            identity.initialize_identity(self.directory, passphrase=self.password)
        self.assertEqual(self.key.read_bytes(), original)

    def test_unsafe_directory(self):
        self.directory.chmod(0o755)
        with self.assertRaises(ValueError):
            identity.load_identity(self.directory, passphrase=self.password)

    def test_unsafe_key(self):
        self.key.chmod(0o644)
        with self.assertRaises(ValueError):
            identity.load_identity(self.directory, passphrase=self.password)

    def test_symlink_key(self):
        self.key.rename(self.root / "original")
        self.key.symlink_to(self.root / "original")
        with self.assertRaises(OSError):
            identity.load_identity(self.directory, passphrase=self.password)

    def test_symlink_directory(self):
        link = self.root / "link"
        link.symlink_to(self.directory, target_is_directory=True)
        with self.assertRaises(OSError):
            identity.load_identity(link, passphrase=self.password)

    def test_hardlinked_key(self):
        os.link(self.key, self.root / "duplicate")
        with self.assertRaises(ValueError):
            identity.load_identity(self.directory, passphrase=self.password)

    def test_wrong_key_length(self):
        self.key.write_bytes(b"bad")
        with self.assertRaises(ValueError):
            identity.load_identity(self.directory, passphrase=self.password)

    def test_git_path_refused(self):
        project = self.root / "project"
        project.mkdir()
        (project / ".git").mkdir()
        with self.assertRaises(ValueError):
            identity.initialize_identity(project / "identity", passphrase=self.password)

    def test_export_and_enroll(self):
        public = self.root / "public.raw"
        self.assertEqual(identity.export_public_key(self.directory, public, passphrase=self.password), self.pin)
        enroll_public_key(self.root / "trust", public, self.pin)
        self.assertEqual(load_trusted_key(self.root / "trust", self.pin).public_bytes_raw(), public.read_bytes())

    def test_export_existing_refused(self):
        self.output.write_bytes(b"original")
        with self.assertRaises(FileExistsError):
            identity.export_public_key(self.directory, self.output, passphrase=self.password)
        self.assertEqual(self.output.read_bytes(), b"original")

    def test_collect_once_and_verify(self):
        with patch("security_evidence_reporter.assessment.create_assessment", return_value=self.sample) as scan:
            self.assertEqual(identity.collect_signed(self.directory, self.output, self.pin, passphrase=self.password), (self.pin, 0))
        scan.assert_called_once()
        public = identity.load_identity(self.directory, passphrase=self.password).public_key()
        self.assertEqual(decode_envelope(verify_evidence(self.output.read_bytes(), public))["assessment"], self.sample)
        self.assertEqual(stat.S_IMODE(self.output.stat().st_mode), 0o600)

    def test_wrong_pin_no_scan(self):
        with patch("security_evidence_reporter.assessment.create_assessment") as scan:
            with self.assertRaises(ValueError):
                identity.collect_signed(self.directory, self.output, "0" * 64, passphrase=self.password)
        scan.assert_not_called()
        self.assertFalse(self.output.exists())

    def test_existing_output_no_scan(self):
        self.output.write_bytes(b"original")
        with patch("security_evidence_reporter.assessment.create_assessment") as scan:
            with self.assertRaises(FileExistsError):
                identity.collect_signed(self.directory, self.output, self.pin, passphrase=self.password)
        scan.assert_not_called()
        self.assertEqual(self.output.read_bytes(), b"original")


    def test_encrypted_pkcs8_not_plaintext(self):
        content = self.key.read_bytes()
        self.assertTrue(content.startswith(identity.ENCRYPTED_HEADER))
        raw = identity.load_identity(self.directory, passphrase=self.password).private_bytes_raw()
        self.assertNotIn(raw, content)
        self.assertNotIn(b"-----BEGIN PRIVATE KEY-----", content)

    def test_wrong_passphrase_no_scan(self):
        with patch("security_evidence_reporter.assessment.create_assessment") as scan:
            with self.assertRaises(ValueError):
                identity.collect_signed(self.directory, self.output, self.pin,
                                        passphrase=b"incorrect test passphrase")
        scan.assert_not_called()
        self.assertFalse(self.output.exists())

    def test_legacy_raw_key_refused_and_preserved(self):
        raw = generate_signing_key().private_bytes_raw()
        self.key.write_bytes(raw)
        with self.assertRaises(ValueError):
            identity.load_identity(self.directory, passphrase=self.password)
        with self.assertRaises(FileExistsError):
            identity.initialize_identity(self.directory, passphrase=self.password)
        self.assertEqual(self.key.read_bytes(), raw)

    def test_short_passphrase_no_directory(self):
        other = self.root / "other"
        with self.assertRaises(ValueError):
            identity.initialize_identity(other, passphrase=b"short")
        self.assertFalse(other.exists())

    def test_mismatched_confirmation(self):
        with patch.object(identity.sys.stdin, "isatty", return_value=True), patch.object(
            identity.getpass, "getpass", side_effect=["synthetic passphrase", "different passphrase"]
        ):
            with self.assertRaises(ValueError):
                identity._prompt_passphrase(confirm=True)

    def test_noninteractive_prompt_refused(self):
        with patch.object(identity.sys.stdin, "isatty", return_value=False), patch.object(
            identity.getpass, "getpass"
        ) as prompt:
            with self.assertRaises(ValueError):
                identity._prompt_passphrase()
        prompt.assert_not_called()

    def test_echo_fallback_refused(self):
        import warnings
        def fallback(*args, **kwargs):
            warnings.warn("no hidden input", getpass.GetPassWarning)
            return "should not be read"
        with patch.object(identity.sys.stdin, "isatty", return_value=True), patch.object(
            identity.getpass, "getpass", side_effect=fallback
        ):
            with self.assertRaises(getpass.GetPassWarning):
                identity._prompt_passphrase()

    def test_cli_fingerprint_no_secret_output(self):
        with patch.object(identity, "_prompt_passphrase", return_value=self.password):
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                code = identity.main(["fingerprint", "--identity", str(self.directory)])
        self.assertEqual(code, 0)
        self.assertIn(self.pin, output.getvalue())
        self.assertNotIn(self.password.decode(), output.getvalue())


if __name__ == "__main__":
    unittest.main()
