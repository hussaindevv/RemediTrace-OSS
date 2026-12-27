"""Local trust enrollment tests; all keys are disposable and synthetic."""
import contextlib
import io
import os
import stat
import tempfile
import unittest
from pathlib import Path

from security_evidence_reporter.collector_signing import generate_signing_key, key_fingerprint
from security_evidence_reporter.collector_trust import enroll_public_key, load_trusted_key, main


class CollectorTrustTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.store = self.root / "trust"
        self.public = generate_signing_key().public_key()
        self.raw = self.public.public_bytes_raw()
        self.fingerprint = key_fingerprint(self.public)
        self.source = self.root / "public.raw"
        self.source.write_bytes(self.raw)

    def enroll(self):
        return enroll_public_key(self.store, self.source, self.fingerprint)

    def test_round_trip(self):
        self.assertEqual(self.enroll(), self.fingerprint)
        self.assertEqual(load_trusted_key(self.store, self.fingerprint).public_bytes_raw(), self.raw)

    def test_permissions(self):
        self.enroll()
        self.assertEqual(stat.S_IMODE(self.store.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE((self.store / (self.fingerprint + ".pub")).stat().st_mode), 0o600)

    def test_wrong_pin_no_store_created(self):
        with self.assertRaises(ValueError):
            enroll_public_key(self.store, self.source, "0" * 64)
        self.assertFalse(self.store.exists())

    def test_invalid_pin(self):
        with self.assertRaises(ValueError):
            enroll_public_key(self.store, self.source, "../public.raw")
        self.assertFalse(self.store.exists())

    def test_wrong_length(self):
        self.source.write_bytes(self.raw + b"x")
        with self.assertRaises(ValueError):
            self.enroll()
        self.assertFalse(self.store.exists())

    def test_duplicate_never_overwritten(self):
        self.enroll()
        with self.assertRaises(FileExistsError):
            self.enroll()
        self.assertEqual(list(self.store.iterdir()), [self.store / (self.fingerprint + ".pub")])

    def test_unenrolled_key_refused(self):
        self.store.mkdir(mode=0o700)
        with self.assertRaises(FileNotFoundError):
            load_trusted_key(self.store, self.fingerprint)

    def test_tampered_key_refused(self):
        self.enroll()
        (self.store / (self.fingerprint + ".pub")).write_bytes(generate_signing_key().public_key().public_bytes_raw())
        with self.assertRaises(ValueError):
            load_trusted_key(self.store, self.fingerprint)

    def test_unsafe_store_refused(self):
        self.store.mkdir(mode=0o700)
        self.store.chmod(0o755)
        with self.assertRaises(ValueError):
            self.enroll()

    def test_symlink_store_refused(self):
        target = self.root / "other"
        target.mkdir(mode=0o700)
        self.store.symlink_to(target, target_is_directory=True)
        with self.assertRaises(OSError):
            self.enroll()
        self.assertEqual(list(target.iterdir()), [])

    def test_symlink_key_source_refused(self):
        link = self.root / "link"
        link.symlink_to(self.source)
        with self.assertRaises(OSError):
            enroll_public_key(self.store, link, self.fingerprint)

    def test_symlink_enrolled_key_refused(self):
        self.enroll()
        keyfile = self.store / (self.fingerprint + ".pub")
        keyfile.unlink()
        keyfile.symlink_to(self.source)
        with self.assertRaises(OSError):
            load_trusted_key(self.store, self.fingerprint)

    def test_unsafe_key_permissions_refused(self):
        self.enroll()
        (self.store / (self.fingerprint + ".pub")).chmod(0o644)
        with self.assertRaises(ValueError):
            load_trusted_key(self.store, self.fingerprint)

    def test_cli_enroll_and_inspect(self):
        common = ["--store", str(self.store), "--fingerprint", self.fingerprint]
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            self.assertEqual(main(["enroll", *common, "--public-key", str(self.source)]), 0)
            self.assertEqual(main(["inspect", *common]), 0)
        self.assertIn("PUBLIC KEY ENROLLED", stdout.getvalue())
        self.assertIn("ENROLLED PUBLIC KEY VALID", stdout.getvalue())


if __name__ == "__main__":
    unittest.main()
