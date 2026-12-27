"""Session 19: adversarial and failure-safety tests for portable proof ZIPs.

All files are temporary. Tests do not alter real security assessments.
"""
import hashlib
import json
import os
import stat
import tempfile
import unittest
import warnings
import zipfile
from pathlib import Path
from unittest.mock import patch

from security_evidence_reporter.integrity import create_fingerprint, fingerprint_path
from security_evidence_reporter.proof_bundle import (
    create_proof_bundle,
    verify_proof_bundle,
)


def fake_assessment(aid, created_at, status):
    return {
        "schema_version": 1,
        "assessment_id": aid,
        "created_at": created_at,
        "system": {"os": "Linux", "hostname": "demo-only", "release": "demo", "architecture": "x86_64"},
        "findings": [{
            "check_id": "test.local.condition", "title": "Test condition",
            "status": status, "summary": "Synthetic test data",
            "evidence": {"state": status}, "recommendation": "Review manually",
        }],
    }


class ProofBundleHardeningTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="ser-session19-")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.before = self.root / "before.json"
        self.after = self.root / "after.json"
        self.bundle = self.root / "proof.zip"
        self.before.write_text(json.dumps(fake_assessment(
            "before", "2026-11-05T08:00:00+00:00", "warning"
        )), encoding="utf-8")
        self.after.write_text(json.dumps(fake_assessment(
            "after", "2026-11-05T09:00:00+00:00", "pass"
        )), encoding="utf-8")

    def make_bundle(self, fingerprints=False):
        if fingerprints:
            create_fingerprint(self.before)
            create_fingerprint(self.after)
        return create_proof_bundle(self.before, self.after, self.bundle)

    def contents(self):
        with zipfile.ZipFile(self.bundle) as archive:
            return {name: archive.read(name) for name in archive.namelist()}

    def rewrite(self, payloads, *, special=None, compression=zipfile.ZIP_DEFLATED):
        with zipfile.ZipFile(self.bundle, "w", compression=compression) as archive:
            for name, data in payloads.items():
                info = zipfile.ZipInfo(name)
                info.compress_type = compression
                if name == special:
                    info.create_system = 3
                    info.external_attr = (stat.S_IFLNK | 0o777) << 16
                archive.writestr(info, data)

    def test_01_normal_package_still_verifies(self):
        self.make_bundle(fingerprints=True)
        self.assertEqual(verify_proof_bundle(self.bundle)["status"], "internally_consistent")

    def test_02_legacy_package_without_sidecars_still_verifies(self):
        self.make_bundle()
        result = verify_proof_bundle(self.bundle)
        self.assertEqual(result["fingerprints"], {"before": "missing", "after": "missing"})

    def test_03_source_json_symlink_rejected(self):
        link = self.root / "link.json"
        link.symlink_to(self.before)
        with self.assertRaisesRegex(ValueError, "Symlink"):
            create_proof_bundle(link, self.after, self.bundle)
        self.assertFalse(self.bundle.exists())

    def test_04_source_sidecar_symlink_rejected(self):
        digest = self.root / "digest.txt"
        digest.write_text(hashlib.sha256(self.before.read_bytes()).hexdigest() + "\n")
        fingerprint_path(self.before).symlink_to(digest)
        with self.assertRaisesRegex(ValueError, "Symlink"):
            create_proof_bundle(self.before, self.after, self.bundle)
        self.assertFalse(self.bundle.exists())

    def test_05_zip_input_symlink_rejected(self):
        self.make_bundle()
        link = self.root / "linked.zip"
        link.symlink_to(self.bundle)
        with self.assertRaisesRegex(ValueError, "Symlink"):
            verify_proof_bundle(link)

    def test_06_zip_member_symlink_rejected(self):
        self.make_bundle()
        files = self.contents()
        self.rewrite(files, special="README.txt")
        with self.assertRaisesRegex(ValueError, "special file"):
            verify_proof_bundle(self.bundle)

    def test_07_directory_member_rejected(self):
        self.make_bundle()
        files = self.contents()
        files["directory/"] = b""
        self.rewrite(files)
        with self.assertRaises(ValueError):
            verify_proof_bundle(self.bundle)

    def test_08_nonstandard_compression_rejected(self):
        self.make_bundle()
        self.rewrite(self.contents(), compression=zipfile.ZIP_BZIP2)
        with self.assertRaisesRegex(ValueError, "Unsupported ZIP compression"):
            verify_proof_bundle(self.bundle)

    def test_09_duplicate_member_names_rejected(self):
        self.make_bundle()
        payloads = self.contents()
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            with zipfile.ZipFile(self.bundle, "w") as archive:
                for name, data in payloads.items():
                    archive.writestr(name, data)
                archive.writestr("README.txt", b"duplicate")
        with self.assertRaisesRegex(ValueError, "Duplicate filenames"):
            verify_proof_bundle(self.bundle)

    def test_10_extra_path_traversal_member_rejected(self):
        self.make_bundle()
        files = self.contents()
        files["../../escape.txt"] = b"nothing"
        self.rewrite(files)
        with self.assertRaises(ValueError):
            verify_proof_bundle(self.bundle)
        self.assertFalse((self.root.parent / "escape.txt").exists())

    def test_11_enormous_manifest_rejected_before_json_parse(self):
        self.make_bundle()
        files = self.contents()
        files["manifest.json"] = files["manifest.json"] + b" " * 140_000
        self.rewrite(files)
        with self.assertRaisesRegex(ValueError, "size"):
            verify_proof_bundle(self.bundle)

    def test_12_oversized_fingerprint_rejected(self):
        self.make_bundle(fingerprints=True)
        files = self.contents()
        files["assessments/before.json.sha256"] += b"X" * 130
        self.rewrite(files)
        with self.assertRaisesRegex(ValueError, "size"):
            verify_proof_bundle(self.bundle)

    def test_13_total_expansion_limit_rejected(self):
        self.make_bundle()
        import security_evidence_reporter.proof_bundle as module
        with patch.object(module, "MAX_PACKAGE_TOTAL", 50):
            with self.assertRaisesRegex(ValueError, "expands beyond size"):
                verify_proof_bundle(self.bundle)

    def test_14_zip_byte_limit_rejected(self):
        self.make_bundle()
        import security_evidence_reporter.proof_bundle as module
        with patch.object(module, "MAX_ZIP_BYTES", 100):
            with self.assertRaisesRegex(ValueError, "ZIP exceeds size limit"):
                verify_proof_bundle(self.bundle)

    def test_15_pdf_without_eof_rejected_even_with_recomputed_manifest(self):
        self.make_bundle()
        files = self.contents()
        # Deliberately forge a *self-consistent* manifest after removing EOF.
        pdf = files["reports/comparison.pdf"]
        files["reports/comparison.pdf"] = pdf[:pdf.rfind(b"%%EOF")]
        manifest = json.loads(files["manifest.json"])
        new_pdf = files["reports/comparison.pdf"]
        manifest["files"]["reports/comparison.pdf"] = {
            "size_bytes": len(new_pdf), "sha256": hashlib.sha256(new_pdf).hexdigest()
        }
        files["manifest.json"] = (json.dumps(manifest) + "\n").encode()
        self.rewrite(files)
        with self.assertRaisesRegex(ValueError, "PDF"):
            verify_proof_bundle(self.bundle)

    def test_16_os_link_failure_leaves_no_output_or_temp_file(self):
        with patch("security_evidence_reporter.proof_bundle.os.link", side_effect=OSError("simulated disk error")):
            with self.assertRaises(OSError):
                self.make_bundle()
        self.assertFalse(self.bundle.exists())
        self.assertEqual(list(self.root.glob(".ser-proof-*.tmp")), [])

    def test_17_fsync_failure_leaves_no_output_or_temp_file(self):
        with patch("security_evidence_reporter.proof_bundle.os.fsync", side_effect=OSError("simulated write error")):
            with self.assertRaises(OSError):
                self.make_bundle()
        self.assertFalse(self.bundle.exists())
        self.assertEqual(list(self.root.glob(".ser-proof-*.tmp")), [])

    def test_18_existing_output_never_replaced(self):
        self.bundle.write_bytes(b"Original sentinel")
        with self.assertRaises(FileExistsError):
            self.make_bundle()
        self.assertEqual(self.bundle.read_bytes(), b"Original sentinel")
        self.assertEqual(list(self.root.glob(".ser-proof-*.tmp")), [])

    def test_19_verification_does_not_extract_or_write_files(self):
        self.make_bundle()
        original = self.bundle.read_bytes()
        with patch.object(zipfile.ZipFile, "extract", side_effect=AssertionError("extract called")):
            with patch.object(zipfile.ZipFile, "extractall", side_effect=AssertionError("extractall called")):
                verify_proof_bundle(self.bundle)
        self.assertEqual(self.bundle.read_bytes(), original)
        self.assertEqual(sorted(p.name for p in self.root.iterdir()),
                         sorted(["before.json", "after.json", "proof.zip"]))

    def test_20_sources_and_sidecars_unchanged_after_export(self):
        create_fingerprint(self.before)
        create_fingerprint(self.after)
        paths = [self.before, self.after, fingerprint_path(self.before), fingerprint_path(self.after)]
        original = [p.read_bytes() for p in paths]
        create_proof_bundle(self.before, self.after, self.bundle)
        self.assertEqual([p.read_bytes() for p in paths], original)


if __name__ == "__main__":
    unittest.main()
