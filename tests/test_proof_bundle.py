"""Proof-package regression tests; all evidence fixtures are disposable."""

import hashlib
import json
import tempfile
import unittest
import zipfile
from datetime import datetime, timezone
from pathlib import Path

from security_evidence_reporter.integrity import create_fingerprint
from security_evidence_reporter.proof_bundle import (
    create_proof_bundle,
    verify_proof_bundle,
)


def assessment(aid, date, status, hostname="fedora"):
    return {
        "schema_version": 1,
        "assessment_id": aid,
        "created_at": date,
        "system": {"os": "Linux", "hostname": hostname, "release": "demo", "architecture": "x86_64"},
        "findings": [{
            "check_id": "linux.test.firewall", "title": "Firewall check",
            "status": status, "summary": "Test evidence",
            "evidence": {"status": status}, "recommendation": "Verify manually",
        }],
    }


class ProofBundleTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        root = Path(self.folder.name)
        self.before = root / "assessment-before.json"
        self.after = root / "assessment-after.json"
        self.output = root / "proof.zip"
        self.before_data = assessment("before-1", "2026-11-05T10:00:00+00:00", "warning")
        self.after_data = assessment("after-1", "2026-11-05T11:00:00+00:00", "pass")
        self.write()

    def write(self):
        self.before.write_text(json.dumps(self.before_data, indent=2) + "\n", encoding="utf-8")
        self.after.write_text(json.dumps(self.after_data, indent=2) + "\n", encoding="utf-8")

    def create(self, both_fingerprints=True):
        create_fingerprint(self.before)
        if both_fingerprints:
            create_fingerprint(self.after)
        return create_proof_bundle(self.before, self.after, self.output)

    def rewrite_archive(self, changed_name=None, changed_bytes=None, add_extra=None):
        with zipfile.ZipFile(self.output) as z:
            files = {name: z.read(name) for name in z.namelist()}
        if changed_name:
            files[changed_name] = changed_bytes
        if add_extra:
            files[add_extra] = b"not expected"
        with zipfile.ZipFile(self.output, "w", compression=zipfile.ZIP_DEFLATED) as z:
            for name, data in files.items():
                z.writestr(name, data)

    def test_01_bundle_created(self):
        result = self.create()
        self.assertEqual(result, self.output)
        self.assertTrue(self.output.is_file())

    def test_02_preserves_json_bytes_exactly(self):
        self.create()
        with zipfile.ZipFile(self.output) as z:
            self.assertEqual(z.read("assessments/before.json"), self.before.read_bytes())
            self.assertEqual(z.read("assessments/after.json"), self.after.read_bytes())

    def test_03_includes_existing_sidecars(self):
        self.create()
        with zipfile.ZipFile(self.output) as z:
            self.assertIn("assessments/before.json.sha256", z.namelist())
            self.assertIn("assessments/after.json.sha256", z.namelist())

    def test_04_manifest_has_correct_file_hash(self):
        self.create()
        with zipfile.ZipFile(self.output) as z:
            manifest = json.loads(z.read("manifest.json"))
            raw = z.read("assessments/before.json")
            self.assertEqual(manifest["files"]["assessments/before.json"]["sha256"],
                             hashlib.sha256(raw).hexdigest())

    def test_05_comparison_data_tracks_improvement(self):
        self.create()
        with zipfile.ZipFile(self.output) as z:
            result = json.loads(z.read("comparison/comparison.json"))
            self.assertEqual(result["counts"]["improved"], 1)

    def test_06_bundle_verifies(self):
        self.create()
        self.assertEqual(verify_proof_bundle(self.output)["status"], "internally_consistent")

    def test_07_legacy_scan_permitted_but_marked_missing(self):
        self.create(both_fingerprints=False)
        result = verify_proof_bundle(self.output)
        self.assertEqual(result["fingerprints"], {"before": "match", "after": "missing"})

    def test_08_both_legacy_scans_allowed(self):
        create_proof_bundle(self.before, self.after, self.output)
        self.assertEqual(verify_proof_bundle(self.output)["fingerprints"],
                         {"before": "missing", "after": "missing"})

    def test_09_source_mismatch_is_rejected(self):
        create_fingerprint(self.before)
        self.before.write_bytes(self.before.read_bytes() + b" ")
        with self.assertRaisesRegex(ValueError, "Fingerprint mismatch"):
            create_proof_bundle(self.before, self.after, self.output)
        self.assertFalse(self.output.exists())

    def test_10_corrupted_source_fingerprint_rejected(self):
        (Path(str(self.before) + ".sha256")).write_text("garbage", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "Invalid SHA-256"):
            create_proof_bundle(self.before, self.after, self.output)

    def test_11_invalid_json_rejected(self):
        self.before.write_text("broken", encoding="utf-8")
        with self.assertRaises(ValueError):
            create_proof_bundle(self.before, self.after, self.output)

    def test_12_wrong_chronology_rejected(self):
        self.after_data["created_at"] = "2026-11-05T09:00:00+00:00"
        self.write()
        with self.assertRaises(ValueError):
            create_proof_bundle(self.before, self.after, self.output)

    def test_13_other_hostname_rejected(self):
        self.after_data["system"]["hostname"] = "other"
        self.write()
        with self.assertRaises(ValueError):
            create_proof_bundle(self.before, self.after, self.output)

    def test_14_same_assessment_id_rejected(self):
        self.after_data["assessment_id"] = self.before_data["assessment_id"]
        self.write()
        with self.assertRaises(ValueError):
            create_proof_bundle(self.before, self.after, self.output)

    def test_15_same_path_rejected(self):
        with self.assertRaises(ValueError):
            create_proof_bundle(self.before, self.before, self.output)

    def test_16_existing_output_not_overwritten(self):
        self.create()
        data = self.output.read_bytes()
        with self.assertRaises(FileExistsError):
            create_proof_bundle(self.before, self.after, self.output)
        self.assertEqual(self.output.read_bytes(), data)

    def test_17_pdf_header_in_archive(self):
        self.create()
        with zipfile.ZipFile(self.output) as z:
            self.assertTrue(z.read("reports/comparison.pdf").startswith(b"%PDF-"))

    def test_18_corrupted_zip_rejected(self):
        self.output.write_bytes(b"Not ZIP")
        with self.assertRaises(ValueError):
            verify_proof_bundle(self.output)

    def test_19_tampered_json_in_zip_rejected(self):
        self.create()
        with zipfile.ZipFile(self.output) as z:
            original = z.read("assessments/after.json")
        self.rewrite_archive("assessments/after.json", original + b" ")
        with self.assertRaisesRegex(ValueError, "(size|SHA-256) mismatch"):
            verify_proof_bundle(self.output)

    def test_20_changed_summary_in_zip_rejected(self):
        self.create()
        self.rewrite_archive("comparison/comparison.json", b"{}")
        with self.assertRaises(ValueError):
            verify_proof_bundle(self.output)

    def test_21_extra_file_in_zip_rejected(self):
        self.create()
        self.rewrite_archive(add_extra="../unsafe.txt")
        with self.assertRaises(ValueError):
            verify_proof_bundle(self.output)

    def test_22_missing_manifest_rejected(self):
        self.output.write_bytes(b"")
        with zipfile.ZipFile(self.output, "w") as z:
            z.writestr("assessments/before.json", b"{}")
        with self.assertRaises(ValueError):
            verify_proof_bundle(self.output)

    def test_23_fingerprint_status_in_manifest(self):
        self.create()
        with zipfile.ZipFile(self.output) as z:
            manifest = json.loads(z.read("manifest.json"))
            self.assertEqual(manifest["source_fingerprints"]["before"], "match")

    def test_24_no_existing_sources_changed(self):
        original = (self.before.read_bytes(), self.after.read_bytes())
        self.create()
        self.assertEqual((self.before.read_bytes(), self.after.read_bytes()), original)

    def test_25_requires_zip_extension(self):
        with self.assertRaises(ValueError):
            create_proof_bundle(self.before, self.after, self.output.with_suffix(".pdf"))


if __name__ == "__main__":
    unittest.main()
