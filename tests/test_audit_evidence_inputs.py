"""Audit 01 regression tests for unsafe evidence inputs."""
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from security_evidence_reporter.integrity import fingerprint_path, verify_fingerprint
from security_evidence_reporter.validation import validate_assessment
from security_evidence_reporter.verified_loader import load_verified
from security_evidence_reporter.verification import inspect_assessment, export_verification_record


class AuditEvidenceInputs(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "assessment.json"
        self.sample = {
            "schema_version": 1,
            "assessment_id": "audit-demo",
            "created_at": "2026-11-24T00:00:00+00:00",
            "system": {"os": "Linux", "hostname": "synthetic"},
            "findings": [{"check_id": "demo", "status": "unknown", "evidence": {}}],
        }
        self.path.write_text(json.dumps(self.sample), encoding="utf-8")

    def test_duplicate_fields(self):
        self.path.write_text(json.dumps(self.sample).replace('"schema_version": 1', '"schema_version": 2, "schema_version": 1'))
        with self.assertRaises(ValueError):
            load_verified(self.path)
        self.assertEqual(inspect_assessment(self.path).schema_status, "invalid")

    def test_nonfinite_constants(self):
        for value in ("NaN", "Infinity", "-Infinity", "1e999"):
            with self.subTest(value=value):
                self.path.write_text(json.dumps(self.sample)[:-1] + ', "extra": ' + value + '}')
                with self.assertRaises(ValueError):
                    load_verified(self.path)

    def test_nonstring_status(self):
        self.sample["findings"][0]["status"] = []
        with self.assertRaises(ValueError):
            validate_assessment(self.sample)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "requires FIFO support")
    def test_fifo_assessment_refused_without_blocking(self):
        self.path.unlink()
        os.mkfifo(self.path)
        self.check_fifo()

    @unittest.skipUnless(hasattr(os, "mkfifo"), "requires FIFO support")
    def test_fifo_sidecar_refused_without_blocking(self):
        os.mkfifo(fingerprint_path(self.path))
        self.check_fifo()

    def check_fifo(self):
        script = """
import sys
from pathlib import Path
from security_evidence_reporter.verified_loader import load_verified
from security_evidence_reporter.verification import inspect_assessment
p = Path(sys.argv[1])
try:
    load_verified(p)
except ValueError:
    pass
else:
    raise AssertionError("Unsafe evidence accepted")
assert inspect_assessment(p).has_problem
"""
        subprocess.run([sys.executable, "-c", script, str(self.path)], check=True, timeout=10)

    def test_symlink_sidecar_not_treated_as_missing(self):
        fingerprint_path(self.path).symlink_to(self.path.parent / "missing")
        self.assertEqual(verify_fingerprint(self.path).status, "unreadable")

    def test_verification_export_private(self):
        old = os.umask(0)
        try:
            output = export_verification_record(self.path, self.path.parent / "reports")
        finally:
            os.umask(old)
        self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o600)
