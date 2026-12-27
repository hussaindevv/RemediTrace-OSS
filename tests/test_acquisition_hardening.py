"""Regression coverage for the first acquisition hardening candidate."""
import copy
import json
import os
import stat
import sys
import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from security_evidence_reporter.report import generate_pdf
from security_evidence_reporter.comparison_report import generate_comparison_pdf
from security_evidence_reporter.validation import validate_assessment, decode_strict_json
from security_evidence_reporter.proof_bundle import create_proof_bundle, verify_proof_bundle
from security_evidence_reporter.verification import inspect_assessment
from security_evidence_reporter.integrity import read_regular_bytes, main as integrity_main
from security_evidence_reporter.verified_loader import load_verified


class AcquisitionHardeningTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.before = json.loads(Path("examples/before.json").read_text())
        self.after = json.loads(Path("examples/after.json").read_text())

    def test_existing_pdf_not_replaced(self):
        output = self.root / "existing.pdf"
        output.write_bytes(b"original")
        for render in (lambda: generate_pdf(self.before, output),
                       lambda: generate_comparison_pdf(self.before, self.after, output)):
            with self.assertRaises(FileExistsError):
                render()
            self.assertEqual(output.read_bytes(), b"original")

    def test_assessment_path_not_replaced(self):
        source = self.root / "assessment.json"
        source.write_text(json.dumps(self.before))
        original = source.read_bytes()
        with self.assertRaises(ValueError):
            generate_pdf(self.before, source)
        self.assertEqual(source.read_bytes(), original)

    def test_pdf_symlink_and_hardlink_refused(self):
        source = self.root / "original.json"
        source.write_bytes(b"original")
        for kind in ("symlink", "hardlink"):
            alias = self.root / f"{kind}.pdf"
            if kind == "symlink":
                alias.symlink_to(source)
            else:
                os.link(source, alias)
            with self.assertRaises(FileExistsError):
                generate_pdf(self.before, alias)
        self.assertEqual(source.read_bytes(), b"original")

    def test_pdf_private_mode(self):
        output = self.root / "new.pdf"
        generate_pdf(self.before, output)
        self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o600)

    def test_pdf_publication_failure_cleanup(self):
        output = self.root / "new.pdf"
        with patch("security_evidence_reporter.private_output.os.link", side_effect=OSError("test")):
            with self.assertRaises(OSError):
                generate_pdf(self.before, output)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_optional_fields_remain_optional_but_must_be_text(self):
        sample = copy.deepcopy(self.before)
        sample["findings"][0].pop("title", None)
        sample["findings"][0].pop("summary", None)
        validate_assessment(sample)
        sample["findings"][0]["title"] = []
        with self.assertRaises(ValueError):
            validate_assessment(sample)

    def test_unrepresentable_utc_timestamp_refused(self):
        for stamp in ("0001-01-01T00:00:00+01:00", "9999-12-31T23:59:59-01:00"):
            sample = dict(self.before, created_at=stamp)
            with self.assertRaises(ValueError):
                validate_assessment(sample)

    def test_strict_json_rejects_duplicates_and_nonfinite(self):
        for raw in (b'{"a":1,"a":2}', b'{"a":NaN}', b'{"a":1e999}'):
            with self.assertRaises(ValueError):
                decode_strict_json(raw)

    def test_zip_fifo_refused_without_blocking(self):
        path = self.root / "input.zip"
        os.mkfifo(path)
        with self.assertRaises(ValueError):
            verify_proof_bundle(path)

    def test_bundle_writer_refuses_oversized_manifest_before_publish(self):
        before = self.root / "before.json"
        after = self.root / "after.json"
        output = self.root / "proof.zip"
        before.write_text(json.dumps(self.before))
        after.write_text(json.dumps(self.after))
        with patch("security_evidence_reporter.proof_bundle.MAX_MANIFEST", 10):
            with self.assertRaises(ValueError):
                create_proof_bundle(before, after, output)
        self.assertFalse(output.exists())

    def test_failed_diagnostic_export_does_not_disclose_parent_path(self):
        source = self.root / "missing.json"
        exported = inspect_assessment(source).to_export_dict()
        self.assertNotIn(str(self.root), json.dumps(exported))

    def test_proof_export_refuses_changed_snapshot_even_if_json_equivalent(self):
        before = self.root / "before.json"
        after = self.root / "after.json"
        output = self.root / "proof.zip"
        before.write_text(json.dumps(self.before))
        after.write_text(json.dumps(self.after))
        expected = tuple((s.raw_bytes, s.sidecar_bytes)
                         for s in (load_verified(before), load_verified(after)))
        before.write_bytes(before.read_bytes() + b"\n")
        with self.assertRaisesRegex(ValueError, "changed"):
            create_proof_bundle(before, after, output, expected_snapshots=expected)
        self.assertFalse(output.exists())

    def test_diagnostic_reads_assessment_once(self):
        source = self.root / "assessment.json"
        raw = json.dumps(self.before).encode()
        source.write_bytes(raw)
        with patch("security_evidence_reporter.verification.read_regular_bytes",
                   wraps=read_regular_bytes) as reader:
            record = inspect_assessment(source)
        self.assertEqual(reader.call_count, 1)
        self.assertEqual(record.current_sha256, hashlib.sha256(raw).hexdigest())
        self.assertEqual(record.schema_status, "valid")

    def test_strict_integrity_rejects_missing_fingerprint(self):
        source = self.root / "assessment.json"
        source.write_text(json.dumps(self.before))
        with patch.object(sys, "argv", ["integrity", "verify", str(source), "--strict"]):
            with self.assertRaises(SystemExit) as exc:
                integrity_main()
        self.assertEqual(exc.exception.code, 1)


if __name__ == "__main__":
    unittest.main()
