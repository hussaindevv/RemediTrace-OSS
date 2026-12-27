"""Type-sensitive proof summary verification."""
import hashlib
import json
import tempfile
import unittest
import zipfile
from pathlib import Path

from security_evidence_reporter.proof_bundle import (
    create_proof_bundle,
    verify_proof_bundle,
)


class ProofSummaryTypeTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.before = self.root / "before.json"
        self.after = self.root / "after.json"
        self.bundle = self.root / "proof.zip"

        for name, path in (
            ("before.json", self.before),
            ("after.json", self.after),
        ):
            source = json.loads(
                (Path("examples") / name).read_text()
            )
            source["findings"][0]["evidence"]["typed_test"] = {
                "boolean": True,
                "integer": 1,
            }
            path.write_text(json.dumps(source), encoding="utf-8")

        create_proof_bundle(
            self.before, self.after, self.bundle
        )

    def rewrite(self, mutate):
        with zipfile.ZipFile(self.bundle) as archive:
            files = {
                name: archive.read(name)
                for name in archive.namelist()
            }

        name = "comparison/comparison.json"
        summary = json.loads(files[name])
        mutate(summary)
        data = json.dumps(summary).encode("utf-8")
        files[name] = data

        manifest = json.loads(files["manifest.json"])
        manifest["files"][name] = {
            "sha256": hashlib.sha256(data).hexdigest(),
            "size_bytes": len(data),
        }
        files["manifest.json"] = json.dumps(manifest).encode()

        with zipfile.ZipFile(self.bundle, "w") as archive:
            for name, data in files.items():
                archive.writestr(name, data)

    def assert_refused(self):
        with self.assertRaisesRegex(
            ValueError, "Stored comparison"
        ):
            verify_proof_bundle(self.bundle)

    def test_original_bundle_verifies(self):
        self.assertEqual(
            verify_proof_bundle(self.bundle)["status"],
            "internally_consistent",
        )

    def test_boolean_substitution_refused(self):
        self.rewrite(lambda summary:
            summary["changes"][0]["before_evidence"]
            ["typed_test"].update(boolean=1))
        self.assert_refused()

    def test_float_substitution_refused(self):
        self.rewrite(lambda summary:
            summary["changes"][0]["before_evidence"]
            ["typed_test"].update(integer=1.0))
        self.assert_refused()

    def test_boolean_count_refused(self):
        self.rewrite(lambda summary:
            summary["counts"].update(improved=True))
        self.assert_refused()

    def test_json_formatting_change_allowed(self):
        self.rewrite(lambda summary: None)
        self.assertEqual(
            verify_proof_bundle(self.bundle)["status"],
            "internally_consistent",
        )


if __name__ == "__main__":
    unittest.main()
