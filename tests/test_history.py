"""Tests for saved-assessment history browsing."""

import json
import tempfile
import unittest
from pathlib import Path

from security_evidence_reporter.history import (
    list_saved_assessments,
    load_saved_assessment,
)


EXAMPLE = Path(__file__).resolve().parents[1] / "examples" / "before.json"


class TestAssessmentHistory(unittest.TestCase):
    def setUp(self):
        self.sample = json.loads(EXAMPLE.read_text(encoding="utf-8"))

    def test_load_valid_assessment(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "assessment-demo.json"
            path.write_text(json.dumps(self.sample), encoding="utf-8")
            result = load_saved_assessment(path)
            self.assertEqual(result["assessment_id"], self.sample["assessment_id"])

    def test_history_list_and_summary(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "assessment-20261105-demo.json"
            path.write_text(json.dumps(self.sample), encoding="utf-8")
            entries, skipped = list_saved_assessments(Path(directory))
            self.assertEqual(skipped, 0)
            self.assertEqual(len(entries), 1)
            self.assertEqual(entries[0].path, path)
            self.assertEqual(entries[0].checks, len(self.sample["findings"]))

    def test_invalid_json_is_skipped(self):
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / "assessment-corrupt.json").write_text("{not json")
            entries, skipped = list_saved_assessments(Path(directory))
            self.assertEqual(entries, [])
            self.assertEqual(skipped, 1)

    def test_invalid_assessment_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            invalid = dict(self.sample)
            invalid["schema_version"] = 999
            path = Path(directory) / "assessment-invalid.json"
            path.write_text(json.dumps(invalid), encoding="utf-8")
            with self.assertRaises(ValueError):
                load_saved_assessment(path)

    def test_newest_filename_appears_first(self):
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            for suffix in ("20261103-first", "20261105-second"):
                (folder / f"assessment-{suffix}.json").write_text(
                    json.dumps(self.sample), encoding="utf-8"
                )
            entries, skipped = list_saved_assessments(folder)
            self.assertEqual(skipped, 0)
            self.assertEqual(len(entries), 2)
            self.assertIn("20261105", entries[0].path.name)

    def test_history_limit(self):
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            for index in range(3):
                (folder / f"assessment-20261105-{index}.json").write_text(
                    json.dumps(self.sample), encoding="utf-8"
                )
            entries, skipped = list_saved_assessments(folder, limit=2)
            self.assertEqual(len(entries), 2)
            self.assertEqual(skipped, 0)

    def test_missing_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            entries, skipped = list_saved_assessments(Path(directory) / "missing")
            self.assertEqual(entries, [])
            self.assertEqual(skipped, 0)


if __name__ == "__main__":
    unittest.main()
