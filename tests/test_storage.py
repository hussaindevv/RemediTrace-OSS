"""Check that assessments can be saved and read back locally."""

import json
from pathlib import Path
import tempfile
import unittest

from security_evidence_reporter.storage import save_assessment


class StorageTests(unittest.TestCase):
    def test_save_and_load_json(self):
        sample = {
            "schema_version": 1,
            "assessment_id": "12345678-aaaa-bbbb-cccc-abcdef000000",
            "created_at": "2026-11-03T10:00:00+00:00",
            "findings": [{"check_id": "example", "status": "unknown"}],
        }
        with tempfile.TemporaryDirectory() as folder:
            path = save_assessment(sample, Path(folder) / "assessments")
            self.assertTrue(path.is_file())
            self.assertEqual(json.loads(path.read_text(encoding="utf-8")), sample)
            with self.assertRaises(FileExistsError):
                save_assessment(sample, Path(folder) / "assessments")


if __name__ == "__main__":
    unittest.main()
