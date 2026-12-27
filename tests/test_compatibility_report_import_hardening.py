"""Security hardening tests for external JSON report import."""

import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tests.test_compatibility_report_import import (
    example,
    encoded,
)

from security_evidence_reporter.compatibility_report_import import (
    MAX_BYTES,
    load_report,
    parse_report,
)


class ImportHardeningTests(unittest.TestCase):

    def test_regular_file_still_loads(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "valid.json"
            report = example()
            path.write_bytes(encoded(report))

            self.assertEqual(load_report(path), report)

    def test_symlink_is_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            target = root / "target.json"
            shortcut = root / "shortcut.json"

            target.write_bytes(encoded(example()))
            shortcut.symlink_to(target)

            with self.assertRaises(ValueError):
                load_report(shortcut)

    def test_directory_is_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            with self.assertRaises(ValueError):
                load_report(folder)

    def test_fifo_is_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "report.pipe"
            os.mkfifo(path)

            with self.assertRaises(ValueError):
                load_report(path)

    def test_oversized_file_is_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "oversized.json"
            path.write_bytes(b" " * (MAX_BYTES + 1))

            with self.assertRaises(ValueError):
                load_report(path)

    def test_nan_is_rejected(self):
        with self.assertRaisesRegex(
            ValueError,
            "Invalid compatibility report JSON",
        ):
            parse_report(b'{"value":NaN}')

    def test_infinity_is_rejected(self):
        with self.assertRaisesRegex(
            ValueError,
            "Invalid compatibility report JSON",
        ):
            parse_report(b'{"value":Infinity}')

    def test_deeply_nested_json_is_rejected(self):
        nested = b"[" * 1100 + b"0" + b"]" * 1100

        with self.assertRaises(ValueError):
            parse_report(nested)

    def test_no_external_commands_run(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "report.json"
            path.write_bytes(encoded(example()))

            with patch(
                "subprocess.run",
                side_effect=AssertionError(
                    "External command executed"
                ),
            ) as runner:
                result = load_report(path)

            runner.assert_not_called()
            self.assertEqual(len(result["checks"]), 6)

    def test_import_preserves_source_file(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "report.json"
            original = encoded(example())
            path.write_bytes(original)

            load_report(path)

            self.assertEqual(path.read_bytes(), original)


if __name__ == "__main__":
    unittest.main()
