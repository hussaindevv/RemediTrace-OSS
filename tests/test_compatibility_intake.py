"""Strict external report intake tests."""

import io
import json
import subprocess
import tempfile
import unittest

from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

import security_evidence_reporter.compatibility_intake as intake

from security_evidence_reporter.compatibility_report_import import (
    MAX_BYTES,
)

from tests.test_compatibility_report_import import (
    example,
    encoded,
)

from tests.test_cross_linux_matrix import (
    MATRIX,
    simulate,
)


class CompatibilityIntakeTests(unittest.TestCase):

    def write_report(self, folder, name, report):
        path = Path(folder) / name
        path.write_bytes(encoded(report))
        return path

    def test_fedora_report(self):
        with tempfile.TemporaryDirectory() as folder:
            path = self.write_report(
                folder, "fedora.json", example()
            )
            result = intake.collect([path])

        self.assertEqual(len(result), 1)
        self.assertEqual(
            result[0]["reported_distribution"],
            "fedora",
        )

    def test_simulated_ubuntu_report(self):
        profile = MATRIX["ubuntu"]
        report = simulate(
            profile["release"],
            profile["commands"],
        )

        with tempfile.TemporaryDirectory() as folder:
            path = self.write_report(
                folder, "ubuntu.json", report
            )
            result = intake.collect([path])

        self.assertEqual(
            result[0]["reported_family_hint"],
            "debian",
        )

    def test_multiple_reports(self):
        with tempfile.TemporaryDirectory() as folder:
            first = self.write_report(
                folder, "one.json", example()
            )
            second = self.write_report(
                folder, "two.json", example()
            )

            results = intake.collect([first, second])

        self.assertEqual(
            [r["report_number"] for r in results],
            [1, 2],
        )

    def test_non_linux_report(self):
        with tempfile.TemporaryDirectory() as folder:
            path = self.write_report(
                folder, "other.json", example("Windows")
            )

            result = intake.collect([path])[0]

        self.assertEqual(
            result["reported_platform"],
            "non_linux",
        )
        self.assertGreater(
            result["command_visibility"]["not_checked"],
            0,
        )

    def test_command_counts(self):
        report = example()
        result = intake.summarize_report(report, 1)

        expected = sum(
            len(row["commands"])
            for row in report["checks"]
        )

        self.assertEqual(
            result["command_visibility"]["visible"],
            expected,
        )

    def test_never_claims_compatibility(self):
        result = intake.summarize_report(example(), 1)

        self.assertEqual(
            result["compatibility_status"],
            "not_evaluated",
        )
        self.assertEqual(
            result["report_authenticity"],
            "not_verified",
        )

    def test_summary_excludes_source_paths(self):
        result = intake.summarize_report(example(), 1)
        payload = json.dumps(result)

        for forbidden in (
            "hostname",
            "username",
            "source_path",
            "/home/",
            "machine_id",
        ):
            self.assertNotIn(forbidden, payload)

    def test_text_summary_has_disclaimer(self):
        results = [intake.summarize_report(example(), 1)]
        text = intake.render_summary(results)

        self.assertIn("NOT VERIFIED", text)
        self.assertIn("No files were saved", text)

    def test_json_cli_output(self):
        results = [intake.summarize_report(example(), 1)]
        output = io.StringIO()

        with patch.object(
            intake, "collect", return_value=results
        ), redirect_stdout(output):
            exit_code = intake.main([
                "--json", "report.json"
            ])

        self.assertEqual(exit_code, 0)

        document = json.loads(output.getvalue())

        self.assertEqual(
            document["source_report_count"],
            1,
        )
        self.assertEqual(
            document["report_type"],
            "remeditrace.intake_summary",
        )

    def test_corrupt_report_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "bad.json"
            path.write_bytes(b"{invalid")

            with self.assertRaises(ValueError):
                intake.collect([path])

    def test_oversized_report_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "large.json"
            path.write_bytes(b"x" * (MAX_BYTES + 1))

            with self.assertRaises(ValueError):
                intake.collect([path])

    def test_report_limit_enforced(self):
        with patch.object(intake, "load_report") as reader:
            with self.assertRaises(ValueError):
                intake.collect(
                    ["unused.json"] * (intake.MAX_REPORTS + 1)
                )

        reader.assert_not_called()

    def test_empty_collection_rejected(self):
        with self.assertRaises(ValueError):
            intake.collect([])


if __name__ == "__main__":
    unittest.main()
