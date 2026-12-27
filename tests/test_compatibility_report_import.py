"""Strict compatibility JSON importer tests."""

import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from security_evidence_reporter.check_registry import list_check_specs
from security_evidence_reporter.compatibility_diagnostics import (
    CHECK_COMMANDS,
    CheckDependencyDiagnostic,
    CompatibilityDiagnostics,
)
from security_evidence_reporter.compatibility_report import build_report
from security_evidence_reporter.compatibility_report_import import (
    MAX_BYTES, load_report, parse_report,
)


def example(os_name="Linux"):
    rows = []
    for spec in list_check_specs():
        commands = CHECK_COMMANDS[spec.check_id]
        if os_name == "Linux":
            rows.append(CheckDependencyDiagnostic(
                spec.check_id, commands, commands, (), "all_visible"
            ))
        else:
            rows.append(CheckDependencyDiagnostic(
                spec.check_id, commands, (), (), "not_applicable"
            ))

    profile = CompatibilityDiagnostics(
        os_name,
        "fedora" if os_name == "Linux" else "unknown",
        "fedora" if os_name == "Linux" else "unknown",
        "identified" if os_name == "Linux" else "not_applicable",
        tuple(rows),
    )
    return build_report(profile)


def encoded(report):
    return json.dumps(report).encode("utf-8")


class ReportImportTests(unittest.TestCase):

    def test_valid_linux_report(self):
        report = example()
        self.assertEqual(parse_report(encoded(report)), report)

    def test_valid_non_linux_report(self):
        report = example("Windows")
        self.assertEqual(parse_report(encoded(report)), report)

    def test_duplicate_json_field_rejected(self):
        with self.assertRaises(ValueError):
            parse_report(b'{"test":1,"test":2}')

    def test_oversized_report_rejected(self):
        with self.assertRaises(ValueError):
            parse_report(b"x" * (MAX_BYTES + 1))

    def test_invalid_json_rejected(self):
        with self.assertRaises(ValueError):
            parse_report(b"{not-json}")

    def test_hostname_field_rejected(self):
        report = example()
        report["hostname"] = "private-host"
        with self.assertRaises(ValueError):
            parse_report(encoded(report))

    def test_executable_path_rejected(self):
        report = example()
        report["checks"][0]["commands"][0]["name"] = "/usr/bin/systemctl"
        with self.assertRaises(ValueError):
            parse_report(encoded(report))

    def test_false_compatibility_claim_rejected(self):
        report = example()
        report["compatibility_status"] = "fully_supported"
        with self.assertRaises(ValueError):
            parse_report(encoded(report))

    def test_inconsistent_visibility_rejected(self):
        report = example()
        report["checks"][0]["status"] = "none_visible"
        with self.assertRaises(ValueError):
            parse_report(encoded(report))

    def test_wrong_registry_order_rejected(self):
        report = example()
        report["checks"].reverse()
        with self.assertRaises(ValueError):
            parse_report(encoded(report))

    def test_file_roundtrip(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.json"
            report = example()
            path.write_bytes(encoded(report))
            self.assertEqual(load_report(path), report)

    def test_file_symlink_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.json"
            link = Path(directory) / "shortcut.json"
            path.write_bytes(encoded(example()))
            link.symlink_to(path)
            with self.assertRaises(ValueError):
                load_report(link)

    def test_no_external_commands_run(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.json"
            path.write_bytes(encoded(example()))
            with patch(
                "subprocess.run",
                side_effect=AssertionError("External command executed"),
            ) as runner:
                report = load_report(path)
            runner.assert_not_called()
            self.assertEqual(len(report["checks"]), 6)


if __name__ == "__main__":
    unittest.main()
