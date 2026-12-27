"""Session 23E portable compatibility report tests."""

import io
import json
import stat
import tempfile
import unittest
from contextlib import redirect_stdout
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

import security_evidence_reporter.compatibility_report as exporter

from security_evidence_reporter.check_registry import list_check_specs
from security_evidence_reporter.compatibility_diagnostics import (
    CHECK_COMMANDS,
    CheckDependencyDiagnostic,
    CompatibilityDiagnostics,
)


ALL_COMMANDS = {
    command
    for group in CHECK_COMMANDS.values()
    for command in group
}


def example(available=frozenset(), os_name="Linux"):
    rows = []

    for spec in list_check_specs():
        commands = CHECK_COMMANDS[spec.check_id]

        if os_name != "Linux":
            visible = ()
            missing = ()
            status = "not_applicable"
        else:
            visible = tuple(
                c for c in commands if c in available
            )
            missing = tuple(
                c for c in commands if c not in available
            )

            if not missing:
                status = "all_visible"
            elif not visible:
                status = "none_visible"
            else:
                status = "partial_visibility"

        rows.append(CheckDependencyDiagnostic(
            spec.check_id,
            commands,
            visible,
            missing,
            status,
        ))

    return CompatibilityDiagnostics(
        os_name,
        "fedora" if os_name == "Linux" else "unknown",
        "fedora" if os_name == "Linux" else "unknown",
        "identified" if os_name == "Linux" else "not_applicable",
        tuple(rows),
    )


class PortableReportTests(unittest.TestCase):

    def test_schema_version(self):
        report = exporter.build_report(example())
        self.assertEqual(report["schema_version"], 1)
        self.assertEqual(
            report["compatibility_status"],
            "not_evaluated",
        )

    def test_six_checks_in_registry_order(self):
        report = exporter.build_report(example())
        self.assertEqual(
            [row["check_id"] for row in report["checks"]],
            [spec.check_id for spec in list_check_specs()],
        )

    def test_all_commands_visible(self):
        report = exporter.build_report(example(ALL_COMMANDS))
        self.assertTrue(all(
            row["status"] == "all_visible"
            for row in report["checks"]
        ))

    def test_missing_commands_reported(self):
        report = exporter.build_report(example())
        states = [
            command["visibility"]
            for row in report["checks"]
            for command in row["commands"]
        ]
        self.assertTrue(states)
        self.assertEqual(set(states), {"not_found"})

    def test_partial_visibility(self):
        report = exporter.build_report(example({"systemctl"}))
        row = next(
            item for item in report["checks"]
            if item["check_id"] == "linux.ssh.server_state"
        )
        self.assertEqual(row["status"], "partial_visibility")

    def test_non_linux_commands_not_checked(self):
        report = exporter.build_report(example(os_name="Windows"))
        self.assertEqual(report["platform"], "non_linux")
        self.assertTrue(all(
            row["status"] == "not_applicable"
            for row in report["checks"]
        ))

    def test_no_host_identity_or_executable_paths(self):
        payload = exporter.render_json(
            exporter.build_report(example(ALL_COMMANDS))
        )
        for forbidden in (
            "hostname",
            "username",
            "assessment_id",
            "/usr/bin/",
            "/usr/sbin/",
            "machine_id",
            "user_home",
        ):
            self.assertNotIn(forbidden, payload)

    def test_inconsistent_diagnostic_rejected(self):
        data = example(ALL_COMMANDS)
        bad = replace(
            data.check_diagnostics[0],
            visible_commands=(),
        )
        corrupted = replace(
            data,
            check_diagnostics=(
                bad,
                *data.check_diagnostics[1:],
            ),
        )
        with self.assertRaises(ValueError):
            exporter.build_report(corrupted)

    def test_json_is_deterministic(self):
        report = exporter.build_report(example())
        one = exporter.render_json(report)
        two = exporter.render_json(report)
        self.assertEqual(one, two)
        self.assertEqual(json.loads(one), report)

    def test_export_permissions_are_private(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "diagnostics.json"
            exporter.save_private_report(path, "{}\n")
            self.assertEqual(path.read_text(), "{}\n")
            self.assertEqual(
                stat.S_IMODE(path.stat().st_mode),
                0o600,
            )

    def test_export_refuses_overwrite(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "existing.json"
            path.write_text("original")

            with self.assertRaises(FileExistsError):
                exporter.save_private_report(path, "{}")

            self.assertEqual(path.read_text(), "original")

    def test_cli_stdout_does_not_write_file(self):
        buffer = io.StringIO()

        with patch.object(
            exporter,
            "diagnose_dependencies",
            return_value=example(ALL_COMMANDS),
        ), patch.object(
            exporter,
            "save_private_report",
        ) as save, redirect_stdout(buffer):
            result = exporter.main([])

        self.assertEqual(result, 0)
        save.assert_not_called()
        self.assertEqual(
            json.loads(buffer.getvalue())["schema_version"],
            1,
        )


if __name__ == "__main__":
    unittest.main()
