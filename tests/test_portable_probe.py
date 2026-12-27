"""Session 23M standalone probe tests."""

import importlib.util
import json
import subprocess
import sys
import unittest

from pathlib import Path
from unittest.mock import patch

from security_evidence_reporter.check_registry import (
    list_check_specs,
)
from security_evidence_reporter.compatibility_diagnostics import (
    CHECK_COMMANDS,
)
from security_evidence_reporter.compatibility_report_import import (
    parse_report,
)

PROBE_PATH = (
    Path(__file__).resolve().parents[1]
    / "tools"
    / "compatibility"
    / "portable_probe.py"
)

spec = importlib.util.spec_from_file_location(
    "remeditrace_portable_probe", PROBE_PATH
)
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)


class PortableProbeTests(unittest.TestCase):

    def make_report(self, distro, available=()):
        visible = set(available)

        with patch.object(
            probe.platform, "system", return_value="Linux"
        ), patch.object(
            probe.platform,
            "freedesktop_os_release",
            return_value=distro,
        ), patch.object(
            probe.shutil,
            "which",
            side_effect=lambda name: (
                "/simulated/" + name if name in visible else None
            ),
        ):
            return probe.build_report()

    def validate(self, report):
        restored = parse_report(
            json.dumps(report).encode("utf-8")
        )
        self.assertEqual(restored, report)

    def test_fedora(self):
        report = self.make_report({"ID": "fedora"})
        self.validate(report)
        self.assertEqual(report["distribution"]["id"], "fedora")

    def test_ubuntu(self):
        report = self.make_report({
            "ID": "ubuntu", "ID_LIKE": "debian"
        })
        self.validate(report)
        self.assertEqual(
            report["distribution"]["family_hint"], "debian"
        )

    def test_debian(self):
        report = self.make_report({"ID": "debian"})
        self.validate(report)

    def test_arch(self):
        report = self.make_report({"ID": "arch"})
        self.validate(report)

    def test_all_commands_visible(self):
        all_names = {
            name
            for group in CHECK_COMMANDS.values()
            for name in group
        }
        report = self.make_report({"ID": "fedora"}, all_names)
        self.validate(report)
        self.assertTrue(all(
            row["status"] == "all_visible"
            for row in report["checks"]
        ))

    def test_partial_command_visibility(self):
        report = self.make_report(
            {"ID": "ubuntu"},
            {"systemctl", "lsblk"},
        )
        self.validate(report)
        rows = {
            row["check_id"]: row
            for row in report["checks"]
        }
        self.assertEqual(
            rows["linux.ssh.server_state"]["status"],
            "partial_visibility",
        )

    def test_missing_os_release(self):
        with patch.object(
            probe.platform, "system", return_value="Linux"
        ), patch.object(
            probe.platform,
            "freedesktop_os_release",
            side_effect=OSError("unavailable"),
        ), patch.object(
            probe.shutil, "which", return_value=None
        ):
            report = probe.build_report()

        self.validate(report)
        self.assertEqual(
            report["distribution"]["detection_status"],
            "unavailable",
        )

    def test_invalid_distribution_id(self):
        report = self.make_report({"ID": "bad;command"})
        self.validate(report)
        self.assertEqual(report["distribution"]["id"], "unknown")

    def test_overlong_distribution_id(self):
        report = self.make_report({"ID": "a" * 65})
        self.validate(report)
        self.assertEqual(report["distribution"]["id"], "unknown")

    def test_non_linux_rejected(self):
        with patch.object(
            probe.platform, "system", return_value="Windows"
        ), patch.object(
            probe.shutil, "which"
        ) as which:
            with self.assertRaises(ValueError):
                probe.build_report()
        which.assert_not_called()

    def test_summary_disclaimers(self):
        summary = probe.text_summary(
            self.make_report({"ID": "fedora"})
        )
        self.assertIn("NOT PERFORMED", summary)
        self.assertIn("Automatic uploading: NONE", summary)

    def test_real_standalone_execution(self):
        result = subprocess.run(
            [sys.executable, "-I", str(PROBE_PATH), "--json"],
            capture_output=True,
            text=True,
            check=True,
            timeout=15,
        )
        report = json.loads(result.stdout)
        self.validate(report)

        expected_ids = [
            spec.check_id for spec in list_check_specs()
        ]
        self.assertEqual(
            [row["check_id"] for row in report["checks"]],
            expected_ids,
        )

        for row in report["checks"]:
            self.assertEqual(
                tuple(
                    item["name"] for item in row["commands"]
                ),
                CHECK_COMMANDS[row["check_id"]],
            )

    def test_no_external_commands_executed(self):
        with patch(
            "subprocess.run",
            side_effect=AssertionError("Unexpected process"),
        ) as runner:
            report = self.make_report({"ID": "fedora"})

        runner.assert_not_called()
        self.validate(report)


if __name__ == "__main__":
    unittest.main()
