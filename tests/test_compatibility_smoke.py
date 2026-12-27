"""Session 23L local compatibility smoke tester tests."""

import io
import json
import subprocess
import unittest

from contextlib import redirect_stdout
from unittest.mock import patch

import security_evidence_reporter.compatibility_smoke as smoke

from tests.test_compatibility_report_import import example


OS_RELEASE = (
    "security_evidence_reporter.linux_distribution."
    "platform.freedesktop_os_release"
)

WHICH = (
    "security_evidence_reporter.compatibility_diagnostics."
    "shutil.which"
)


class CompatibilitySmokeTests(unittest.TestCase):

    def simulated(self, release, os_name="Linux"):
        with patch(
            OS_RELEASE,
            return_value=release,
        ), patch(
            WHICH,
            return_value=None,
        ):
            return smoke.live_smoke_report(os_name)

    def test_fedora_detection(self):
        report = self.simulated({
            "ID": "fedora",
            "VERSION_ID": "43",
        })

        self.assertEqual(
            report["distribution"]["id"],
            "fedora",
        )
        self.assertEqual(
            report["compatibility_status"],
            "not_evaluated",
        )

    def test_ubuntu_detection(self):
        report = self.simulated({
            "ID": "ubuntu",
            "ID_LIKE": "debian",
        })

        self.assertEqual(
            report["distribution"]["family_hint"],
            "debian",
        )

    def test_arch_detection(self):
        report = self.simulated({
            "ID": "arch",
        })

        self.assertEqual(
            report["distribution"]["family_hint"],
            "arch",
        )

    def test_non_linux_skips_command_detection(self):
        with patch(OS_RELEASE) as release, \
             patch(WHICH) as which:

            report = smoke.live_smoke_report("Windows")

        release.assert_not_called()
        which.assert_not_called()

        self.assertEqual(
            report["platform"],
            "non_linux",
        )

    def test_visibility_counts(self):
        report = example()
        totals = smoke.visibility_totals(report)

        expected = sum(
            len(row["commands"])
            for row in report["checks"]
        )

        self.assertEqual(totals["visible"], expected)
        self.assertEqual(totals["not_found"], 0)
        self.assertEqual(totals["not_checked"], 0)

    def test_non_linux_visibility_counts(self):
        report = example("Windows")
        totals = smoke.visibility_totals(report)

        self.assertEqual(totals["visible"], 0)
        self.assertEqual(totals["not_found"], 0)
        self.assertGreater(totals["not_checked"], 0)

    def test_summary_disclaims_security(self):
        text = smoke.summarize_report(example())

        self.assertIn(
            "Security assessment: NOT PERFORMED",
            text,
        )
        self.assertIn(
            "Report authenticity: NOT VERIFIED",
            text,
        )
        self.assertIn("File saved: NO", text)
        self.assertIn("Data uploaded: NO", text)

    def test_json_cli_output(self):
        report = example()
        output = io.StringIO()

        with patch.object(
            smoke,
            "live_smoke_report",
            return_value=report,
        ), redirect_stdout(output):

            code = smoke.main(["--json"])

        self.assertEqual(code, 0)
        self.assertEqual(
            json.loads(output.getvalue()),
            report,
        )

    def test_invalid_export_rejected(self):
        bad = example()
        bad["hostname"] = "private-host"

        with patch.object(
            smoke,
            "diagnose_dependencies",
            return_value=object(),
        ), patch.object(
            smoke,
            "build_report",
            return_value=bad,
        ):

            with self.assertRaises(ValueError):
                smoke.live_smoke_report("Linux")

    def test_no_external_commands(self):
        with patch(
            "subprocess.run",
            side_effect=AssertionError(
                "Unexpected external command"
            ),
        ) as runner, patch(
            OS_RELEASE,
            return_value={"ID": "fedora"},
        ), patch(
            WHICH,
            return_value=None,
        ):

            report = smoke.live_smoke_report("Linux")

        runner.assert_not_called()
        self.assertEqual(len(report["checks"]), 6)


if __name__ == "__main__":
    unittest.main()
