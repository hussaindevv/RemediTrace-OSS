"""End-to-end compatibility export/import contract tests."""

import subprocess
import unittest
from unittest.mock import patch

from security_evidence_reporter.compatibility_diagnostics import (
    diagnose_dependencies,
)
from security_evidence_reporter.compatibility_report import (
    build_report,
    render_json,
)
from security_evidence_reporter.compatibility_report_import import (
    parse_report,
)


OS_RELEASE = (
    "security_evidence_reporter.linux_distribution."
    "platform.freedesktop_os_release"
)

WHICH = (
    "security_evidence_reporter.compatibility_diagnostics."
    "shutil.which"
)


def roundtrip(values=None, missing=False):
    """Simulate a distribution, export JSON, and import it."""

    with patch(
        OS_RELEASE,
        side_effect=OSError("missing") if missing else None,
        return_value=values,
    ), patch(WHICH, return_value=None):
        diagnostics = diagnose_dependencies("Linux")

    exported = render_json(build_report(diagnostics))
    imported = parse_report(exported.encode("utf-8"))

    return imported


class CompatibilityRoundtripTests(unittest.TestCase):

    def test_fedora_roundtrip(self):
        report = roundtrip({"ID": "fedora", "VERSION_ID": "43"})
        self.assertEqual(report["distribution"]["id"], "fedora")

    def test_ubuntu_roundtrip(self):
        report = roundtrip({
            "ID": "ubuntu",
            "ID_LIKE": "debian",
        })
        self.assertEqual(
            report["distribution"]["family_hint"],
            "debian",
        )

    def test_maximum_valid_id_length(self):
        distro_id = "a" * 64
        report = roundtrip({"ID": distro_id})
        self.assertEqual(report["distribution"]["id"], distro_id)

    def test_oversized_id_normalized(self):
        report = roundtrip({"ID": "a" * 65})
        self.assertEqual(report["distribution"]["id"], "unknown")
        self.assertEqual(
            report["distribution"]["detection_status"],
            "invalid_id",
        )

    def test_unsafe_id_normalized(self):
        report = roundtrip({"ID": "fedora;command"})
        self.assertEqual(report["distribution"]["id"], "unknown")

    def test_oversized_family_hint_ignored(self):
        report = roundtrip({
            "ID": "examplelinux",
            "ID_LIKE": ("a" * 65) + " ubuntu",
        })
        self.assertEqual(
            report["distribution"]["family_hint"],
            "debian",
        )

    def test_missing_os_release_roundtrip(self):
        report = roundtrip(missing=True)
        self.assertEqual(
            report["distribution"]["detection_status"],
            "unavailable",
        )

    def test_generic_linux_roundtrip(self):
        report = roundtrip({"ID": "linux"})
        self.assertEqual(
            report["distribution"]["detection_status"],
            "generic",
        )
        self.assertEqual(
            report["compatibility_status"],
            "not_evaluated",
        )


if __name__ == "__main__":
    unittest.main()
