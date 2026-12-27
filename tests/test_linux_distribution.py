"""Tests for conservative Linux distribution detection."""

import unittest
from dataclasses import FrozenInstanceError
from unittest.mock import patch

from security_evidence_reporter.linux_distribution import (
    identify_distribution,
)


MODULE = (
    "security_evidence_reporter."
    "linux_distribution.platform.freedesktop_os_release"
)


class DistributionDetectionTests(unittest.TestCase):

    def detect(self, values):
        with patch(MODULE, return_value=values):
            return identify_distribution("Linux")

    def test_fedora(self):
        result = self.detect({
            "ID": "fedora",
            "VERSION_ID": "43",
        })
        self.assertEqual(result.distro_id, "fedora")
        self.assertEqual(result.family_hint, "fedora")
        self.assertEqual(
            result.compatibility_status,
            "not_evaluated",
        )

    def test_ubuntu(self):
        result = self.detect({
            "ID": "ubuntu",
            "ID_LIKE": "debian",
        })
        self.assertEqual(result.family_hint, "debian")

    def test_debian(self):
        result = self.detect({"ID": "debian"})
        self.assertEqual(result.family_hint, "debian")

    def test_arch(self):
        result = self.detect({"ID": "arch"})
        self.assertEqual(result.family_hint, "arch")
        self.assertEqual(result.version_id, "")

    def test_derivative_is_not_claimed_supported(self):
        result = self.detect({
            "ID": "examplelinux",
            "ID_LIKE": "ubuntu debian",
        })
        self.assertEqual(result.distro_id, "examplelinux")
        self.assertEqual(result.family_hint, "debian")
        self.assertEqual(
            result.compatibility_status,
            "not_evaluated",
        )

    def test_unknown_distribution(self):
        result = self.detect({"ID": "customlinux"})
        self.assertEqual(result.family_hint, "unknown")
        self.assertEqual(result.detection_status, "identified")

    def test_invalid_id_is_rejected(self):
        result = self.detect({"ID": "BAD ID; command"})
        self.assertEqual(result.detection_status, "invalid_id")
        self.assertEqual(result.family_hint, "unknown")

    def test_invalid_like_entries_are_ignored(self):
        result = self.detect({
            "ID": "examplelinux",
            "ID_LIKE": "invalid;command debian",
        })
        self.assertEqual(result.id_like, ("debian",))
        self.assertEqual(result.family_hint, "debian")

    def test_missing_os_release_is_unknown(self):
        with patch(MODULE, side_effect=OSError("missing")):
            result = identify_distribution("Linux")
        self.assertEqual(result.detection_status, "unavailable")
        self.assertEqual(result.family_hint, "unknown")

    def test_non_linux_does_not_probe(self):
        with patch(MODULE) as reader:
            result = identify_distribution("Windows")
        reader.assert_not_called()
        self.assertEqual(
            result.detection_status,
            "not_applicable",
        )

    def test_profile_is_immutable(self):
        result = self.detect({"ID": "fedora"})
        with self.assertRaises(FrozenInstanceError):
            result.distro_id = "ubuntu"


if __name__ == "__main__":
    unittest.main()
