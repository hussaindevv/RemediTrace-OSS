"""Tests for the built-in RemediTrace check registry."""

import subprocess
import unittest
from unittest.mock import patch

from security_evidence_reporter.check_registry import (
    CheckSpec,
    get_check_spec,
    list_check_specs,
    registry_summary,
    resolve_check,
)


class CheckRegistryTests(unittest.TestCase):

    def test_six_existing_checks_registered(self):
        self.assertEqual(len(list_check_specs()), 6)

    def test_check_ids_are_unique(self):
        ids = [spec.check_id for spec in list_check_specs()]
        self.assertEqual(len(ids), len(set(ids)))

    def test_registry_matches_existing_scanners(self):
        for spec in list_check_specs():
            with self.subTest(check_id=spec.check_id):
                function = resolve_check(spec)
                self.assertTrue(callable(function))
                self.assertEqual(
                    function.__module__,
                    spec.module_path,
                )

    def test_unknown_check_is_rejected(self):
        with self.assertRaises(KeyError):
            get_check_spec("unknown.example.check")

    def test_unregistered_function_is_rejected(self):
        fake = CheckSpec(
            "unknown.example",
            "Untrusted example",
            "os",
            "system",
        )
        with self.assertRaises(ValueError):
            resolve_check(fake)

    def test_registry_does_not_run_scans(self):
        with patch.object(
            subprocess,
            "run",
            side_effect=AssertionError("Scan executed"),
        ):
            for spec in list_check_specs():
                resolve_check(spec)

    def test_platform_metadata(self):
        for spec in list_check_specs():
            self.assertIn("Linux", spec.supported_os)
            self.assertNotIn("Windows", spec.supported_os)

    def test_summary(self):
        summary = registry_summary()
        self.assertEqual(summary["total_checks"], 6)
        self.assertEqual(len(summary["check_ids"]), 6)
        self.assertEqual(summary["platforms"], ["Linux"])


if __name__ == "__main__":
    unittest.main()
