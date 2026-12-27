"""Tests for conservative cross-Linux comparison."""

import copy
import io
import json
import unittest

from contextlib import redirect_stdout
from unittest.mock import patch

import security_evidence_reporter.compatibility_compare as compare

from tests.test_cross_linux_matrix import MATRIX, simulate


def fixtures():
    fedora = MATRIX["fedora"]
    debian = MATRIX["debian"]

    local = simulate(
        fedora["release"],
        fedora["commands"],
    )

    external = simulate(
        debian["release"],
        debian["commands"],
    )

    return local, external


class ComparisonTests(unittest.TestCase):

    def test_realistic_visibility_counts(self):
        local, external = fixtures()
        result = compare.compare_reports(local, external)

        self.assertEqual(result["local_visible"], 9)
        self.assertEqual(result["external_visible"], 5)
        self.assertEqual(result["total_observations"], 9)

    def test_distribution_names(self):
        local, external = fixtures()
        result = compare.compare_reports(local, external)

        self.assertEqual(
            result["local_distribution"], "fedora"
        )
        self.assertEqual(
            result["external_distribution"], "debian"
        )

    def test_ssh_missing_path_is_reported(self):
        local, external = fixtures()
        result = compare.compare_reports(local, external)

        ssh = next(
            row for row in result["checks"]
            if row["check_id"] == "linux.ssh.server_state"
        )

        self.assertEqual(
            ssh["external_not_found"], ["sshd"]
        )

    def test_missing_dependency_names(self):
        local, external = fixtures()
        result = compare.compare_reports(local, external)

        missing = {
            name
            for row in result["checks"]
            for name in row["external_not_found"]
        }

        self.assertEqual(
            missing,
            {"sshd", "getenforce", "firewall-cmd"},
        )

    def test_all_check_rows_retained(self):
        local, external = fixtures()
        result = compare.compare_reports(local, external)

        self.assertEqual(len(result["checks"]), 6)

    def test_no_false_security_claim(self):
        local, external = fixtures()
        result = compare.compare_reports(local, external)

        self.assertEqual(
            result["compatibility_status"],
            "not_evaluated",
        )
        self.assertEqual(
            result["security_assessment"],
            "not_performed",
        )
        self.assertEqual(
            result["authenticity"],
            "not_verified",
        )

    def test_rejects_unexpected_personal_field(self):
        local, external = fixtures()
        external["hostname"] = "private-host"

        with self.assertRaises(ValueError):
            compare.compare_reports(local, external)

    def test_inputs_are_not_modified(self):
        local, external = fixtures()

        before_local = copy.deepcopy(local)
        before_external = copy.deepcopy(external)

        compare.compare_reports(local, external)

        self.assertEqual(local, before_local)
        self.assertEqual(external, before_external)

    def test_cli_is_read_only(self):
        local, external = fixtures()
        output = io.StringIO()

        with patch.object(
            compare, "load_report", return_value=external
        ), patch.object(
            compare, "live_smoke_report", return_value=local
        ), redirect_stdout(output):
            code = compare.main(["unused.json"])

        self.assertEqual(code, 0)
        self.assertIn(
            "External reported distribution: debian",
            output.getvalue(),
        )
        self.assertIn(
            "Compatibility: NOT EVALUATED",
            output.getvalue(),
        )


if __name__ == "__main__":
    unittest.main()
