"""Conservative typed fact comparison regression tests."""

import copy
from dataclasses import replace
import unittest

from security_evidence_reporter.fact_comparison import (
    compare_fact_snapshots,
)

from security_evidence_reporter.fact_policy import (
    FactState,
    Observation,
)


class FactComparisonTests(unittest.TestCase):

    def setUp(self):
        self.fact = Observation(
            check_id="linux.ssh.server_state",
            fact_id="ssh_service_active",
            scope="local_host",
            state=FactState.OBSERVED,
            value=False,
            source="systemctl",
            privilege="user",
            collected_at="2026-11-07T12:00:00+00:00",
        )

    def compare(self, before, after):
        return compare_fact_snapshots(
            before,
            after,
            same_subject_confirmed=True,
        )

    def test_value_change(self):
        later = replace(self.fact, value=True)

        result = self.compare([self.fact], [later])

        self.assertEqual(
            result[0].change_type,
            "value_changed",
        )

    def test_state_change(self):
        later = replace(
            self.fact,
            state=FactState.UNAVAILABLE,
            value=None,
        )

        result = self.compare([self.fact], [later])

        self.assertEqual(
            result[0].change_type,
            "state_changed",
        )

    def test_added_fact(self):
        result = self.compare([], [self.fact])

        self.assertEqual(result[0].change_type, "added")
        self.assertIsNone(result[0].before_state)

    def test_removed_fact(self):
        result = self.compare([self.fact], [])

        self.assertEqual(result[0].change_type, "removed")
        self.assertIsNone(result[0].after_state)

    def test_new_collection_time_is_not_configuration_change(self):
        later = replace(
            self.fact,
            collected_at="2026-11-07T13:00:00+00:00",
        )

        result = self.compare([self.fact], [later])

        self.assertEqual(result[0].change_type, "unchanged")

    def test_provenance_change(self):
        later = replace(
            self.fact,
            source="systemctl_alt",
        )

        result = self.compare([self.fact], [later])

        self.assertEqual(
            result[0].change_type,
            "provenance_changed",
        )

    def test_error_code_change(self):
        first = replace(
            self.fact,
            state=FactState.ERROR,
            value=None,
            error_code="permission_denied",
        )

        second = replace(
            first,
            error_code="command_failed",
        )

        result = self.compare([first], [second])

        self.assertEqual(
            result[0].change_type,
            "provenance_changed",
        )

    def test_duplicate_before_rejected(self):
        with self.assertRaises(ValueError):
            self.compare(
                [self.fact, self.fact],
                [self.fact],
            )

    def test_duplicate_after_rejected(self):
        with self.assertRaises(ValueError):
            self.compare(
                [self.fact],
                [self.fact, self.fact],
            )

    def test_subject_confirmation_required(self):
        with self.assertRaises(ValueError):
            compare_fact_snapshots(
                [self.fact],
                [self.fact],
            )

    def test_invalid_observation_rejected(self):
        with self.assertRaises(TypeError):
            self.compare(
                [{"not": "an observation"}],
                [self.fact],
            )

    def test_deterministic_ordering(self):
        disk = replace(
            self.fact,
            check_id="linux.disk.luks_presence",
            fact_id="luks_present",
        )

        result = self.compare(
            [self.fact, disk],
            [disk, self.fact],
        )

        self.assertEqual(
            [item.check_id for item in result],
            [
                "linux.disk.luks_presence",
                "linux.ssh.server_state",
            ],
        )

    def test_input_snapshots_not_modified(self):
        first = [self.fact]
        second = [replace(self.fact, value=True)]

        old_first = copy.deepcopy(first)
        old_second = copy.deepcopy(second)

        self.compare(first, second)

        self.assertEqual(first, old_first)
        self.assertEqual(second, old_second)

    def test_no_automatic_security_verdict(self):
        later = replace(self.fact, value=True)

        result = self.compare([self.fact], [later])

        self.assertEqual(
            result[0].change_type,
            "value_changed",
        )
        self.assertFalse(
            hasattr(result[0], "security_improved")
        )


if __name__ == "__main__":
    unittest.main()
