"""Tests for experimental typed observations."""

import unittest

from security_evidence_reporter.observations import (
    Observation,
    compare_observations,
    evaluate_expected_value,
)


def ssh(value, source="sshd -T"):
    return Observation(
        check_id="linux.ssh.test",
        key="PermitRootLogin",
        value=value,
        source=source,
        scope="Test effective SSH configuration",
    )


class ObservationTests(unittest.TestCase):

    def test_serialization_preserves_type(self):
        self.assertEqual(ssh("no").to_dict()["value_type"], "str")

    def test_rejects_complex_values(self):
        with self.assertRaises(ValueError):
            ssh({"unsafe": "nested"})

    def test_rejects_nonfinite_values(self):
        with self.assertRaises(ValueError):
            ssh(float("nan"))

    def test_detects_fact_change(self):
        changes = compare_observations([ssh("yes")], [ssh("no")])
        self.assertEqual(changes[0]["change_type"], "changed")
        self.assertEqual(changes[0]["before_value"], "yes")
        self.assertEqual(changes[0]["after_value"], "no")

    def test_unchanged_fact(self):
        result = compare_observations([ssh("no")], [ssh("no")])
        self.assertEqual(result[0]["change_type"], "unchanged")

    def test_detects_added_and_removed(self):
        self.assertEqual(
            compare_observations([], [ssh("no")])[0]["change_type"],
            "added",
        )
        self.assertEqual(
            compare_observations([ssh("no")], [])[0]["change_type"],
            "removed",
        )

    def test_rejects_duplicate_observations(self):
        with self.assertRaises(ValueError):
            compare_observations([ssh("yes"), ssh("no")], [])

    def test_distinguishes_boolean_and_integer(self):
        old = ssh(True)
        new = ssh(1)
        self.assertEqual(
            compare_observations([old], [new])[0]["change_type"],
            "changed",
        )

    def test_provenance_change_is_visible(self):
        result = compare_observations(
            [ssh("no", "source-a")],
            [ssh("no", "source-b")],
        )
        self.assertTrue(result[0]["provenance_changed"])

    def test_policy_pass(self):
        verdict = evaluate_expected_value(
            ssh("no"), "no",
            policy_id="example.ssh.root_login",
            policy_version=1,
        )
        self.assertEqual(verdict.status, "pass")
        self.assertEqual(verdict.policy_version, 1)

    def test_policy_failure(self):
        verdict = evaluate_expected_value(
            ssh("yes"), "no",
            policy_id="example.ssh.root_login",
            policy_version=1,
        )
        self.assertEqual(verdict.status, "fail")

    def test_missing_fact_is_unknown(self):
        verdict = evaluate_expected_value(
            ssh(None), "no",
            policy_id="example.ssh.root_login",
            policy_version=1,
        )
        self.assertEqual(verdict.status, "unknown")


if __name__ == "__main__":
    unittest.main()
