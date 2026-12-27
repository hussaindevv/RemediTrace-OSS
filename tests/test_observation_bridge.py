import copy
import unittest

from security_evidence_reporter.observation_bridge import (
    extract_observations,
    compare_assessment_observations,
)


def assessment(evidence, check_id, timestamp):
    return {
        "schema_version": 1,
        "assessment_id": timestamp,
        "created_at": timestamp,
        "system": {"hostname": "test-host", "os": "Linux"},
        "findings": [{
            "check_id": check_id,
            "status": "unknown",
            "evidence": evidence,
        }],
    }


class BridgeTests(unittest.TestCase):

    def test_ssh_fact_from_real_scanner_format(self):
        data = assessment(
            {
                "sshd_T_status": "completed",
                "config.permitrootlogin": "yes",
            },
            "linux.ssh.exposure_configuration",
            "2026-11-07T10:00:00+00:00",
        )
        result = extract_observations(data)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0].key, "config.permitrootlogin")
        self.assertEqual(result[0].value, "yes")

    def test_failed_ssh_query_does_not_invent_fact(self):
        data = assessment(
            {
                "sshd_T_status": "nonzero_exit:1",
                "config.permitrootlogin": "yes",
            },
            "linux.ssh.exposure_configuration",
            "2026-11-07T10:00:00+00:00",
        )
        self.assertEqual(extract_observations(data), [])

    def test_selinux_source_required(self):
        data = assessment(
            {"mode": "enforcing"},
            "linux.selinux.enforcement",
            "2026-11-07T10:00:00+00:00",
        )
        self.assertEqual(extract_observations(data), [])

        data["findings"][0]["evidence"]["source"] = "getenforce"
        self.assertEqual(extract_observations(data)[0].value, "enforcing")

    def test_luks_count_is_integer(self):
        data = assessment(
            {"luks_device_count": "2"},
            "linux.disk.luks_presence",
            "2026-11-07T10:00:00+00:00",
        )
        value = extract_observations(data)[0].value
        self.assertEqual(value, 2)
        self.assertIs(type(value), int)

    def test_malformed_luks_count_is_ignored(self):
        data = assessment(
            {"luks_device_count": "-1"},
            "linux.disk.luks_presence",
            "2026-11-07T10:00:00+00:00",
        )
        self.assertEqual(extract_observations(data), [])

    def test_firewalld_state(self):
        data = assessment(
            {"state": "active"},
            "linux.firewalld.service",
            "2026-11-07T10:00:00+00:00",
        )
        self.assertEqual(extract_observations(data)[0].value, "active")

    def test_ssh_service_state(self):
        data = assessment(
            {"service_state": "inactive"},
            "linux.ssh.server_state",
            "2026-11-07T10:00:00+00:00",
        )
        self.assertEqual(extract_observations(data)[0].value, "inactive")

    def test_zone_count(self):
        data = assessment(
            {"active_zone_count": "3"},
            "linux.firewalld.runtime_zones",
            "2026-11-07T10:00:00+00:00",
        )
        self.assertEqual(extract_observations(data)[0].value, 3)

    def test_original_assessment_is_unchanged(self):
        data = assessment(
            {"luks_device_count": "1"},
            "linux.disk.luks_presence",
            "2026-11-07T10:00:00+00:00",
        )
        original = copy.deepcopy(data)
        extract_observations(data)
        self.assertEqual(data, original)

    def test_detects_change_without_status_change(self):
        before = assessment(
            {
                "sshd_T_status": "completed",
                "config.permitrootlogin": "yes",
            },
            "linux.ssh.exposure_configuration",
            "2026-11-07T10:00:00+00:00",
        )
        after = assessment(
            {
                "sshd_T_status": "completed",
                "config.permitrootlogin": "no",
            },
            "linux.ssh.exposure_configuration",
            "2026-11-07T11:00:00+00:00",
        )

        result = compare_assessment_observations(before, after)
        change = result["observation_changes"][0]

        self.assertEqual(change["change_type"], "changed")
        self.assertEqual(change["before_value"], "yes")
        self.assertEqual(change["after_value"], "no")

    def test_rejects_different_host(self):
        before = assessment(
            {"luks_device_count": "1"},
            "linux.disk.luks_presence",
            "2026-11-07T10:00:00+00:00",
        )
        after = copy.deepcopy(before)
        after["created_at"] = "2026-11-07T11:00:00+00:00"
        after["system"]["hostname"] = "different-host"

        with self.assertRaises(ValueError):
            compare_assessment_observations(before, after)

    def test_rejects_wrong_timestamp_order(self):
        before = assessment(
            {"luks_device_count": "1"},
            "linux.disk.luks_presence",
            "2026-11-07T11:00:00+00:00",
        )
        after = copy.deepcopy(before)
        after["created_at"] = "2026-11-07T10:00:00+00:00"

        with self.assertRaises(ValueError):
            compare_assessment_observations(before, after)


if __name__ == "__main__":
    unittest.main()
