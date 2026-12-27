"""Tests for conservative, read-only OpenSSH exposure observation."""

import subprocess
import unittest
from unittest.mock import patch

from security_evidence_reporter.checks.ssh_inspection import (
    CHECK_ID,
    _effective_settings,
    _tcp_listeners,
    check_ssh_inspection,
)
from security_evidence_reporter.models import Status


MODULE = "security_evidence_reporter.checks.ssh_inspection"


def cp(command, output="", code=0, error=""):
    return subprocess.CompletedProcess(command, code, output, error)


def which(name):
    return "/usr/sbin/sshd" if name == "sshd" else f"/usr/bin/{name}"


def collector(
    service="inactive", sshd_socket="inactive", ssh_socket="inactive", ssh_service="inactive",
    config="", config_code=0, tcp="", ss_code=0,
):
    states = {"sshd.service": service, "ssh.service": ssh_service,
              "sshd.socket": sshd_socket, "ssh.socket": ssh_socket}

    def fake_run(command):
        if command[0] == "systemctl":
            state = states[command[-1]]
            load = "not-found" if state == "not-found" else "loaded"
            active = "inactive" if state == "not-found" else state
            sub = "running" if active == "active" else "dead"
            return cp(command, f"LoadState={load}\nActiveState={active}\nSubState={sub}\n")
        if command == ["/usr/sbin/sshd", "-T"]:
            return cp(command, config, config_code, "sshd: no hostkeys available\n" if config_code else "")
        if command == ["ss", "-H", "-ltn"]:
            return cp(command, tcp, ss_code)
        raise AssertionError(f"Unexpected command: {command}")
    return fake_run


class SSHInspectionTests(unittest.TestCase):
    def check(self, **kwargs):
        with patch(MODULE + ".shutil.which", side_effect=which), \
             patch(MODULE + "._run", side_effect=collector(**kwargs)) as run:
            finding = check_ssh_inspection("Linux")
        return finding, run

    def test_01_non_linux_not_applicable_no_processes(self):
        with patch(MODULE + "._run") as run:
            finding = check_ssh_inspection("Windows")
        self.assertEqual(finding.status, Status.NOT_APPLICABLE)
        run.assert_not_called()

    def test_02_stable_check_id(self):
        finding, _ = self.check()
        self.assertEqual(finding.check_id, CHECK_ID)

    def test_03_four_systemd_units_checked(self):
        finding, run = self.check()
        names = [call.args[0][-1] for call in run.call_args_list if call.args[0][0] == "systemctl"]
        self.assertEqual(names, ["sshd.service", "ssh.service", "sshd.socket", "ssh.socket"])
        self.assertEqual(finding.evidence["unit.sshd.service"], "inactive")

    def test_04_active_service_observed_without_claiming_reachability(self):
        finding, _ = self.check(service="active")
        self.assertEqual(finding.status, Status.UNKNOWN)
        self.assertEqual(finding.evidence["activation_reported"], "yes")
        self.assertEqual(finding.evidence["external_reachability"], "not tested")

    def test_debian_service_activation(self):
        finding, _ = self.check(ssh_service="active")
        self.assertEqual(finding.evidence["unit.ssh.service"], "active")
        self.assertEqual(finding.evidence["activation_reported"], "yes")

    def test_05_socket_activation_without_active_service(self):
        finding, _ = self.check(sshd_socket="active")
        self.assertEqual(finding.status, Status.UNKNOWN)
        self.assertEqual(finding.evidence["activation_reported"], "yes")
        self.assertIn("socket", finding.summary)

    def test_06_debian_socket_activation(self):
        finding, _ = self.check(ssh_socket="active")
        self.assertEqual(finding.evidence["unit.ssh.socket"], "active")

    def test_07_inactive_units_not_marked_pass(self):
        finding, _ = self.check()
        self.assertEqual(finding.status, Status.UNKNOWN)
        self.assertIn("Other activation methods", finding.summary)

    def test_08_parses_effective_authentication_settings(self):
        text = "permitrootlogin prohibit-password\npasswordauthentication no\n" \
               "permitemptypasswords no\npubkeyauthentication yes\nport 2222\n"
        finding, _ = self.check(service="active", config=text)
        self.assertEqual(finding.evidence["config.passwordauthentication"], "no")
        self.assertEqual(finding.evidence["config.permitrootlogin"], "prohibit-password")
        self.assertEqual(finding.evidence["config.port"], "2222")
        self.assertEqual(finding.status, Status.UNKNOWN)

    def test_09_root_login_yes_on_active_service_warns(self):
        finding, _ = self.check(service="active", config="permitrootlogin yes\n")
        self.assertEqual(finding.status, Status.WARNING)
        self.assertIn("PermitRootLogin yes", finding.summary)

    def test_10_empty_password_yes_on_active_socket_warns(self):
        finding, _ = self.check(ssh_socket="active", config="permitemptypasswords yes\n")
        self.assertEqual(finding.status, Status.WARNING)
        self.assertIn("PermitEmptyPasswords yes", finding.summary)

    def test_11_risky_baseline_without_confirmed_activation_not_assumed_exposed(self):
        finding, _ = self.check(config="permitrootlogin yes\n")
        self.assertEqual(finding.status, Status.UNKNOWN)
        self.assertIn("PermitRootLogin yes", finding.evidence["configuration_review_flags"])

    def test_12_failed_sshd_T_yields_no_config_claim(self):
        finding, _ = self.check(service="active", config_code=255)
        self.assertEqual(finding.status, Status.UNKNOWN)
        self.assertEqual(finding.evidence["sshd_T_status"], "nonzero_exit:255")
        self.assertNotIn("config.permitrootlogin", finding.evidence)

    def test_13_sshd_T_timeout_captured(self):
        fake = collector(service="active")

        def runner(cmd):
            if cmd == ["/usr/sbin/sshd", "-T"]:
                raise subprocess.TimeoutExpired(cmd, 5)
            return fake(cmd)

        with patch(MODULE + ".shutil.which", side_effect=which), patch(MODULE + "._run", side_effect=runner):
            finding = check_ssh_inspection("Linux")
        self.assertIn("TimeoutExpired", finding.evidence["sshd_T_status"])

    def test_14_ss_timeout_is_not_crash(self):
        fake = collector()

        def runner(cmd):
            if cmd[0] == "ss":
                raise subprocess.TimeoutExpired(cmd, 5)
            return fake(cmd)

        with patch(MODULE + ".shutil.which", side_effect=which), patch(MODULE + "._run", side_effect=runner):
            finding = check_ssh_inspection("Linux")
        self.assertIn("TimeoutExpired", finding.evidence["tcp_listener_query"])

    def test_15_systemd_error_cannot_be_assumed_inactive(self):
        fake = collector()

        def runner(cmd):
            if cmd[0] == "systemctl":
                raise FileNotFoundError()
            return fake(cmd)

        with patch(MODULE + ".shutil.which", side_effect=which), patch(MODULE + "._run", side_effect=runner):
            finding = check_ssh_inspection("Linux")
        self.assertEqual(finding.status, Status.UNKNOWN)
        self.assertEqual(finding.evidence["unit.sshd.service"], "query_error:FileNotFoundError")

    def test_16_systemctl_unavailable_is_handled(self):
        def missing(name):
            return None if name == "systemctl" else which(name)
        with patch(MODULE + ".shutil.which", side_effect=missing), patch(MODULE + "._run", side_effect=collector()) as run:
            finding = check_ssh_inspection("Linux")
        self.assertEqual(finding.evidence["unit.sshd.socket"], "systemctl_unavailable")
        self.assertFalse(any(c.args[0][0] == "systemctl" for c in run.call_args_list))

    def test_17_no_sshd_in_path_does_not_claim_disabled(self):
        def missing(name):
            return None if name == "sshd" else which(name)
        with patch(MODULE + ".shutil.which", side_effect=missing), patch(MODULE + "._run", side_effect=collector()):
            finding = check_ssh_inspection("Linux")
        self.assertEqual(finding.evidence["sshd_T_status"], "sshd_not_found_in_PATH")
        self.assertEqual(finding.status, Status.UNKNOWN)

    def test_18_no_ss_available_is_not_no_listeners(self):
        def missing(name):
            return None if name == "ss" else which(name)
        with patch(MODULE + ".shutil.which", side_effect=missing), patch(MODULE + "._run", side_effect=collector()):
            finding = check_ssh_inspection("Linux")
        self.assertEqual(finding.evidence["tcp_listener_query"], "ss_unavailable")
        self.assertNotIn("candidate_tcp_listeners", finding.evidence)

    def test_19_ports_are_only_candidates_not_attributed_to_sshd(self):
        tcp = "LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\nLISTEN 0 128 [::]:22 [::]:*\n"
        finding, _ = self.check(tcp=tcp)
        self.assertIn("0.0.0.0:22", finding.evidence["candidate_tcp_listeners"])
        self.assertEqual(finding.evidence["listener_process_attribution"], "not verified")
        self.assertEqual(finding.status, Status.UNKNOWN)

    def test_20_nonstandard_port_is_observed_when_configured(self):
        tcp = "LISTEN 0 128 127.0.0.1:2222 0.0.0.0:*\n"
        finding, _ = self.check(config="port 2222\n", tcp=tcp)
        self.assertIn("127.0.0.1:2222", finding.evidence["candidate_tcp_listeners"])

    def test_21_parser_ignores_invalid_endpoints(self):
        parsed = _tcp_listeners("LISTEN 0 128 foo:abc bar\nLISTEN 0 128 [::]:99999 bar\n"
                                "ESTAB 0 0 127.0.0.1:22 xxx\n")
        self.assertEqual(parsed, [])

    def test_22_parser_handles_valid_ipv6(self):
        parsed = _tcp_listeners("LISTEN 0 128 [::]:22 [::]:*\n")
        self.assertEqual(parsed, [(22, "[::]:22")])

    def test_23_config_parser_whitelists_fields_and_bounds_ports(self):
        data = _effective_settings("secretkey do-not-store\nport 2222\nport 22\nport 22\n"
                                   "passwordauthentication yes\n")
        self.assertEqual(data["port"], "2222, 22")
        self.assertNotIn("secretkey", data)

    def test_24_empty_or_unrecognized_config_is_unverified(self):
        finding, _ = self.check(config="unexpected value\n")
        self.assertEqual(finding.evidence["sshd_T_status"], "empty_or_unrecognized_output")
        self.assertEqual(finding.status, Status.UNKNOWN)

    def test_25_all_evidence_is_json_compatible_strings(self):
        finding, _ = self.check(service="active", config="passwordauthentication yes\n")
        self.assertTrue(all(isinstance(k, str) and isinstance(v, str)
                            for k, v in finding.evidence.items()))
        self.assertIsInstance(finding.to_dict()["status"], str)

    def test_26_command_failures_are_bounded_and_do_not_crash(self):
        finding, _ = self.check(config_code=5, ss_code=7)
        self.assertEqual(finding.evidence["tcp_listener_query"], "nonzero_exit:7")
        self.assertEqual(finding.evidence["sshd_T_status"], "nonzero_exit:5")
        self.assertEqual(finding.status, Status.UNKNOWN)


if __name__ == "__main__":
    unittest.main()
