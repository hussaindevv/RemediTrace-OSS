"""26C.1 tests: systemd state interpretation and SSH integration."""
import subprocess
import unittest
from unittest.mock import patch

from security_evidence_reporter.checks.ssh_unit_state import observe_unit, confirmed_inactive
from security_evidence_reporter.checks.ssh import check_ssh
from security_evidence_reporter.checks.ssh_inspection import check_ssh_inspection
from security_evidence_reporter.models import Status


def result(load="loaded", active="inactive", sub="dead", code=0):
    return subprocess.CompletedProcess([], code,
        f"LoadState={load}\nActiveState={active}\nSubState={sub}\n", "")


class SSHUnitStateTests(unittest.TestCase):
    def probe(self, response):
        evidence = {}
        state = observe_unit("ssh.service", lambda cmd: response, evidence)
        return state, evidence

    def test_loaded_inactive(self):
        state, ev = self.probe(result())
        self.assertEqual(state, "inactive")
        self.assertEqual(ev["unit.ssh.service.load_state"], "loaded")

    def test_missing_distinct_from_inactive(self):
        self.assertEqual(self.probe(result("not-found"))[0], "not-found")

    def test_active(self):
        self.assertEqual(self.probe(result(active="active", sub="running"))[0], "active")

    def test_failed(self):
        self.assertEqual(self.probe(result(active="failed", sub="failed"))[0], "failed")

    def test_nonzero_refused(self):
        self.assertEqual(self.probe(result(code=1))[0], "unknown")

    def test_missing_active_inconsistent(self):
        self.assertEqual(self.probe(result("not-found", "active", "running"))[0], "unknown")

    def test_bad_load_state(self):
        self.assertEqual(self.probe(result("error"))[0], "unknown")

    def test_unfamiliar_active_state(self):
        self.assertEqual(self.probe(result(active="unexpected"))[0], "unknown")

    def test_incomplete(self):
        self.assertEqual(self.probe(subprocess.CompletedProcess([], 0, "ActiveState=inactive\n", ""))[0], "unknown")

    def test_duplicate(self):
        response = result()
        response.stdout += "ActiveState=active\n"
        self.assertEqual(self.probe(response)[0], "unknown")

    def test_timeout(self):
        def run(cmd):
            raise subprocess.TimeoutExpired(cmd, 5)
        ev = {}
        self.assertEqual(observe_unit("ssh.service", run, ev), "unknown")
        self.assertEqual(ev["unit.ssh.service"], "query_error:TimeoutExpired")

    def test_scope(self):
        self.assertTrue(confirmed_inactive(["inactive", "not-found"]))
        for states in ([], ["not-found"], ["inactive", "unknown"], ["inactive", "failed"]):
            self.assertFalse(confirmed_inactive(states))

    def test_fedora_mixed_units(self):
        def run(cmd, **kwargs):
            return result("loaded" if cmd[-1].startswith("sshd.") else "not-found")
        with patch("security_evidence_reporter.checks.ssh.shutil.which", return_value="/usr/sbin/sshd"), patch("security_evidence_reporter.checks.ssh.run_bounded", side_effect=run):
            finding = check_ssh("Linux")
        self.assertEqual(finding.status, Status.PASS)
        self.assertEqual(finding.evidence["unit.ssh.service"], "not-found")
        self.assertEqual(finding.evidence["service_state"], "inactive")

    def test_inspection_mixed_units_still_no_security_pass(self):
        def run(cmd):
            if cmd[0] == "systemctl":
                return result("loaded" if cmd[-1].startswith("sshd.") else "not-found")
            return subprocess.CompletedProcess(cmd, 0, "", "")
        with patch("security_evidence_reporter.checks.ssh_inspection.shutil.which", side_effect=lambda x: "/usr/bin/" + x), patch("security_evidence_reporter.checks.ssh_inspection._run", side_effect=run):
            finding = check_ssh_inspection("Linux")
        self.assertEqual(finding.status, Status.UNKNOWN)
        self.assertEqual(finding.evidence["unit.ssh.socket"], "not-found")
        self.assertIn("Other activation methods", finding.summary)
