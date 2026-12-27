"""26C.4: scanner deadline and conservative unfinished-check behavior."""
from contextlib import ExitStack
from contextvars import Context
import os
import subprocess
import sys
import time
import unittest
from unittest.mock import patch

from security_evidence_reporter import assessment, scan_budget as budget
from security_evidence_reporter import command_runner as runner
from security_evidence_reporter.check_registry import list_check_specs
from security_evidence_reporter.models import Finding, Status


def finding(spec, status=Status.PASS):
    return Finding(spec.check_id, spec.title, status, "Synthetic observation",
                   {"test_fact": "observed"}, "Test only")


class ScanBudgetTests(unittest.TestCase):
    def test_scope_restored(self):
        self.assertIsNone(budget.current_deadline())
        with budget.scan_budget(10):
            self.assertIsNotNone(budget.current_deadline())
        self.assertIsNone(budget.current_deadline())

    def test_exception_restores_scope(self):
        with self.assertRaises(RuntimeError):
            with budget.scan_budget(10):
                raise RuntimeError("test")
        self.assertIsNone(budget.current_deadline())

    def test_nested_scope_cannot_extend_parent(self):
        with patch.object(budget, "monotonic", return_value=100):
            with budget.scan_budget(10):
                with budget.scan_budget(30):
                    self.assertEqual(budget.current_deadline(), 110)
                with budget.scan_budget(2):
                    self.assertEqual(budget.current_deadline(), 102)
                self.assertEqual(budget.current_deadline(), 110)

    def test_independent_context(self):
        with budget.scan_budget(10):
            self.assertIsNone(Context().run(budget.current_deadline))

    def test_invalid_budget(self):
        for value in (True, 0, -1, 301, float("nan"), float("inf"), "30"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                with budget.scan_budget(value):
                    self.fail("Invalid budget accepted")
        self.assertIsNone(budget.current_deadline())

    @unittest.skipUnless(os.name == "posix", "POSIX command runner")
    def test_expired_budget_never_launches_command(self):
        with patch.object(budget, "monotonic", return_value=100):
            with budget.scan_budget(1):
                with patch.object(runner.time, "monotonic", return_value=102), \
                     patch.object(runner.subprocess, "Popen") as launch:
                    with self.assertRaises(subprocess.TimeoutExpired):
                        runner.run_bounded([sys.executable, "-c", "pass"])
                    launch.assert_not_called()

    @unittest.skipUnless(os.name == "posix", "POSIX command runner")
    def test_real_command_uses_shorter_shared_budget(self):
        start = time.monotonic()
        with budget.scan_budget(0.3):
            with self.assertRaises(subprocess.TimeoutExpired) as caught:
                runner.run_bounded([sys.executable, "-c", "import time; time.sleep(10)"], timeout=5)
            self.assertIsNone(caught.exception.output)
            self.assertLessEqual(caught.exception.timeout, 0.3)
            self.assertTrue(budget.budget_expired())
        self.assertLess(time.monotonic() - start, 5)

    @unittest.skipUnless(os.name == "posix", "POSIX command runner")
    def test_per_command_timeout_still_applies(self):
        with budget.scan_budget(10):
            with self.assertRaises(subprocess.TimeoutExpired) as caught:
                runner.run_bounded([sys.executable, "-c", "import time; time.sleep(20)"], timeout=0.2)
            self.assertLessEqual(caught.exception.timeout, 0.201)
            self.assertFalse(budget.budget_expired())
            result = runner.run_bounded([sys.executable, "-c", "print('ok')"])
            self.assertEqual(result.stdout, "ok\n")

    def test_completed_findings_retained_and_remaining_skipped(self):
        clock = [100.0]
        specs = list_check_specs()
        with ExitStack() as stack:
            stack.enter_context(patch.object(budget, "monotonic", side_effect=lambda: clock[0]))
            stack.enter_context(patch.object(assessment.platform, "system", return_value="Linux"))
            mocks = [stack.enter_context(patch.object(assessment, spec.function_name,
                        return_value=finding(spec))) for spec in specs]
            def slow_check(os_name):
                clock[0] = 131.0
                return finding(specs[1])
            mocks[1].side_effect = slow_check
            result = assessment.create_assessment(budget_seconds=30)
        rows = result["findings"]
        self.assertEqual(result["schema_version"], 1)
        self.assertEqual([row["check_id"] for row in rows], [spec.check_id for spec in specs])
        self.assertEqual(rows[0]["status"], "pass")
        self.assertEqual(rows[0]["evidence"], {"test_fact": "observed"})
        self.assertEqual(rows[1]["evidence"], {"scan_budget_status": "expired_during_check"})
        for row in rows[2:]:
            self.assertEqual(row["evidence"], {"scan_budget_status": "not_started"})
        self.assertTrue(all(row["status"] == "unknown" for row in rows[1:]))
        mocks[0].assert_called_once_with("Linux")
        mocks[1].assert_called_once_with("Linux")
        for mock in mocks[2:]:
            mock.assert_not_called()
        self.assertIsNone(budget.current_deadline())

    def test_expired_parent_skips_all_linux_checks(self):
        clock = [100.0]
        specs = list_check_specs()
        with ExitStack() as stack:
            stack.enter_context(patch.object(budget, "monotonic", side_effect=lambda: clock[0]))
            stack.enter_context(patch.object(assessment.platform, "system", return_value="Linux"))
            mocks = [stack.enter_context(patch.object(assessment, spec.function_name)) for spec in specs]
            with budget.scan_budget(1):
                clock[0] = 102.0
                result = assessment.create_assessment()
            for mock in mocks:
                mock.assert_not_called()
        self.assertEqual(len(result["findings"]), len(specs))
        self.assertTrue(all(row["status"] == "unknown" and row["evidence"] == {"scan_budget_status": "not_started"} for row in result["findings"]))

    def test_unsupported_platform_retains_not_applicable(self):
        clock = [100.0]
        with ExitStack() as stack:
            stack.enter_context(patch.object(budget, "monotonic", side_effect=lambda: clock[0]))
            stack.enter_context(patch.object(assessment.platform, "system", return_value="Windows"))
            for spec in list_check_specs():
                stack.enter_context(patch.object(assessment, spec.function_name,
                    return_value=finding(spec, Status.NOT_APPLICABLE)))
            with budget.scan_budget(1):
                clock[0] = 102.0
                result = assessment.create_assessment()
        self.assertTrue(all(row["status"] == "not_applicable" for row in result["findings"]))

    def test_programming_error_not_hidden(self):
        spec = list_check_specs()[0]
        with patch.object(assessment, spec.function_name, side_effect=RuntimeError("bug")), \
             patch.object(assessment.platform, "system", return_value="Linux"):
            with self.assertRaisesRegex(RuntimeError, "bug"):
                assessment.create_assessment()
        self.assertIsNone(budget.current_deadline())


if __name__ == "__main__":
    unittest.main()
