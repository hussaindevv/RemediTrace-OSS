"""Real subprocess tests using synthetic local Python commands only."""
import os
import subprocess
import sys
import time
import unittest

from security_evidence_reporter.command_runner import OutputLimitExceeded, run_bounded


@unittest.skipUnless(os.name == "posix", "POSIX command runner")
class CommandRunnerTests(unittest.TestCase):
    def run_code(self, code, **kwargs):
        return run_bounded([sys.executable, "-c", code], **kwargs)

    def test_stdout_stderr(self):
        result = self.run_code("import sys; print('out'); print('err', file=sys.stderr)")
        self.assertEqual((result.returncode, result.stdout, result.stderr), (0, "out\n", "err\n"))

    def test_nonzero_retained(self):
        result = self.run_code("import sys; print('error', file=sys.stderr); sys.exit(7)")
        self.assertEqual((result.returncode, result.stderr), (7, "error\n"))

    def test_exact_combined_limit(self):
        result = self.run_code("import os; os.write(1,b'a'*32); os.write(2,b'b'*32)", max_output_bytes=64)
        self.assertEqual(len(result.stdout) + len(result.stderr), 64)

    def test_stdout_over_limit(self):
        with self.assertRaises(OutputLimitExceeded):
            self.run_code("import os; os.write(1,b'x'*65536)", max_output_bytes=128)

    def test_stderr_over_limit(self):
        with self.assertRaises(OutputLimitExceeded):
            self.run_code("import os; os.write(2,b'x'*65536)", max_output_bytes=128)

    def test_combined_over_limit(self):
        with self.assertRaises(OutputLimitExceeded):
            self.run_code("import os; os.write(1,b'x'*40); os.write(2,b'y'*40)", max_output_bytes=64)

    def test_timeout_no_partial_output(self):
        start = time.monotonic()
        with self.assertRaises(subprocess.TimeoutExpired) as caught:
            self.run_code("import time; print('partial', flush=True); time.sleep(20)", timeout=0.3)
        self.assertIsNone(caught.exception.output)
        self.assertLess(time.monotonic() - start, 5)

    def test_closed_pipes_still_timeout(self):
        with self.assertRaises(subprocess.TimeoutExpired):
            self.run_code("import os,time; os.close(1); os.close(2); time.sleep(20)", timeout=0.3)

    def test_descendant_holding_pipes(self):
        start = time.monotonic()
        with self.assertRaises(subprocess.TimeoutExpired):
            self.run_code("import subprocess,sys; subprocess.Popen([sys.executable,'-c','import time; time.sleep(20)'])", timeout=0.5)
        self.assertLess(time.monotonic() - start, 5)

    def test_invalid_utf8_refused(self):
        with self.assertRaises(UnicodeError):
            self.run_code("import os; os.write(1,b'\\xff')")

    def test_no_stdin_and_literal_arguments(self):
        result = run_bounded([sys.executable, "-c", "import sys; print(sys.stdin.read()== ''); print(sys.argv[1])", "a; echo b"])
        self.assertEqual(result.stdout, "True\na; echo b\n")

    def test_invalid_arguments(self):
        for args in ("echo x", [], [""], ["echo", "x\0y"]):
            with self.subTest(args=args), self.assertRaises(ValueError):
                run_bounded(args)
        for kw in ({"timeout": 0}, {"timeout": float("nan")}, {"max_output_bytes": True}, {"max_output_bytes": 0}):
            with self.subTest(kw=kw), self.assertRaises(ValueError):
                self.run_code("pass", **kw)

    def test_missing_executable(self):
        with self.assertRaises(FileNotFoundError):
            run_bounded(["/nonexistent-remeditrace-test-executable"])

    def test_both_pipes_large_complete(self):
        result = self.run_code("import os; os.write(1,b'a'*90000); os.write(2,b'b'*90000)")
        self.assertEqual((len(result.stdout), len(result.stderr)), (90000,90000))

    def test_fixed_locale(self):
        self.assertEqual(self.run_code("import os; print(os.environ['LC_ALL'])").stdout, "C\n")


if __name__ == "__main__":
    unittest.main()
