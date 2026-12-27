"""Main CLI integration tests for policy comparison."""

import subprocess
import sys
import unittest


class MainPolicyCompareCLITests(unittest.TestCase):

    def run_cli(self, *args):
        return subprocess.run(
            [
                sys.executable,
                "-m",
                "security_evidence_reporter",
                *args,
            ],
            capture_output=True,
            text=True,
            timeout=15,
        )

    def test_main_help_lists_policy_compare(self):
        result = self.run_cli("--help")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("policy-compare", result.stdout)

    def test_policy_compare_help_is_available(self):
        result = self.run_cli("policy-compare", "--help")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("--check", result.stdout)
        self.assertIn("--expect", result.stdout)

    def test_existing_scan_help_still_works(self):
        result = self.run_cli("scan", "--help")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("--output-dir", result.stdout)


if __name__ == "__main__":
    unittest.main()
