"""Tests for headless saved-policy execution."""

import contextlib
import io
import json
import subprocess
import sys
import unittest

from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch

from security_evidence_reporter import live_policy_file_cli as cli
from security_evidence_reporter import live_policy_set_cli as batch
from security_evidence_reporter.policy_set_parser import (
    parse_gui_policy_set,
)
from security_evidence_reporter.policy_set_storage import (
    save_policy_set,
)


TEXT = (
    "linux.selinux.enforcement=enforcing\n"
    "linux.disk.luks_presence=1"
)


class LivePolicyFileTests(unittest.TestCase):

    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)

        self.path = Path(directory.name) / "policy.json"
        self.rules = parse_gui_policy_set(TEXT)

        save_policy_set(
            self.path,
            self.rules,
            parse_gui_policy_set,
        )

    def invoke(self, path):
        output = io.StringIO()
        errors = io.StringIO()

        with (
            contextlib.redirect_stdout(output),
            contextlib.redirect_stderr(errors),
        ):
            code = cli.main(["--file", str(path)])

        return code, output.getvalue(), errors.getvalue()

    def test_file_preserves_desktop_policy_identity(self):
        with patch.object(
            cli, "run_rules", return_value=0
        ) as run:
            code, output, errors = self.invoke(self.path)

        self.assertEqual(code, 0, errors)
        run.assert_called_once()

        actual = run.call_args.args[0]

        self.assertEqual(
            tuple(actual),
            tuple(self.rules),
        )

    def test_missing_file_refused_before_scan(self):
        with patch.object(cli, "run_rules") as run:
            code, output, errors = self.invoke(
                self.path.parent / "missing.json"
            )

        self.assertEqual(code, 2)
        run.assert_not_called()
        self.assertIn("No scan started", errors)

    def test_corrupt_file_refused_before_scan(self):
        self.path.write_text("{invalid", encoding="utf-8")

        with patch.object(cli, "run_rules") as run:
            code, output, errors = self.invoke(self.path)

        self.assertEqual(code, 2)
        run.assert_not_called()

    def test_unsupported_schema_refused(self):
        document = json.loads(self.path.read_text())
        document["schema_version"] = 999
        self.path.write_text(json.dumps(document))

        with patch.object(cli, "run_rules") as run:
            code, output, errors = self.invoke(self.path)

        self.assertEqual(code, 2)
        run.assert_not_called()

    def test_changed_policy_identity_refused(self):
        document = json.loads(self.path.read_text())
        document["rules"][0]["policy_id"] = "changed"
        self.path.write_text(json.dumps(document))

        with patch.object(cli, "run_rules") as run:
            code, output, errors = self.invoke(self.path)

        self.assertEqual(code, 2)
        run.assert_not_called()

    def test_saved_policies_evaluated_in_one_scan(self):
        def fake_scan(rules):
            return SimpleNamespace(evaluations=[
                SimpleNamespace(
                    policy_id=rule.policy_id,
                    version=rule.version,
                    status=SimpleNamespace(value=status),
                )
                for rule, status in zip(
                    rules, ("pass", "not_evaluated")
                )
            ])

        with patch.object(
            batch,
            "capture_live_preview",
            side_effect=fake_scan,
        ) as scanner:
            code, output, errors = self.invoke(self.path)

        self.assertEqual(code, 0, errors)
        scanner.assert_called_once()
        self.assertIn("PASS", output)
        self.assertIn("NOT_EVALUATED", output)

    def test_main_command_without_gui_imports(self):
        script = """
import sys
import runpy
from importlib.abc import MetaPathFinder

class BlockGUI(MetaPathFinder):
    def find_spec(self, fullname, path=None, target=None):
        if (
            fullname.startswith("PySide6")
            or fullname == "security_evidence_reporter.gui"
        ):
            raise ImportError("GUI dependency blocked")
        return None

sys.meta_path.insert(0, BlockGUI())
sys.argv = [
    "security_evidence_reporter",
    "policy-live-file",
    "--help",
]
runpy.run_module(
    "security_evidence_reporter",
    run_name="__main__",
)
"""

        result = subprocess.run(
            [sys.executable, "-c", script],
            capture_output=True,
            text=True,
            timeout=15,
        )

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("--file", result.stdout)


if __name__ == "__main__":
    unittest.main()
