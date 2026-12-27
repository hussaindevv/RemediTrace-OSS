"""Guard the repository against accidental staging of obvious private files."""
import unittest
from tools.dev.check_staged import sensitive_reason


class GitHygieneTests(unittest.TestCase):
    def test_private_assessment(self):
        self.assertIsNotNone(sensitive_reason('assessments/a.json'))

    def test_private_nested_assessment(self):
        self.assertIsNotNone(sensitive_reason('backup-copy/assessments/b.json.sha256'))

    def test_report(self):
        self.assertIsNotNone(sensitive_reason('reports/report.pdf'))

    def test_venv(self):
        self.assertIsNotNone(sensitive_reason('.venv/lib/python3.14/foo.py'))

    def test_env_secret(self):
        self.assertIsNotNone(sensitive_reason('config/.env.production'))

    def test_private_key(self):
        self.assertIsNotNone(sensitive_reason('keys/signing.key'))

    def test_root_zip(self):
        self.assertIsNotNone(sensitive_reason('source-backup.zip'))

    def test_root_report(self):
        self.assertIsNotNone(sensitive_reason('host-report.pdf'))

    def test_session_backup(self):
        self.assertIsNotNone(sensitive_reason('gui_before_session10.py'))

    def test_normal_source(self):
        self.assertIsNone(sensitive_reason('security_evidence_reporter/gui.py'))

    def test_normal_docs(self):
        self.assertIsNone(sensitive_reason('docs/ROADMAP.md'))

    def test_example_fixture(self):
        self.assertIsNone(sensitive_reason('examples/before.json'))

    def test_env_example(self):
        self.assertIsNone(sensitive_reason('.env.example'))

    def test_windows_path(self):
        self.assertIsNotNone(sensitive_reason('reports\\client.pdf'))


if __name__ == '__main__':
    unittest.main()
