"""Exercise private XDG defaults and non-destructive legacy evidence migration.

Only disposable temporary directories are touched by these tests.
"""
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from security_evidence_reporter.history import list_saved_assessments
from security_evidence_reporter.integrity import create_fingerprint
from security_evidence_reporter.migration import migrate_legacy_assessments
from security_evidence_reporter.paths import (
    assessments_directory, reports_directory, readable_assessment_directories,
    data_directory, ensure_private_directory,
)
from security_evidence_reporter.verification import list_verification_records
from security_evidence_reporter.verified_loader import load_verified

EXAMPLE = Path(__file__).resolve().parents[1] / 'examples' / 'before.json'
APP = EXAMPLE.parents[1]

class XDGStorageAndMigrationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='remeditrace-xdg-test-')
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.xdg = self.root / 'xdg'
        self.env = patch.dict(os.environ, {'XDG_DATA_HOME': str(self.xdg)})
        self.env.start()
        self.addCleanup(self.env.stop)
        self.old = self.root / 'old' / 'assessments'
        self.new = assessments_directory()
        self.sample_bytes = EXAMPLE.read_bytes()

    def source(self, name='assessment-20261105-old.json', with_sidecar=True):
        self.old.mkdir(parents=True, exist_ok=True)
        source = self.old / name
        source.write_bytes(self.sample_bytes)
        if with_sidecar:
            create_fingerprint(source)
        return source

    def test_01_absolute_xdg_paths(self):
        self.assertEqual(self.new, self.xdg / 'remeditrace' / 'assessments')
        self.assertEqual(reports_directory(), self.xdg / 'remeditrace' / 'reports')
        self.assertEqual(data_directory(), self.xdg / 'remeditrace')
        self.assertFalse(self.xdg.exists(), 'Path lookup must be side-effect free')

    def test_02_relative_xdg_is_ignored(self):
        with patch.dict(os.environ, {'XDG_DATA_HOME': 'relative/path'}):
            self.assertEqual(assessments_directory(),
                             Path.home() / '.local' / 'share' / 'remeditrace' / 'assessments')

    def test_03_private_directories(self):
        reports_directory(create=True)
        self.assertEqual(stat.S_IMODE(data_directory().stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(reports_directory().stat().st_mode), 0o700)
        self.assertFalse(assessments_directory().exists())

    def test_04_reject_symlink_root(self):
        self.xdg.mkdir()
        (self.xdg / 'remeditrace').symlink_to(self.root)
        with self.assertRaises(OSError):
            assessments_directory(create=True)

    def test_05_reject_external_directory(self):
        with self.assertRaises(ValueError):
            ensure_private_directory(self.root / 'external')

    def test_06_readthrough_prefers_new_then_old(self):
        dirs = readable_assessment_directories(self.root / 'old')
        self.assertEqual(dirs, (self.new, self.old))
        self.assertFalse(self.new.exists())

    def test_07_dryrun_makes_no_changes(self):
        source = self.source()
        snapshot = source.read_bytes()
        sidecar = Path(str(source) + '.sha256').read_bytes()
        result = migrate_legacy_assessments(self.old)
        self.assertTrue(result.dry_run)
        self.assertEqual((result.found, result.eligible, result.copied), (1, 1, 0))
        self.assertFalse(self.new.exists())
        self.assertEqual(source.read_bytes(), snapshot)
        self.assertEqual(Path(str(source) + '.sha256').read_bytes(), sidecar)

    def test_08_apply_copies_verified_bytes_no_delete(self):
        source = self.source()
        result = migrate_legacy_assessments(self.old, apply=True)
        self.assertEqual(result.copied, 1)
        dest = self.new / source.name
        self.assertEqual(dest.read_bytes(), source.read_bytes())
        self.assertEqual(Path(str(dest)+'.sha256').read_bytes(),
                         Path(str(source)+'.sha256').read_bytes())
        self.assertEqual(load_verified(dest).fingerprint_status, 'match')
        self.assertTrue(source.is_file())
        self.assertEqual(stat.S_IMODE(dest.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(self.new.stat().st_mode), 0o700)

    def test_09_repeated_copy_is_noop(self):
        self.source()
        migrate_legacy_assessments(self.old, apply=True)
        again = migrate_legacy_assessments(self.old, apply=True)
        self.assertEqual(again.already_present, 1)
        self.assertEqual(again.copied, 0)

    def test_10_name_collision_is_preserved(self):
        source = self.source()
        self.new.mkdir(parents=True)
        dest = self.new / source.name
        dest.write_bytes(b'OTHER EXISTING EVIDENCE')
        result = migrate_legacy_assessments(self.old, apply=True)
        self.assertEqual(result.conflicts, 1)
        self.assertEqual(dest.read_bytes(), b'OTHER EXISTING EVIDENCE')
        self.assertEqual(source.read_bytes(), self.sample_bytes)

    def test_11_modified_fingerprint_rejected(self):
        source = self.source()
        source.write_bytes(source.read_bytes() + b' ')
        result = migrate_legacy_assessments(self.old, apply=True)
        self.assertEqual((result.rejected, result.copied), (1, 0))
        self.assertFalse(self.new.exists())

    def test_12_invalid_json_rejected(self):
        source = self.source(with_sidecar=False)
        source.write_bytes(b'{garbled')
        result = migrate_legacy_assessments(self.old, apply=True)
        self.assertEqual(result.rejected, 1)
        self.assertFalse(self.new.exists())

    def test_13_no_sidecar_stays_legacy(self):
        source = self.source(with_sidecar=False)
        result = migrate_legacy_assessments(self.old, apply=True)
        self.assertEqual(result.copied, 1)
        target = self.new / source.name
        self.assertEqual(load_verified(target).fingerprint_status, 'missing')
        self.assertFalse(Path(str(target) + '.sha256').exists())

    def test_14_symlink_source_is_rejected(self):
        self.old.mkdir(parents=True)
        (self.old / 'assessment-evil.json').symlink_to(EXAMPLE)
        result = migrate_legacy_assessments(self.old, apply=True)
        self.assertEqual(result.rejected, 1)
        self.assertFalse(self.new.exists())

    def test_15_symlink_destination_refused(self):
        source = self.source()
        self.new.mkdir(parents=True)
        (self.new / source.name).symlink_to(EXAMPLE)
        result = migrate_legacy_assessments(self.old, apply=True)
        self.assertEqual(result.conflicts, 1)
        self.assertTrue((self.new / source.name).is_symlink())

    def test_16_same_folder_rejected(self):
        with self.assertRaises(ValueError):
            migrate_legacy_assessments(self.old, destination=self.old)

    def test_17_new_and_old_history_show_once_after_copy(self):
        self.source()
        migrate_legacy_assessments(self.old, apply=True)
        entries, skipped = list_saved_assessments((self.new, self.old))
        self.assertEqual((len(entries), skipped), (1, 0))
        self.assertEqual(entries[0].path.parent, self.new)
        records = list_verification_records((self.new, self.old))
        self.assertEqual(len(records), 1)

    def test_18_distinct_files_in_single_folder_not_deduped(self):
        self.source('assessment-20261105-a.json')
        self.source('assessment-20261105-b.json')
        entries, skipped = list_saved_assessments(self.old)
        self.assertEqual((len(entries), skipped), (2, 0))

    def test_19_conflicting_sidecar_alone_refused(self):
        source = self.source()
        self.new.mkdir(parents=True)
        (self.new / (source.name + '.sha256')).write_bytes(b'private')
        result = migrate_legacy_assessments(self.old, apply=True)
        self.assertEqual(result.conflicts, 1)
        self.assertFalse((self.new / source.name).exists())

    def test_20_cli_status_no_data_creation(self):
        result = subprocess.run([sys.executable, '-m', 'security_evidence_reporter', 'storage-status'],
                                cwd=APP, capture_output=True, text=True, env=os.environ.copy())
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(str(self.new), result.stdout)
        self.assertFalse(self.new.exists())

    def test_21_cli_migration_preview_does_not_copy(self):
        self.source()
        result = subprocess.run([sys.executable, '-m', 'security_evidence_reporter',
                                 'migrate-storage', '--from-dir', str(self.old)],
                                cwd=APP, capture_output=True, text=True, env=os.environ.copy())
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('NO WRITES', result.stdout)
        self.assertFalse(self.new.exists())

    def test_22_cli_migration_apply_copies(self):
        source = self.source()
        result = subprocess.run([sys.executable, '-m', 'security_evidence_reporter',
                                 'migrate-storage', '--from-dir', str(self.old), '--apply'],
                                cwd=APP, capture_output=True, text=True, env=os.environ.copy())
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('COPY ONLY', result.stdout)
        self.assertEqual((self.new/source.name).read_bytes(), self.sample_bytes)

    def test_23_cli_default_report_in_private_xdg(self):
        result = subprocess.run([sys.executable, '-m', 'security_evidence_reporter',
                                 'report', str(EXAMPLE)], cwd=APP,
                                capture_output=True, text=True, env=os.environ.copy())
        self.assertEqual(result.returncode, 0, result.stderr)
        path = reports_directory() / 'before.pdf'
        self.assertTrue(path.is_file())
        self.assertEqual(stat.S_IMODE(reports_directory().stat().st_mode), 0o700)

if __name__ == '__main__':
    unittest.main()
