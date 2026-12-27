"""Publication tests using disposable local evidence only."""
import hashlib
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from security_evidence_reporter import storage
from security_evidence_reporter.integrity import fingerprint_path

SAMPLE = {
    "schema_version": 1, "assessment_id": "12345678-aaaa-bbbb-cccc-abcdef000000",
    "created_at": "2026-11-26T10:00:00+00:00",
    "system": {"os": "Linux", "hostname": "fictional"}, "findings": [],
}
NAME = "assessment-20261126T100000-12345678.json"


class StoragePublicationTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.target = self.root / NAME
        self.sidecar = fingerprint_path(self.target)

    def assert_pair(self):
        raw = self.target.read_bytes()
        self.assertEqual(json.loads(raw), SAMPLE)
        self.assertEqual(self.sidecar.read_bytes(), hashlib.sha256(raw).hexdigest().encode() + b"\n")
        for path in (self.target, self.sidecar):
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)

    def test_success_exact_bytes_and_permissions(self):
        self.assertEqual(storage.save_assessment(SAMPLE, self.root), self.target)
        self.assert_pair()
        self.assertEqual(set(self.root.iterdir()), {self.target, self.sidecar})

    def test_legacy_json_not_fingerprinted_or_replaced(self):
        self.target.write_bytes(b"legacy")
        with self.assertRaises(FileExistsError):
            storage.save_assessment(SAMPLE, self.root)
        self.assertEqual(self.target.read_bytes(), b"legacy")
        self.assertFalse(self.sidecar.exists())

    def test_existing_orphan_not_replaced(self):
        self.sidecar.write_bytes(b"orphan")
        with self.assertRaises(FileExistsError):
            storage.save_assessment(SAMPLE, self.root)
        self.assertEqual(self.sidecar.read_bytes(), b"orphan")
        self.assertFalse(self.target.exists())

    def test_dangling_symlink_refused(self):
        for path in (self.target, self.sidecar):
            path.symlink_to(self.root / "missing")
            with self.assertRaises(FileExistsError):
                storage.save_assessment(SAMPLE, self.root)
            self.assertTrue(path.is_symlink())
            path.unlink()
        self.assertFalse((self.root / "missing").exists())

    def test_nonfinite_and_oversized_rejected_before_publication(self):
        with self.assertRaises(ValueError):
            storage.save_assessment(dict(SAMPLE, extra=float("nan")), self.root)
        with patch.object(storage, "MAX_HASH_BYTES", 10), self.assertRaises(ValueError):
            storage.save_assessment(SAMPLE, self.root)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_unsafe_filename_rejected(self):
        for field, value in (("assessment_id", "../escape"), ("created_at", "../../escape")):
            with self.subTest(field=field), self.assertRaises(ValueError):
                storage.save_assessment(dict(SAMPLE, **{field: value}), self.root)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_file_sync_failure_no_final_names(self):
        with patch.object(storage.os, "fsync", side_effect=OSError("synthetic")):
            with self.assertRaises(OSError):
                storage.save_assessment(SAMPLE, self.root)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_first_link_failure_cleans_temporaries(self):
        with patch.object(storage.os, "link", side_effect=OSError("synthetic")):
            with self.assertRaises(OSError):
                storage.save_assessment(SAMPLE, self.root)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_second_link_failure_keeps_only_orphan(self):
        real_link = os.link
        def link(source, target, **kwargs):
            if target == self.target:
                raise OSError("synthetic")
            return real_link(source, target, **kwargs)
        with patch.object(storage.os, "link", side_effect=link), self.assertRaises(OSError):
            storage.save_assessment(SAMPLE, self.root)
        self.assertEqual(set(self.root.iterdir()), {self.sidecar})
        self.assertEqual(len(self.sidecar.read_bytes()), 65)

    def test_directory_sync_failure_before_json(self):
        real_sync = os.fsync
        def sync(fd):
            if stat.S_ISDIR(os.fstat(fd).st_mode):
                raise OSError("synthetic")
            return real_sync(fd)
        with patch.object(storage.os, "fsync", side_effect=sync), self.assertRaises(OSError):
            storage.save_assessment(SAMPLE, self.root)
        self.assertEqual(set(self.root.iterdir()), {self.sidecar})

    def test_final_directory_sync_failure_preserves_pair(self):
        real_sync = os.fsync
        count = 0
        def sync(fd):
            nonlocal count
            if stat.S_ISDIR(os.fstat(fd).st_mode):
                count += 1
                if count == 2:
                    raise OSError("synthetic")
            return real_sync(fd)
        with patch.object(storage.os, "fsync", side_effect=sync), self.assertRaises(OSError):
            storage.save_assessment(SAMPLE, self.root)
        self.assert_pair()
        self.assertEqual(set(self.root.iterdir()), {self.target, self.sidecar})

    def interrupt_after_link(self, count):
        code = '''import os, sys, json
from pathlib import Path
from security_evidence_reporter import storage
real_link = os.link
count = 0
def link(*args, **kwargs):
    global count
    real_link(*args, **kwargs)
    count += 1
    if count == int(sys.argv[3]):
        os._exit(73)
storage.os.link = link
storage.save_assessment(json.loads(sys.argv[2]), Path(sys.argv[1]))
'''
        result = subprocess.run([sys.executable, "-c", code, str(self.root), json.dumps(SAMPLE), str(count)], timeout=10)
        self.assertEqual(result.returncode, 73)

    def test_abrupt_exit_after_fingerprint(self):
        self.interrupt_after_link(1)
        self.assertFalse(self.target.exists())
        self.assertTrue(self.sidecar.is_file())
        self.assertEqual(list(self.root.glob("assessment-*.json")), [])
        with self.assertRaises(FileExistsError):
            storage.save_assessment(SAMPLE, self.root)

    def test_abrupt_exit_after_json(self):
        self.interrupt_after_link(2)
        self.assert_pair()
        with self.assertRaises(FileExistsError):
            storage.save_assessment(SAMPLE, self.root)

    def test_concurrent_save_only_one_winner(self):
        code = '''import json, sys
from pathlib import Path
from security_evidence_reporter.storage import save_assessment
try:
    save_assessment(json.loads(sys.argv[2]), Path(sys.argv[1]))
except FileExistsError:
    sys.exit(9)
'''
        args = [sys.executable, "-c", code, str(self.root), json.dumps(SAMPLE)]
        first = subprocess.Popen(args)
        second = subprocess.Popen(args)
        try:
            self.assertEqual(sorted([first.wait(timeout=10), second.wait(timeout=10)]), [0, 9])
        finally:
            for process in (first, second):
                if process.poll() is None:
                    process.kill()
                    process.wait()
        self.assert_pair()
        self.assertEqual(set(self.root.iterdir()), {self.target, self.sidecar})


if __name__ == "__main__":
    unittest.main()
