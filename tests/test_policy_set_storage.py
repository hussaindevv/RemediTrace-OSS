"""Regression tests for reusable local policy set files."""

import json
import stat
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from security_evidence_reporter.gui import parse_gui_policy_set
from security_evidence_reporter import policy_set_storage as storage


TEXT = (
    "linux.selinux.enforcement=enforcing\n"
    "linux.disk.luks_presence=1\n"
    "linux.ssh.server_state=false"
)


class PolicySetStorageTests(unittest.TestCase):

    def setUp(self):
        self.rules = parse_gui_policy_set(TEXT)
        self.data = storage.encode_policy_set(
            self.rules, parse_gui_policy_set
        )

    def decode(self, data):
        return storage.decode_policy_set(
            data, parse_gui_policy_set
        )

    def test_round_trip_preserves_typed_policies(self):
        restored = parse_gui_policy_set(
            self.decode(self.data)
        )

        self.assertEqual(
            storage.encode_policy_set(
                restored, parse_gui_policy_set
            ),
            self.data,
        )

    def test_unsupported_schema_rejected(self):
        doc = json.loads(self.data)
        doc["schema_version"] = 999

        with self.assertRaises(ValueError):
            self.decode(json.dumps(doc).encode())

    def test_changed_policy_version_rejected(self):
        doc = json.loads(self.data)
        doc["rules"][0]["version"] = "999.0.0"

        with self.assertRaises(ValueError):
            self.decode(json.dumps(doc).encode())

    def test_invalid_expected_value_rejected(self):
        doc = json.loads(self.data)
        doc["rules"][0]["expected_value"] = "invalid"

        with self.assertRaises(ValueError):
            self.decode(json.dumps(doc).encode())

    def test_duplicate_json_keys_rejected(self):
        with self.assertRaises(ValueError):
            self.decode(b'{"format":1,"format":2}')

    def test_oversized_file_rejected(self):
        with self.assertRaises(ValueError):
            self.decode(
                b" " * (storage.MAX_FILE_BYTES + 1)
            )

    def test_save_and_load_local_file(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "policy.json"

            storage.save_policy_set(
                path, self.rules, parse_gui_policy_set
            )

            self.assertEqual(
                storage.load_policy_set(
                    path, parse_gui_policy_set
                ),
                self.decode(self.data),
            )

            self.assertEqual(
                stat.S_IMODE(path.stat().st_mode),
                0o600,
            )

    def test_existing_file_never_overwritten(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "policy.json"
            path.write_bytes(b"original contents")

            with self.assertRaises(FileExistsError):
                storage.save_policy_set(
                    path, self.rules, parse_gui_policy_set
                )

            self.assertEqual(
                path.read_bytes(), b"original contents"
            )

    def test_symlink_import_rejected(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)

            target = root / "real.json"
            target.write_bytes(self.data)

            link = root / "link.json"
            link.symlink_to(target)

            with self.assertRaises(OSError):
                storage.load_policy_set(
                    link, parse_gui_policy_set
                )


if __name__ == "__main__":
    unittest.main()
