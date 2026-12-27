"""Session 20: release hygiene and desktop launcher regression tests."""

import os
import sys
import subprocess
import json
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from release_tools.build import build_release, source_files, ARCHIVE_TOP
from release_tools.install import install as install_source_release
from release_tools.desktop import (
    DESKTOP_FILENAME, install_desktop, uninstall_desktop,
    make_desktop_entry, quote_exec_word, validate_project,
)


class LinuxPackagingTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name) / "my app project"
        self.data_home = Path(self.temporary.name) / "xdg data"
        (self.root / ".venv" / "bin").mkdir(parents=True)
        (self.root / "security_evidence_reporter" / "checks").mkdir(parents=True)
        (self.root / "examples").mkdir()
        (self.root / "release_tools").mkdir()
        (self.root / "assets").mkdir()
        (self.root / "security_evidence_reporter" / "__init__.py").write_text("")
        (self.root / "security_evidence_reporter" / "gui.py").write_text("print('hello')")
        (self.root / "security_evidence_reporter" / "checks" / "ssh.py").write_text("CHECK = 1\n")
        for file in ("before.json", "after.json"):
            (self.root / "examples" / file).write_text('{"demo": true}\n')
        for file in ("__init__.py", "desktop.py", "install.py"):
            (self.root / "release_tools" / file).write_text("# test file\n")
        for file in ("requirements-linux.txt", "RELEASE-README.txt",
                     "THIRD-PARTY-NOTICES.txt"):
            (self.root / "release_tools" / file).write_text("# test file\n")
        (self.root / "assets" / "ser-icon.svg").write_text('<svg xmlns="http://www.w3.org/2000/svg"/>')
        venv_python = self.root / ".venv" / "bin" / "python"
        venv_python.write_text("#!/bin/sh\nexit 0\n")
        venv_python.chmod(0o755)
        subprocess.run(["git", "init", "-q", str(self.root)], check=True)
        tracked = [str(path.relative_to(self.root)) for path in source_files(self.root).values()]
        subprocess.run(["git", "-C", str(self.root), "add", "--", *tracked], check=True)
        subprocess.run(["git", "-C", str(self.root), "-c", "user.name=Test Fixture",
                        "-c", "user.email=fixture@example.invalid", "commit", "-qm", "fixture"],
                       check=True)

    def test_01_desktop_entry_uses_project_environment(self):
        with patch.object(sys, "platform", "linux"):
            entry = make_desktop_entry(self.root)
        self.assertIn("-m security_evidence_reporter.gui", entry)
        self.assertIn("TryExec=", entry)
        self.assertIn("Path=", entry)
        self.assertIn("Terminal=false", entry)
        self.assertIn("X-SER-Managed=true", entry)
        self.assertIn("ser-icon.svg", entry)

    def test_02_exec_path_with_spaces_is_quoted(self):
        with patch.object(sys, "platform", "linux"):
            entry = make_desktop_entry(self.root)
        self.assertIn(f'Exec="{self.root / ".venv" / "bin" / "python"}" -m', entry)

    def test_03_reserved_exec_characters_are_escaped(self):
        escaped = quote_exec_word('/home/user/Test $"`%.venv/bin/python')
        self.assertIn("%%", escaped)
        self.assertNotIn('Test $"', escaped)
        self.assertTrue(escaped.startswith('"') and escaped.endswith('"'))

    def test_04_install_and_remove_only_launcher(self):
        with patch.object(sys, "platform", "linux"):
            installed = install_desktop(self.root, self.data_home)
        self.assertTrue(installed.is_file())
        self.assertTrue(os.access(installed, os.X_OK))
        self.assertTrue(uninstall_desktop(self.data_home))
        self.assertFalse(installed.exists())
        self.assertTrue((self.root / "security_evidence_reporter" / "gui.py").exists())
        self.assertFalse(uninstall_desktop(self.data_home))

    def test_05_wont_overwrite_unknown_launcher(self):
        target = self.data_home / "applications" / DESKTOP_FILENAME
        target.parent.mkdir(parents=True)
        target.write_text("[Desktop Entry]\nName=Someone Else\n")
        with patch.object(sys, "platform", "linux"):
            with self.assertRaises(RuntimeError):
                install_desktop(self.root, self.data_home)
        self.assertIn("Someone Else", target.read_text())
        with self.assertRaises(RuntimeError):
            uninstall_desktop(self.data_home)

    def test_06_reject_symlink_launcher(self):
        target = self.data_home / "applications" / DESKTOP_FILENAME
        target.parent.mkdir(parents=True)
        target.symlink_to(self.root / "assets" / "ser-icon.svg")
        with patch.object(sys, "platform", "linux"):
            with self.assertRaises(RuntimeError):
                install_desktop(self.root, self.data_home)
        with self.assertRaises(RuntimeError):
            uninstall_desktop(self.data_home)

    def test_07_reject_broken_environment(self):
        (self.root / ".venv" / "bin" / "python").unlink()
        with patch.object(sys, "platform", "linux"):
            with self.assertRaises(FileNotFoundError):
                validate_project(self.root)

    def test_08_release_collects_only_allowlisted_files(self):
        (self.root / "assessments").mkdir()
        (self.root / "reports").mkdir()
        (self.root / "assessments" / "private.json").write_text("SECRET")
        (self.root / "reports" / "proof.pdf").write_text("PDF")
        (self.root / "security_evidence_reporter" / "__pycache__").mkdir()
        (self.root / "security_evidence_reporter" / "__pycache__" / "secret.pyc").write_bytes(b"secret")
        files = source_files(self.root)
        self.assertIn("security_evidence_reporter/gui.py", files)
        self.assertIn("security_evidence_reporter/checks/ssh.py", files)
        self.assertIn("examples/before.json", files)
        self.assertIn("install.py", files)
        self.assertNotIn("assessments/private.json", files)
        self.assertNotIn("reports/proof.pdf", files)
        self.assertNotIn("security_evidence_reporter/__pycache__/secret.pyc", files)

    def test_09_build_zip_is_valid_and_doesnt_include_evidence(self):
        output = Path(self.temporary.name) / "release.zip"
        path, digest = build_release(self.root, output)
        self.assertEqual(path, output.resolve())
        self.assertEqual(len(digest), 64)
        with zipfile.ZipFile(path) as archive:
            self.assertIsNone(archive.testzip())
            names = archive.namelist()
            self.assertTrue(all(n.startswith(f"{ARCHIVE_TOP}/") for n in names))
            self.assertIn(f"{ARCHIVE_TOP}/install.py", names)
            self.assertIn(f"{ARCHIVE_TOP}/THIRD-PARTY-NOTICES.txt", names)
            self.assertIn(f"{ARCHIVE_TOP}/security_evidence_reporter/gui.py", names)
            self.assertFalse(any("assessments/" in n or "reports/" in n or ".venv" in n
                                 or "__pycache__" in n or ".pyc" in n for n in names))

    def test_10_same_source_produces_reproducible_release(self):
        first, digest_one = build_release(self.root, Path(self.temporary.name) / "one.zip")
        second, digest_two = build_release(self.root, Path(self.temporary.name) / "two.zip")
        self.assertEqual(digest_one, digest_two)
        self.assertEqual(first.read_bytes(), second.read_bytes())

    def test_11_reject_symlink_into_release(self):
        (self.root / "security_evidence_reporter" / "checks" / "suspicious.py").symlink_to(
            self.root / "security_evidence_reporter" / "gui.py"
        )
        with self.assertRaises(ValueError):
            source_files(self.root)

    def test_12_missing_demo_file_fails_cleanly(self):
        (self.root / "examples" / "before.json").unlink()
        with self.assertRaises(FileNotFoundError):
            source_files(self.root)

    def test_13_release_has_no_user_project_tests_or_backups(self):
        (self.root / "tests").mkdir()
        (self.root / "tests" / "test_private.py").write_text("hi")
        (self.root / "gui_backup.py").write_text("backup")
        path, _ = build_release(self.root, Path(self.temporary.name) / "test.zip")
        with zipfile.ZipFile(path) as archive:
            names = "\n".join(archive.namelist())
        self.assertNotIn("test_private.py", names)
        self.assertNotIn("gui_backup.py", names)

    def test_14_installer_reuses_existing_environment(self):
        (self.root / "requirements-linux.txt").write_text("# mock requirements\n")
        with patch.object(sys, "platform", "linux"):
            with patch.dict(os.environ, {"XDG_DATA_HOME": str(self.data_home)}):
                path = install_source_release(self.root, skip_deps=True)
        self.assertTrue(path.is_file())
        self.assertTrue(uninstall_desktop(self.data_home))

    def test_committed_release_excludes_untracked_and_modified_files(self):
        (self.root / "security_evidence_reporter" / "private_backup.py").write_text("PRIVATE")
        (self.root / "examples" / "before.json").write_text("PRIVATE")
        path, _ = build_release(self.root, Path(self.temporary.name) / "snapshot.zip")
        with zipfile.ZipFile(path) as archive:
            self.assertNotIn(f"{ARCHIVE_TOP}/security_evidence_reporter/private_backup.py",
                             archive.namelist())
            self.assertEqual(archive.read(f"{ARCHIVE_TOP}/examples/before.json"),
                             b'{"demo": true}\n')
            manifest = json.loads(archive.read(f"{ARCHIVE_TOP}/release-manifest.json"))
            self.assertEqual(len(manifest["source_commit"]), 40)

    def test_committed_project_license_and_notice_are_packaged(self):
        for name in ("LICENSE", "NOTICE"):
            (self.root / name).write_text(f"fixture {name}\n")
        subprocess.run(["git", "-C", str(self.root), "add", "--", "LICENSE", "NOTICE"], check=True)
        subprocess.run(["git", "-C", str(self.root), "-c", "user.name=Test Fixture",
                        "-c", "user.email=fixture@example.invalid", "commit", "-qm", "license fixture"], check=True)
        self.assertIn("LICENSE", source_files(self.root))
        self.assertIn("NOTICE", source_files(self.root))
        path, _ = build_release(self.root, Path(self.temporary.name) / "licensed.zip")
        with zipfile.ZipFile(path) as archive:
            for name in ("LICENSE", "NOTICE"):
                self.assertEqual(archive.read(f"{ARCHIVE_TOP}/{name}"), f"fixture {name}\n".encode())

    def test_15_installer_is_in_release(self):
        path, _ = build_release(self.root, Path(self.temporary.name) / "test.zip")
        with zipfile.ZipFile(path) as archive:
            self.assertIn(f"{ARCHIVE_TOP}/release_tools/desktop.py", archive.namelist())
            self.assertIn(f"{ARCHIVE_TOP}/requirements-linux.txt", archive.namelist())
            self.assertIn(f"{ARCHIVE_TOP}/README.txt", archive.namelist())


if __name__ == "__main__":
    unittest.main()
