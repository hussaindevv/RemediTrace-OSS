"""Regression checks for the RemediTrace visual identity; requires no Qt GUI."""
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


class RemediTraceBrandTests(unittest.TestCase):
    def test_01_gui_has_product_name(self):
        src = (ROOT / "security_evidence_reporter/gui.py").read_text(encoding="utf-8")
        self.assertIn('setWindowTitle("RemediTrace  |  Proof Edition")', src)

    def test_02_gui_keeps_startup_fade(self):
        src = (ROOT / "security_evidence_reporter/gui.py").read_text(encoding="utf-8")
        self.assertIn('self._startup_fade_animation', src)

    def test_03_gui_keeps_proof_workflow(self):
        src = (ROOT / "security_evidence_reporter/gui.py").read_text(encoding="utf-8")
        self.assertIn('self.proof_nav', src)
        self.assertIn('self.verification_nav', src)

    def test_04_brand_icon_is_valid_png(self):
        icon = (ROOT / "assets/remeditrace-icon.png").read_bytes()
        self.assertEqual(icon[:8], b'\x89PNG\r\n\x1a\n')

    def test_05_launcher_visible_name(self):
        src = (ROOT / "release_tools/desktop.py").read_text(encoding="utf-8")
        self.assertIn('Name=RemediTrace', src)
        self.assertIn('APP_ID = "security-evidence-reporter-proof"', src)

    def test_06_release_builder_includes_new_icon(self):
        src = (ROOT / "release_tools/build.py").read_text(encoding="utf-8")
        self.assertIn('remeditrace-icon.png', src)
        self.assertIn('RemediTrace-Linux-v0.2-dev', src)

    def test_07_source_identifiers_stay_stable(self):
        src = (ROOT / "release_tools/desktop.py").read_text(encoding="utf-8")
        self.assertIn('-m security_evidence_reporter.gui', src)
        self.assertIn('X-SER-Managed=true', src)


if __name__ == "__main__":
    unittest.main()
