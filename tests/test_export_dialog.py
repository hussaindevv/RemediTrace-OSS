"""Export mode selection without touching assessment or report files."""
import os
import unittest
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
from PySide6.QtCore import Qt, QPoint
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QDialog
from security_evidence_reporter.export_dialog import ExportModeDialog, choose_export_mode


class ExportDialogTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.dialog = ExportModeDialog()
        self.addCleanup(self.dialog.deleteLater)
        self.addCleanup(self.dialog.close)

    def test_shareable_default(self):
        self.assertTrue(self.dialog.is_shareable())
        self.assertEqual(self.dialog.shareable_card.property("chosen"), "true")
        self.assertFalse(self.dialog.full_card.radio.isChecked())

    def test_full_selection_exclusive(self):
        self.dialog.full_card.radio.click()
        self.assertFalse(self.dialog.is_shareable())
        self.assertEqual(self.dialog.full_card.property("chosen"), "true")
        self.assertEqual(self.dialog.shareable_card.property("chosen"), "false")

    def test_card_click_selects(self):
        QTest.mouseClick(self.dialog.full_card, Qt.MouseButton.LeftButton, pos=QPoint(3, 3))
        self.assertFalse(self.dialog.is_shareable())

    def test_cancel_and_accept(self):
        self.dialog.cancel_button.click()
        self.assertEqual(self.dialog.result(), QDialog.DialogCode.Rejected)
        self.dialog.export_button.click()
        self.assertEqual(self.dialog.result(), QDialog.DialogCode.Accepted)

    def test_escape_rejects(self):
        QTest.keyClick(self.dialog, Qt.Key.Key_Escape)
        self.assertEqual(self.dialog.result(), QDialog.DialogCode.Rejected)

    def test_dispatch_returns_three_distinct_results(self):
        for accepted, mode, expected in ((False, True, None), (True, True, True), (True, False, False)):
            with self.subTest(accepted=accepted, mode=mode), patch("security_evidence_reporter.export_dialog.ExportModeDialog") as factory:
                instance = factory.return_value
                instance.exec.return_value = QDialog.DialogCode.Accepted if accepted else QDialog.DialogCode.Rejected
                instance.is_shareable.return_value = mode
                self.assertIs(choose_export_mode(comparison=True), expected)
                factory.assert_called_once_with(None, comparison=True)
                instance.deleteLater.assert_called_once()


if __name__ == "__main__":
    unittest.main()
