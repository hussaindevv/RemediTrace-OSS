"""Tests for styled Qt text context menus."""

import unittest
from unittest.mock import MagicMock, patch

from PySide6.QtWidgets import QLineEdit, QPlainTextEdit

from security_evidence_reporter.gui import (
    ModernContextLineEdit,
    ModernContextPlainTextEdit,
    _MODERN_CONTEXT_MENU_STYLE,
    _show_modern_context_menu,
)


class ContextMenuTests(unittest.TestCase):

    def test_correct_widget_inheritance(self):
        self.assertTrue(
            issubclass(ModernContextLineEdit, QLineEdit)
        )
        self.assertTrue(
            issubclass(ModernContextPlainTextEdit, QPlainTextEdit)
        )

    def test_modern_menu_style(self):
        self.assertIn("QMenu::item:selected", _MODERN_CONTEXT_MENU_STYLE)
        self.assertIn("border-radius", _MODERN_CONTEXT_MENU_STYLE)
        self.assertIn("#101f35", _MODERN_CONTEXT_MENU_STYLE)

    def test_standard_menu_actions_are_preserved(self):
        editor = MagicMock()
        event = MagicMock()
        menu = editor.createStandardContextMenu.return_value

        _show_modern_context_menu(editor, event)

        editor.createStandardContextMenu.assert_called_once_with()
        menu.setStyleSheet.assert_called_once_with(
            _MODERN_CONTEXT_MENU_STYLE
        )
        menu.exec.assert_called_once_with(
            event.globalPos.return_value
        )
        menu.deleteLater.assert_called_once()

    def test_both_controls_delegate_context_menu(self):
        editor = object()
        event = object()

        with patch(
            "security_evidence_reporter.gui._show_modern_context_menu"
        ) as show:
            ModernContextLineEdit.contextMenuEvent(editor, event)
            ModernContextPlainTextEdit.contextMenuEvent(
                editor, event
            )

        self.assertEqual(show.call_count, 2)


if __name__ == "__main__":
    unittest.main()
