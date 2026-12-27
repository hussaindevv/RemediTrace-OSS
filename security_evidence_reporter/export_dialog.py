"""Branded, keyboard-accessible selection for PDF export; no evidence access."""
from PySide6.QtCore import QEvent, Qt
from PySide6.QtWidgets import (
    QButtonGroup, QDialog, QFrame, QHBoxLayout, QLabel, QPushButton,
    QRadioButton, QVBoxLayout,
)

_STYLE = """
QDialog#exportModeDialog { background: #f3f6f8; color: #172b3d; }
QLabel#exportEyebrow { color: #52746e; font-size: 11px; font-weight: 700; }
QLabel#exportHeading { color: #172b3d; font-size: 25px; font-weight: 750; }
QLabel#exportIntro { color: #526477; font-size: 13px; }
QFrame#exportModeCard { background: #ffffff; border: 2px solid #d6e0e7; border-radius: 12px; }
QFrame#exportModeCard[chosen="true"] { background: #eef7f4; border: 2px solid #5c9588; }
QFrame#exportModeCard:hover { border-color: #5c9588; }
QFrame#exportModeCard[radioFocus="true"] { border: 2px solid #28564f; }
QRadioButton#exportOption { background: transparent; color: #17324d; font-size: 15px; font-weight: 700; spacing: 9px; padding: 3px; border: 1px solid transparent; }
QRadioButton#exportOption:focus { border: 1px solid transparent; outline: none; }
QRadioButton#exportOption::indicator { width: 16px; height: 16px; border: 1px solid #8096a2; border-radius: 9px; background: #ffffff; }
QRadioButton#exportOption::indicator:checked { width: 16px; height: 16px; border: 1px solid #32675e; border-radius: 9px; background: #32675e; }
QLabel#exportDetail { color: #526477; background: transparent; font-size: 12px; }
QLabel#exportNotice { color: #526477; background: #e7edf1; border-radius: 8px; padding: 11px; font-size: 12px; }
QPushButton#exportCancel { background: #ffffff; color: #354b5c; border: 1px solid #cbd7df; border-radius: 8px; padding: 10px 18px; font-weight: 650; }
QPushButton#exportContinue { background: #28564f; color: #ffffff; border: 1px solid #28564f; border-radius: 8px; padding: 10px 20px; font-weight: 700; }
QPushButton#exportCancel:hover { background: #eaf0f3; }
QPushButton#exportContinue:hover { background: #346b61; }
QPushButton#exportCancel:focus, QPushButton#exportContinue:focus { border: 2px solid #64988c; }
"""


def _label(text, name, *, wrap=False):
    label = QLabel(text)
    label.setObjectName(name)
    label.setTextFormat(Qt.TextFormat.PlainText)
    label.setWordWrap(wrap)
    return label


class ExportModeCard(QFrame):
    def __init__(self, title, description, parent=None):
        super().__init__(parent)
        self.setObjectName("exportModeCard")
        self.setProperty("chosen", "false")
        self.setProperty("radioFocus", "false")
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(14, 11, 14, 13)
        layout.setSpacing(5)
        self.radio = QRadioButton(title)
        self.radio.setObjectName("exportOption")
        self.radio.setAccessibleDescription(description)
        layout.addWidget(self.radio)
        detail = _label(description, "exportDetail", wrap=True)
        detail.setIndent(28)
        detail.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
        layout.addWidget(detail)
        self.radio.toggled.connect(self._selection_changed)
        self.radio.installEventFilter(self)

    def eventFilter(self, watched, event):
        # Keep keyboard focus visible on the whole card, not around its title.
        if watched is self.radio and event.type() in (QEvent.Type.FocusIn, QEvent.Type.FocusOut):
            self.setProperty("radioFocus", "true" if event.type() == QEvent.Type.FocusIn else "false")
            self.style().unpolish(self)
            self.style().polish(self)
            self.update()
        return super().eventFilter(watched, event)

    def _selection_changed(self, checked):
        self.setProperty("chosen", "true" if checked else "false")
        self.style().unpolish(self)
        self.style().polish(self)
        self.update()

    def mousePressEvent(self, event):
        if event.button() == Qt.MouseButton.LeftButton:
            self.radio.setChecked(True)
            self.radio.setFocus(Qt.FocusReason.MouseFocusReason)
            event.accept()
        else:
            super().mousePressEvent(event)


class ExportModeDialog(QDialog):
    """Native window controls, explicit export choice, safe default."""
    def __init__(self, parent=None, *, comparison=False):
        super().__init__(parent)
        self.setObjectName("exportModeDialog")
        self.setWindowTitle("Export report | RemediTrace")
        self.setModal(True)
        self.setMinimumWidth(480)
        self.setStyleSheet(_STYLE)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 22, 24, 22)
        layout.setSpacing(12)
        layout.addWidget(_label("REMEDITRACE  /  PROOF EDITION", "exportEyebrow"))
        layout.addWidget(_label("Export comparison" if comparison else "Export report", "exportHeading"))
        layout.addWidget(_label("Choose the level of detail appropriate for your recipient.", "exportIntro", wrap=True))
        self.shareable_card = ExportModeCard(
            "Shareable summary", "Limited disclosure. Includes recorded statuses and counts; omits private source identifiers and raw evidence.", self)
        self.full_card = ExportModeCard(
            "Full evidence report", "Detailed technical documentation. May include private system information, source hashes and raw evidence.", self)
        self.group = QButtonGroup(self)
        self.group.setExclusive(True)
        self.group.addButton(self.shareable_card.radio)
        self.group.addButton(self.full_card.radio)
        layout.addWidget(self.shareable_card)
        layout.addWidget(self.full_card)
        self.shareable_card.radio.setChecked(True)
        layout.addWidget(_label("Review every PDF before sharing. Shareable reports still reveal security posture and may contain export-time metadata.", "exportNotice", wrap=True))
        actions = QHBoxLayout()
        actions.addStretch()
        self.cancel_button = QPushButton("Cancel")
        self.cancel_button.setObjectName("exportCancel")
        self.cancel_button.setAutoDefault(False)
        self.cancel_button.clicked.connect(self.reject)
        self.export_button = QPushButton("Export PDF")
        self.export_button.setObjectName("exportContinue")
        self.export_button.setDefault(True)
        self.export_button.clicked.connect(self.accept)
        actions.addWidget(self.cancel_button)
        actions.addWidget(self.export_button)
        layout.addLayout(actions)
        self.setTabOrder(self.shareable_card.radio, self.full_card.radio)
        self.setTabOrder(self.full_card.radio, self.cancel_button)
        self.setTabOrder(self.cancel_button, self.export_button)
        self.resize(540, self.sizeHint().height())
        self.shareable_card.radio.setFocus()

    def is_shareable(self):
        return self.shareable_card.radio.isChecked()


def choose_export_mode(parent=None, *, comparison=False):
    dialog = ExportModeDialog(parent, comparison=comparison)
    try:
        if dialog.exec() != QDialog.DialogCode.Accepted:
            return None
        return dialog.is_shareable()
    finally:
        dialog.deleteLater()
