"""RemediTrace - Proof Edition | Offline security evidence dashboard."""

import json
import sys
from datetime import datetime, timezone
from uuid import uuid4
from pathlib import Path

from PySide6.QtCore import QObject, QRunnable, QThreadPool, QThread, Qt, QUrl, Signal, QPointF, QTimer, QPropertyAnimation, QEasingCurve
from PySide6.QtGui import QBrush, QColor, QDesktopServices, QPalette, QPainter, QPen, QIcon, QPixmap
from PySide6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QComboBox,
    QFrame,
    QGraphicsOpacityEffect,
    QListView,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMessageBox,
    QPlainTextEdit,
    QStackedWidget,
    QPushButton,
    QScrollArea,
    QStyle,
    QStyleOptionViewItem,
    QStyledItemDelegate,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from security_evidence_reporter.assessment import create_assessment
from security_evidence_reporter.finding_explanation import explain_finding
from security_evidence_reporter.observation_panel import ObservationPanel
from security_evidence_reporter.signed_evidence_panel import SignedEvidencePanel
from security_evidence_reporter.history import (
    list_saved_assessments,
    load_saved_assessment,
)
from security_evidence_reporter.comparison_summary import build_comparison_summary
from security_evidence_reporter.fact_policy import PolicyRule
from security_evidence_reporter.scanner_policy_preview import capture_live_preview
from security_evidence_reporter.live_policy_validation import (
    LiveExpectationError,
    policy_expectation_help,
    validate_live_rules,
)
from security_evidence_reporter.policy_timeline_cli import FACT_IDS, parse_expected
from security_evidence_reporter.verified_policy_timeline import compare_saved_policy_timeline
from security_evidence_reporter.comparison_report import generate_comparison_pdf
from security_evidence_reporter.report import generate_pdf
from security_evidence_reporter.export_dialog import choose_export_mode
from security_evidence_reporter.shareable_report import (
    generate_shareable_pdf, generate_shareable_comparison_pdf,
)
from security_evidence_reporter.storage import save_assessment
from security_evidence_reporter.paths import (
    assessments_directory, reports_directory, readable_assessment_directories,
)
from security_evidence_reporter.integrity import verify_fingerprint
from security_evidence_reporter.verified_loader import load_verified
from security_evidence_reporter.guidance import build_guidance, format_guidance
from security_evidence_reporter.proof_bundle import create_proof_bundle, verify_proof_bundle
from security_evidence_reporter.verification import (
    export_verification_record,
    list_verification_records,
    inspect_assessment,
    run_safe_tamper_demo,
)



from security_evidence_reporter.policy_set_parser import parse_gui_policy_set



# Modern right-click menus for RemediTrace text controls.
_MODERN_CONTEXT_MENU_STYLE = """
    QMenu {
        background-color: #101f35;
        color: #e5f7ff;
        border: 1px solid #315575;
        border-radius: 10px;
        padding: 7px;
        font-family: "DejaVu Sans";
        font-size: 12px;
    }

    QMenu::item {
        background: transparent;
        color: #e5f7ff;
        border-radius: 6px;
        padding: 9px 32px 9px 15px;
        margin: 2px 3px;
        min-width: 160px;
    }

    QMenu::item:selected {
        background-color: #194a63;
        color: #78f4eb;
    }

    QMenu::item:disabled {
        color: #71869d;
    }

    QMenu::separator {
        height: 1px;
        background-color: #29445e;
        margin: 6px 12px;
    }
"""


def _show_modern_context_menu(editor, event):
    """Preserve Qt's native text actions with modern styling."""
    menu = editor.createStandardContextMenu()

    if menu is None:
        return

    menu.setStyleSheet(_MODERN_CONTEXT_MENU_STYLE)

    try:
        menu.exec(event.globalPos())
    finally:
        menu.deleteLater()


class ModernContextPlainTextEdit(QPlainTextEdit):
    """Text editor with RemediTrace-styled context menu."""

    def contextMenuEvent(self, event):
        _show_modern_context_menu(self, event)


class ModernContextLineEdit(QLineEdit):
    """Single-line input with RemediTrace-styled context menu."""

    def contextMenuEvent(self, event):
        _show_modern_context_menu(self, event)



POLICY_FRIENDLY_NAMES = {
    "linux.selinux.enforcement": "SELinux mode",
    "linux.disk.luks_presence": "LUKS device count",
    "linux.firewalld.service": "Firewall service",
    "linux.firewalld.runtime_zones": "Active firewall zones",
    "linux.ssh.server_state": "SSH server activation",
    "linux.ssh.exposure_configuration": "SSH exposure observation",
}


def policy_details_toggle_label(visible):
    """Describe the next action for the technical details button."""
    return (
        "Hide technical details"
        if visible else "Show technical details"
    )


def policy_result_rows(rules, changes):
    """Turn verified policy outcomes into conservative display rows."""
    if not rules:
        raise ValueError("No policies selected")

    by_id = {}

    for change in changes:
        if change.policy_id in by_id:
            raise ValueError("Duplicate policy result")
        by_id[change.policy_id] = change

    if set(by_id) != {rule.policy_id for rule in rules}:
        raise ValueError("Policy results do not match selected rules")

    rows = []

    for rule in rules:
        change = by_id[rule.policy_id]
        before = str(change.before_status).upper()
        after = str(change.after_status).upper()

        valid = {"PASS", "FAIL", "NOT_EVALUATED"}

        if before not in valid or after not in valid:
            raise ValueError("Unexpected policy status")

        if after == "NOT_EVALUATED":
            explanation = "Later evidence insufficient"
        elif before == "NOT_EVALUATED":
            explanation = "Earlier evidence insufficient"
        elif before == after == "PASS":
            explanation = "Matched expectation both times"
        elif before == after == "FAIL":
            explanation = "Did not match either time"
        elif before == "FAIL" and after == "PASS":
            explanation = "Now matches expectation"
        elif before == "PASS" and after == "FAIL":
            explanation = "No longer matches expectation"
        else:
            explanation = "Rule outcome changed"

        rows.append((
            POLICY_FRIENDLY_NAMES.get(
                rule.check_id, rule.check_id
            ),
            before,
            after,
            explanation,
        ))

    return rows


def format_policy_results_copy(rows):
    """Format displayed outcomes without raw evidence or machine paths."""
    if not rows:
        raise ValueError("No results to copy")

    lines = [
        "RemediTrace - Historical Policy Outcome Summary",
        "",
    ]

    for name, before, after, explanation in rows:
        lines.append(f"{name}: {before} -> {after}")
        lines.append(f"  {explanation}")

    lines.extend([
        "",
        "Results match user-defined policy expectations only.",
        "They do not establish remediation or certify security.",
        "SHA-256 consistency is not origin authentication.",
        "Machine identity is not cryptographically verified.",
    ])

    return "\n".join(lines)


def update_policy_visual_results(view, rules=None, changes=None):
    """Keep the display consistent without touching saved evidence."""
    table = getattr(view, "policy_results_table", None)

    if table is None:
        return

    table.setRowCount(0)
    view._policy_summary_rows = ()

    hint = getattr(view, "policy_results_hint", None)
    toggle = getattr(view, "policy_details_toggle", None)
    copy_button = getattr(view, "policy_copy_button", None)

    if rules is None or changes is None:
        table.hide()
        if copy_button is not None:
            copy_button.setEnabled(False)
        if hint is not None:
            hint.setText(
                "Choose two assessments and preview a policy "
                "to see a readable before/after comparison."
            )
        if toggle is not None:
            toggle.setChecked(True)
            toggle.setText("Hide technical details")
        return

    rows = policy_result_rows(rules, changes)
    table.setRowCount(len(rows))

    colors = {
        "PASS": "#15803d",
        "FAIL": "#b91c1c",
        "NOT_EVALUATED": "#64748b",
    }

    for index, values in enumerate(rows):
        for column, value in enumerate(values):
            item = QTableWidgetItem(value)

            if column in (1, 2):
                item.setForeground(
                    QBrush(QColor(colors[value]))
                )
                font = item.font()
                font.setBold(True)
                item.setFont(font)

            table.setItem(index, column, item)

        table.setRowHeight(index, 48)

    table.show()
    view._policy_summary_rows = tuple(rows)

    if copy_button is not None:
        copy_button.setEnabled(True)

    header_height = table.horizontalHeader().height()
    desired_height = header_height + (48 * len(rows)) + 12
    table.setFixedHeight(max(120, min(350, desired_height)))

    scroll = getattr(view, "compare_scroll_area", None)
    if scroll is not None:
        scroll.ensureWidgetVisible(table, 0, 24)

    if hint is not None:
        latest = [row[2] for row in rows]
        matched = latest.count("PASS")
        mismatched = latest.count("FAIL")
        unavailable = latest.count("NOT_EVALUATED")

        hint.setText(
            f"Latest assessment: {matched} matched, "
            f"{mismatched} did not match, "
            f"{unavailable} not evaluated across {len(rows)} rules. "
            "Results do not certify security."
        )

    if toggle is not None:
        toggle.setChecked(False)
        toggle.setText("Show technical details")


def evaluate_live_policy_rows(rules):
    """Evaluate fresh observations against explicit user expectations."""
    rules = tuple(rules)

    if not 1 <= len(rules) <= 6:
        raise ValueError("Invalid policy count")

    preview = capture_live_preview(list(rules))
    evaluations = tuple(preview.evaluations)

    if len(evaluations) != len(rules):
        raise ValueError("Unexpected evaluation count")

    valid = {"pass", "fail", "not_evaluated"}
    rows = []

    by_id = {}
    for evaluation in evaluations:
        if evaluation.policy_id in by_id:
            raise ValueError("Duplicate policy result")
        by_id[evaluation.policy_id] = evaluation
    if set(by_id) != {rule.policy_id for rule in rules}:
        raise ValueError("Policy result identity mismatch")

    for rule in rules:
        evaluation = by_id[rule.policy_id]
        if (
            evaluation.policy_id != rule.policy_id
            or evaluation.version != rule.version
        ):
            raise ValueError("Policy identity mismatch")

        status = evaluation.status.value

        if status not in valid:
            raise ValueError("Unexpected evaluation status")

        expected = rule.expected_value

        if isinstance(expected, bool):
            expected_label = "true" if expected else "false"
        else:
            expected_label = str(expected)

        rows.append((
            POLICY_FRIENDLY_NAMES.get(
                rule.check_id, rule.check_id
            ),
            expected_label,
            status.upper(),
        ))

    return tuple(rows)


class LivePolicySignals(QObject):
    completed = Signal(object)


class LivePolicyJob(QRunnable):
    """Perform the read-only scan outside the desktop UI thread."""

    def __init__(self, rules, revision):
        super().__init__()
        self.rules = tuple(rules)
        self.revision = revision
        self.signals = LivePolicySignals()

    def run(self):
        try:
            rows = evaluate_live_policy_rows(self.rules)
        except Exception:
            # Never send exception details or private paths to the GUI.
            self.signals.completed.emit((self.revision, None))
        else:
            self.signals.completed.emit((self.revision, rows))


PROJECT_ROOT = Path(__file__).resolve().parent.parent
BRAND_ICON = PROJECT_ROOT / "assets" / "remeditrace-icon.png"
STATUS_COLORS = {
    "pass": "#16a34a",
    "fail": "#dc2626",
    "warning": "#b45309",
    "unknown": "#64748b",
    "not_applicable": "#64748b",
}

FINGERPRINT_LABELS = {
    "match": ("SHA-256 MATCH", "#15803d"),
    "mismatch": ("HASH MISMATCH", "#dc2626"),
    "missing": ("NO FINGERPRINT", "#64748b"),
    "invalid_manifest": ("INVALID HASH", "#dc2626"),
    "unreadable": ("UNREADABLE", "#dc2626"),
}


class CleanSelectionDelegate(QStyledItemDelegate):
    """Keep row highlighting but remove the native cell focus rectangle.

    Keyboard navigation stays available: only the painted focus box is hidden.
    """

    def paint(self, painter, option, index):
        clean_option = QStyleOptionViewItem(option)
        clean_option.state &= ~QStyle.StateFlag.State_HasFocus
        super().paint(painter, clean_option, index)


class VerificationSelectionDelegate(QStyledItemDelegate):
    """Neutral selection that preserves status colors on Fedora/KDE."""

    def paint(self, painter, option, index):
        clean_option = QStyleOptionViewItem(option)
        clean_option.state &= ~QStyle.StateFlag.State_HasFocus
        if clean_option.state & QStyle.StateFlag.State_Selected:
            clean_option.palette.setColor(
                QPalette.ColorRole.Highlight, QColor("#e7effa")
            )
            foreground = index.data(Qt.ItemDataRole.ForegroundRole)
            if isinstance(foreground, QBrush):
                clean_option.palette.setBrush(
                    QPalette.ColorRole.HighlightedText, foreground
                )
        super().paint(painter, clean_option, index)


class ModernComboBox(QComboBox):
    """Teal-accented picker with a clean, theme-independent popup.

    KDE can give non-editable combo boxes native popup colors and beveled
    arrow buttons, even when the surrounding dashboard uses Qt stylesheets.
    Using Fusion plus a real QListView avoids that mismatch.
    """

    def __init__(self, parent=None):
        super().__init__(parent)
        self._popup_open = False
        self.setMaxVisibleItems(9)
        self.setMinimumHeight(44)

        view = QListView(self)
        view.setObjectName("assessmentPopupList")
        view.setAlternatingRowColors(False)
        view.setUniformItemSizes(True)
        view.setSpacing(2)
        view.setMouseTracking(True)
        view.setVerticalScrollMode(QAbstractItemView.ScrollMode.ScrollPerPixel)
        view.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        view.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        view.setItemDelegate(CleanSelectionDelegate(view))

        # Explicit colors on the view *and* its native popup container prevent
        # the black top/bottom bands seen with KDE's dark system palette.
        colors = view.palette()
        colors.setColor(QPalette.ColorRole.Base, QColor("#ffffff"))
        colors.setColor(QPalette.ColorRole.AlternateBase, QColor("#ffffff"))
        colors.setColor(QPalette.ColorRole.Text, QColor("#17324d"))
        colors.setColor(QPalette.ColorRole.Highlight, QColor("#d9f7ee"))
        colors.setColor(QPalette.ColorRole.HighlightedText, QColor("#12434a"))
        view.setPalette(colors)
        view.viewport().setPalette(colors)
        view.viewport().setAutoFillBackground(True)
        view.setStyleSheet("""
            QListView#assessmentPopupList {
                background: #ffffff; color: #17324d; border: none;
                outline: none; padding: 5px;
                selection-background-color: #d9f7ee;
                selection-color: #12434a;
            }
            QListView#assessmentPopupList::item {
                color: #17324d; background: #ffffff;
                border: none; border-radius: 6px; padding: 9px 12px;
            }
            QListView#assessmentPopupList::item:hover:!selected {
                background: #edf9f6;
            }
            QListView#assessmentPopupList::item:selected {
                background: #d9f7ee; color: #12434a; border: none;
            }
            QListView#assessmentPopupList QScrollBar:vertical {
                width: 10px; background: #f1f5f9; border: none;
            }
            QListView#assessmentPopupList QScrollBar::handle:vertical {
                background: #b8cbd5; min-height: 28px; border-radius: 5px;
            }
            QListView#assessmentPopupList QScrollBar::handle:vertical:hover {
                background: #7caeb8;
            }
            QListView#assessmentPopupList QScrollBar::add-line:vertical,
            QListView#assessmentPopupList QScrollBar::sub-line:vertical {
                height: 0; background: transparent; border: none;
            }
            QListView#assessmentPopupList QScrollBar::add-page:vertical,
            QListView#assessmentPopupList QScrollBar::sub-page:vertical {
                background: transparent;
            }
        """)
        self.setView(view)

        popup = view.window()
        popup.setObjectName("assessmentPopupContainer")
        popup_palette = popup.palette()
        popup_palette.setColor(QPalette.ColorRole.Window, QColor("#ffffff"))
        popup_palette.setColor(QPalette.ColorRole.Base, QColor("#ffffff"))
        popup_palette.setColor(QPalette.ColorRole.Text, QColor("#17324d"))
        popup.setPalette(popup_palette)
        popup.setAutoFillBackground(True)
        popup.setStyleSheet("""
            QFrame#assessmentPopupContainer {
                background: #ffffff;
                border: 1px solid #cadce7;
                border-radius: 9px;
            }
        """)

        self.currentIndexChanged.connect(self._update_tooltip)

    def _update_tooltip(self, _index):
        self.setToolTip(self.currentText() or "Select a saved assessment")

    def showPopup(self):
        self._popup_open = True
        self.update()
        super().showPopup()

    def hidePopup(self):
        super().hidePopup()
        self._popup_open = False
        self.update()

    def paintEvent(self, event):
        """Draw a crisp chevron over the arrowless Qt combo-button area."""
        super().paintEvent(event)
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        pen = QPen(QColor("#0f766e") if self._popup_open else QColor("#5a7388"))
        pen.setWidthF(2.2)
        pen.setCapStyle(Qt.PenCapStyle.RoundCap)
        pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
        painter.setPen(pen)
        x, y = float(self.width() - 21), float(self.height()) / 2.0
        if self._popup_open:
            painter.drawLine(QPointF(x - 5, y + 2), QPointF(x, y - 3))
            painter.drawLine(QPointF(x, y - 3), QPointF(x + 5, y + 2))
        else:
            painter.drawLine(QPointF(x - 5, y - 2), QPointF(x, y + 3))
            painter.drawLine(QPointF(x, y + 3), QPointF(x + 5, y - 2))
        painter.end()


class ScanWorker(QThread):
    """Perform the existing read-only scan outside the UI thread."""

    completed = Signal(dict, str)
    failed = Signal(str)

    def run(self):
        try:
            assessment = create_assessment()
            path = save_assessment(assessment, assessments_directory(create=True))
            self.completed.emit(assessment, str(path))
        except Exception as exc:
            self.failed.emit(f"{type(exc).__name__}: {exc}")


class SecurityDashboard(QMainWindow):
    def __init__(self):
        super().__init__()
        self.worker = None
        self.assessment = None
        self.assessment_path = None
        self.findings = []
        self.stat_numbers = {}
        self.history_entries = []
        self.comparison_result = None
        self.compare_before_data = None
        self.compare_after_data = None
        self.compare_rows = []
        self.compare_numbers = {}
        self.compare_is_demo = False
        self.verification_records = []
        self.verification_numbers = {}
        self.guidance_items = []
        self.proof_pending_capture = None
        self.proof_pair = None
        self._proof_snapshots = None
        self._overview_snapshot = None
        self._comparison_snapshots = None
        self.proof_last_package = None
        self.proof_initialized = False
        self.proof_waiting_for_followup = False

        self.setWindowTitle("RemediTrace  |  Proof Edition")
        if BRAND_ICON.is_file():
            self.setWindowIcon(QIcon(str(BRAND_ICON)))
        self.resize(1160, 790)
        self.setMinimumSize(880, 610)
        self.build_ui()
        self.apply_styles()

        # Animate the main content once when the desktop window first opens.
        # The effect is removed afterward to avoid ongoing rendering overhead.
        self._startup_fade_played = False
        self._startup_fade_effect = None
        self._startup_fade_animation = None

    def make_label(self, text, name=None, wrap=False):
        label = QLabel(text)
        label.setTextFormat(Qt.TextFormat.PlainText)
        if name:
            label.setObjectName(name)
        label.setWordWrap(wrap)
        return label

    def make_stat(self, heading, hint, color):
        card = QFrame()
        card.setObjectName("statCard")
        layout = QVBoxLayout(card)
        layout.setContentsMargins(18, 13, 18, 13)
        layout.setSpacing(2)

        layout.addWidget(self.make_label(heading, "statHeading"))
        number = self.make_label("—", "statNumber")
        number.setStyleSheet(f"color: {color};")
        layout.addWidget(number)
        layout.addWidget(self.make_label(hint, "statHint"))
        self.stat_numbers[heading] = number
        return card

    def build_ui(self):
        root = QWidget()
        root.setObjectName("root")
        self.setCentralWidget(root)
        root_layout = QHBoxLayout(root)
        root_layout.setContentsMargins(0, 0, 0, 0)
        root_layout.setSpacing(0)

        sidebar = QFrame()
        sidebar.setObjectName("sidebar")
        sidebar.setFixedWidth(240)
        side = QVBoxLayout(sidebar)
        side.setContentsMargins(24, 30, 24, 28)
        side.setSpacing(11)
        # Compact brand lockup; icon is the approved logo on a navy tile.
        brand_row = QHBoxLayout()
        brand_row.setSpacing(10)
        brand_icon = QLabel()
        brand_icon.setObjectName("brandIcon")
        brand_icon.setFixedSize(53, 53)
        if BRAND_ICON.is_file():
            brand_pixmap = QPixmap(str(BRAND_ICON))
            brand_icon.setPixmap(brand_pixmap.scaled(
                53, 53, Qt.AspectRatioMode.KeepAspectRatio,
                Qt.TransformationMode.SmoothTransformation
            ))
        brand_row.addWidget(brand_icon)
        brand_words = QVBoxLayout()
        brand_words.setSpacing(2)
        brand_words.addWidget(self.make_label("RemediTrace", "brandName"))
        brand_words.addWidget(self.make_label("PROOF EDITION", "brandEdition"))
        brand_row.addLayout(brand_words)
        brand_row.addStretch()
        side.addLayout(brand_row)
        side.addSpacing(30)
        side.addWidget(self.make_label("WORKSPACE", "sideCaption"))
        self.overview_nav = QPushButton("●   Overview")
        self.overview_nav.setObjectName("sideNavActive")
        self.overview_nav.clicked.connect(lambda: self.navigate(0))
        side.addWidget(self.overview_nav)
        self.history_nav = QPushButton("◷   Assessment history")
        self.history_nav.setObjectName("sideNav")
        self.history_nav.clicked.connect(lambda: self.navigate(1))
        side.addWidget(self.history_nav)
        self.compare_nav = QPushButton("⇄   Before / After")
        self.compare_nav.setObjectName("sideNav")
        self.compare_nav.clicked.connect(lambda: self.navigate(2))
        side.addWidget(self.compare_nav)
        self.verification_nav = QPushButton("◇   Evidence verification")
        self.verification_nav.setObjectName("sideNav")
        self.verification_nav.clicked.connect(lambda: self.navigate(3))
        side.addWidget(self.verification_nav)
        self.guidance_nav = QPushButton("✦   Remediation guide")
        self.guidance_nav.setObjectName("sideNav")
        self.guidance_nav.clicked.connect(lambda: self.navigate(4))
        side.addWidget(self.guidance_nav)
        self.proof_nav = QPushButton("▣   Guided proof")
        self.proof_nav.setObjectName("sideNav")
        self.proof_nav.clicked.connect(lambda: self.navigate(5))
        side.addWidget(self.proof_nav)
        side.addSpacing(22)
        side.addWidget(self.make_label("EVIDENCE WORKFLOW", "sideCaption"))
        for text in ("01  Collect findings", "02  Review evidence", "03  Export report"):
            side.addWidget(self.make_label(text, "sideStep"))
        side.addStretch()
        side.addWidget(self.make_label("LOCAL FIRST", "sideCaption"))
        side.addWidget(self.make_label(
            "Scans run on this computer. JSON/PDF evidence stays local in your private user-data folder.",
            "sideNote", True,
        ))
        side.addSpacing(12)
        side.addWidget(self.make_label("REMEDITRACE  /  LINUX MVP", "sideFooter"))
        root_layout.addWidget(sidebar)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        main = QWidget()
        main.setObjectName("mainArea")
        content = QVBoxLayout(main)
        content.setContentsMargins(32, 27, 32, 25)
        content.setSpacing(17)

        topline = QHBoxLayout()
        topline.addWidget(self.make_label("SECURITY / OVERVIEW", "eyebrow"))
        topline.addStretch()
        topline.addWidget(self.make_label("●  OFFLINE  •  READ-ONLY", "offlineBadge"))
        content.addLayout(topline)

        hero = QFrame()
        hero.setObjectName("hero")
        hero_layout = QVBoxLayout(hero)
        hero_layout.setContentsMargins(28, 22, 28, 24)
        hero_layout.setSpacing(9)
        hero_layout.addWidget(self.make_label("Evidence, not assumptions.", "heroTitle"))
        hero_layout.addWidget(self.make_label(
            "Capture specific security conditions, review what was observed, "
            "and keep the assessment as local evidence.", "heroBody", True,
        ))
        action_row = QHBoxLayout()
        self.scan_button = QPushButton("Run security scan")
        self.scan_button.setObjectName("primaryButton")
        self.scan_button.setMinimumHeight(43)
        self.scan_button.clicked.connect(self.start_scan)
        action_row.addWidget(self.scan_button)
        action_row.addStretch()
        hero_layout.addLayout(action_row)
        content.addWidget(hero)

        cards = QHBoxLayout()
        cards.setSpacing(11)
        for heading, hint, color in (
            ("CHECKS", "Total findings", "#0f172a"),
            ("PASS", "Narrow conditions", "#15803d"),
            ("ATTENTION", "Warnings / failures", "#b45309"),
            ("UNVERIFIED", "Unknown / N/A", "#64748b"),
        ):
            cards.addWidget(self.make_stat(heading, hint, color))
        content.addLayout(cards)

        heading_row = QHBoxLayout()
        headings = QVBoxLayout()
        headings.setSpacing(3)
        headings.addWidget(self.make_label("Selected assessment", "sectionTitle"))
        self.scan_status = self.make_label("No scan has been run in this window.", "sectionHint")
        headings.addWidget(self.scan_status)
        heading_row.addLayout(headings)
        heading_row.addStretch()

        self.guidance_button = QPushButton("View guidance")
        self.guidance_button.setObjectName("secondaryButton")
        self.guidance_button.setEnabled(False)
        self.guidance_button.clicked.connect(self.open_guidance_for_selected)
        heading_row.addWidget(self.guidance_button)

        self.json_button = QPushButton("Open JSON")
        self.json_button.setObjectName("secondaryButton")
        self.json_button.setEnabled(False)
        self.json_button.clicked.connect(self.open_json)
        heading_row.addWidget(self.json_button)

        self.pdf_button = QPushButton("Export PDF")
        self.pdf_button.setObjectName("secondaryButton")
        self.pdf_button.setEnabled(False)
        self.pdf_button.clicked.connect(lambda checked=False: self.choose_pdf_mode())
        heading_row.addWidget(self.pdf_button)
        content.addLayout(heading_row)

        self.table = QTableWidget(0, 3)
        self.table.setObjectName("findingsTable")
        self.table.setHorizontalHeaderLabels(["Security control", "Status", "Observation"])
        self.table.verticalHeader().setVisible(False)
        self.table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Fixed)
        self.table.setColumnWidth(1, 115)
        self.table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setShowGrid(False)
        self.table.setWordWrap(True)
        self.table.setMinimumHeight(228)
        self.table.setAlternatingRowColors(True)
        self.table.setMouseTracking(True)
        self.table.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self.table.setItemDelegate(CleanSelectionDelegate(self.table))
        self.table.setVerticalScrollMode(
            QAbstractItemView.ScrollMode.ScrollPerPixel
        )
        self.table.horizontalHeader().setHighlightSections(False)

        # KDE dark themes may otherwise paint alternating rows almost black.
        # Give the overview its own explicit readable palette, like History.
        palette = self.table.palette()
        palette.setColor(QPalette.ColorRole.Base, QColor("#ffffff"))
        palette.setColor(QPalette.ColorRole.AlternateBase, QColor("#f3f8fc"))
        palette.setColor(QPalette.ColorRole.Text, QColor("#24364a"))
        palette.setColor(QPalette.ColorRole.Highlight, QColor("#d9f7ee"))
        palette.setColor(QPalette.ColorRole.HighlightedText, QColor("#12434a"))
        self.table.setPalette(palette)

        self.table.itemSelectionChanged.connect(self.show_selected_finding)
        content.addWidget(self.table)

        detail = QFrame()
        detail.setObjectName("detailCard")
        detail_layout = QVBoxLayout(detail)
        detail_layout.setContentsMargins(18, 15, 18, 17)
        detail_layout.setSpacing(9)
        inspector_header = QHBoxLayout()
        inspector_header.setSpacing(10)
        inspector_header.addWidget(
            self.make_label("EVIDENCE INSPECTOR", "detailHeading")
        )
        inspector_header.addStretch()
        self.inspector_status = self.make_label("NO SELECTION", "inspectorBadge")
        inspector_header.addWidget(self.inspector_status)
        self.copy_button = QPushButton("Copy evidence")
        self.copy_button.setObjectName("copyButton")
        self.copy_button.setEnabled(False)
        self.copy_button.clicked.connect(self.copy_selected_evidence)
        inspector_header.addWidget(self.copy_button)
        detail_layout.addLayout(inspector_header)
        self.selected_finding_label = self.make_label(
            "Select a security check to inspect the supporting evidence.",
            "selectedFinding", True,
        )
        detail_layout.addWidget(self.selected_finding_label)
        detail_layout.addWidget(self.make_label("RESULT EXPLANATION", "detailHeading"))
        self.finding_explanation_label = self.make_label(
            "Select a finding to see its recorded limitations.",
            "historyDescription", True,
        )
        detail_layout.addWidget(self.finding_explanation_label)
        self.selected_evidence_json = None
        self.evidence_view = QPlainTextEdit()
        self.evidence_view.setObjectName("evidenceView")
        self.evidence_view.setReadOnly(True)
        self.evidence_view.setMinimumHeight(118)
        self.evidence_view.setPlainText("Run a scan, then select a finding to inspect its evidence.")
        detail_layout.addWidget(self.evidence_view)
        content.addWidget(detail)

        self.path_label = self.make_label("No assessment saved yet.", "pathText", True)
        content.addWidget(self.path_label)

        # Verification is separate from the finding's security PASS/UNKNOWN.
        integrity_row = QHBoxLayout()
        self.integrity_label = self.make_label("FINGERPRINT: NO ASSESSMENT", "integrityStatus")
        integrity_row.addWidget(self.integrity_label)
        integrity_row.addStretch()
        self.verify_button = QPushButton("Verify fingerprint")
        self.verify_button.setObjectName("secondaryButton")
        self.verify_button.setEnabled(False)
        self.verify_button.clicked.connect(lambda _checked=False: self.verify_current_fingerprint())
        integrity_row.addWidget(self.verify_button)
        content.addLayout(integrity_row)
        content.addWidget(self.make_label(
            "A PASS verifies only the specific condition tested. "
            "This assessment does not certify the system as secure.",
            "disclaimer", True,
        ))

        scroll.setWidget(main)

        # Four application pages; existing pages and their indices are preserved.
        self.pages = QStackedWidget()
        self.pages.addWidget(scroll)
        self.pages.addWidget(self.build_history_page())
        self.pages.addWidget(self.build_compare_page())
        self.pages.addWidget(self.build_verification_page())
        self.pages.addWidget(self.build_guidance_page())
        self.pages.addWidget(self.build_proof_page())
        root_layout.addWidget(self.pages, 1)
        self.refresh_history()
        self.refresh_compare_choices()
        self.refresh_verification()
        self.refresh_guidance()
        self.refresh_proof_choices()

    def build_proof_page(self):
        """Guided scan -> review -> rescan -> compare -> export workflow."""
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        page = QWidget()
        page.setObjectName("mainArea")
        content = QVBoxLayout(page)
        content.setContentsMargins(32, 27, 32, 25)
        content.setSpacing(16)

        top = QHBoxLayout()
        top.addWidget(self.make_label("EVIDENCE / GUIDED PROOF", "eyebrow"))
        top.addStretch()
        top.addWidget(self.make_label("●  LOCAL WORKFLOW", "offlineBadge"))
        content.addLayout(top)
        content.addWidget(self.make_label("Guided proof workflow", "historyTitle"))
        content.addWidget(self.make_label(
            "Capture a baseline, review findings and manually change configurations "
            "if appropriate, rescan, and package what changed. No system changes are made by this workflow.",
            "historyDescription", True,
        ))

        selection_row = QHBoxLayout()
        selection_row.setSpacing(12)
        before_card, self.proof_before = self.make_compare_selector(
            "01  BASELINE", "Choose an older saved scan or capture a new baseline."
        )
        after_card, self.proof_after = self.make_compare_selector(
            "03  FOLLOW-UP", "Choose a newer scan made after your review."
        )
        selection_row.addWidget(before_card, 1)
        selection_row.addWidget(after_card, 1)
        content.addLayout(selection_row)

        step1 = QFrame()
        step1.setObjectName("proofStepCard")
        s1 = QVBoxLayout(step1)
        s1.setContentsMargins(19, 15, 19, 15)
        s1.addWidget(self.make_label("STEP 1  •  Capture your baseline", "proofStepTitle"))
        s1.addWidget(self.make_label(
            "The initial scan records current conditions; it does not make them safe.",
            "historyDescription", True,
        ))
        buttons = QHBoxLayout()
        self.proof_scan_before = QPushButton("Capture new baseline")
        self.proof_scan_before.setObjectName("proofPrimaryButton")
        self.proof_scan_before.clicked.connect(lambda: self.proof_capture("before"))
        buttons.addWidget(self.proof_scan_before)
        buttons.addStretch()
        s1.addLayout(buttons)
        content.addWidget(step1)

        step2 = QFrame()
        step2.setObjectName("proofStepCard")
        s2 = QVBoxLayout(step2)
        s2.setContentsMargins(19, 15, 19, 15)
        s2.addWidget(self.make_label("STEP 2  •  Review and make changes manually", "proofStepTitle"))
        s2.addWidget(self.make_label(
            "Read the baseline guidance. Review suggested actions yourself; "
            "the application never runs remediation commands.", "historyDescription", True,
        ))
        actions2 = QHBoxLayout()
        self.proof_review_button = QPushButton("Review baseline guidance")
        self.proof_review_button.setObjectName("proofSecondaryButton")
        self.proof_review_button.clicked.connect(self.proof_review_baseline)
        actions2.addWidget(self.proof_review_button)
        actions2.addStretch()
        s2.addLayout(actions2)
        content.addWidget(step2)

        step3 = QFrame()
        step3.setObjectName("proofStepCard")
        s3 = QVBoxLayout(step3)
        s3.setContentsMargins(19, 15, 19, 15)
        s3.addWidget(self.make_label("STEP 3  •  Capture follow-up evidence", "proofStepTitle"))
        s3.addWidget(self.make_label(
            "After your review or manual change, scan again to record the new conditions.",
            "historyDescription", True,
        ))
        actions3 = QHBoxLayout()
        self.proof_scan_after = QPushButton("Run follow-up scan")
        self.proof_scan_after.setObjectName("proofPrimaryButton")
        self.proof_scan_after.clicked.connect(lambda: self.proof_capture("after"))
        actions3.addWidget(self.proof_scan_after)
        actions3.addStretch()
        s3.addLayout(actions3)
        content.addWidget(step3)

        step4 = QFrame()
        step4.setObjectName("proofStepCard")
        s4 = QVBoxLayout(step4)
        s4.setContentsMargins(19, 15, 19, 15)
        s4.addWidget(self.make_label("STEP 4  •  Compare observed findings", "proofStepTitle"))
        action4 = QHBoxLayout()
        self.proof_compare_button = QPushButton("Compare selected scans")
        self.proof_compare_button.setObjectName("proofSecondaryButton")
        self.proof_compare_button.clicked.connect(self.proof_compare)
        action4.addWidget(self.proof_compare_button)
        self.proof_open_compare_button = QPushButton("Detailed comparison")
        self.proof_open_compare_button.setObjectName("proofSecondaryButton")
        self.proof_open_compare_button.clicked.connect(self.proof_open_comparison)
        action4.addWidget(self.proof_open_compare_button)
        action4.addStretch()
        s4.addLayout(action4)
        self.proof_compare_summary = self.make_label(
            "Select a baseline and a later follow-up scan to compare observations.",
            "proofFeedback", True,
        )
        s4.addWidget(self.proof_compare_summary)
        content.addWidget(step4)

        step5 = QFrame()
        step5.setObjectName("proofStepCard")
        s5 = QVBoxLayout(step5)
        s5.setContentsMargins(19, 15, 19, 15)
        s5.addWidget(self.make_label("STEP 5  •  Export a local proof package", "proofStepTitle"))
        s5.addWidget(self.make_label(
            "The ZIP includes both original JSON snapshots, available fingerprints, "
            "a comparison JSON, PDF, README and a file-hash manifest.",
            "historyDescription", True,
        ))
        action5 = QHBoxLayout()
        self.proof_export_button = QPushButton("Export proof ZIP")
        self.proof_export_button.setObjectName("proofPrimaryButton")
        self.proof_export_button.setEnabled(False)
        self.proof_export_button.clicked.connect(self.proof_export)
        action5.addWidget(self.proof_export_button)
        self.proof_verify_button = QPushButton("Verify last ZIP")
        self.proof_verify_button.setObjectName("proofSecondaryButton")
        self.proof_verify_button.setEnabled(False)
        self.proof_verify_button.clicked.connect(self.proof_verify_last)
        action5.addWidget(self.proof_verify_button)
        action5.addStretch()
        s5.addLayout(action5)
        content.addWidget(step5)

        self.proof_feedback = self.make_label(
            "Ready. Existing scans can be selected without running a new scan.",
            "proofFeedback", True,
        )
        content.addWidget(self.proof_feedback)
        content.addWidget(self.make_label(
            "A ZIP manifest and SHA-256 fingerprints provide local consistency checks, "
            "not a signed chain of custody. A status improvement does not establish "
            "verified remediation or overall system security.", "disclaimer", True,
        ))
        content.addStretch()
        self.proof_before.currentIndexChanged.connect(self.proof_selection_changed)
        self.proof_after.currentIndexChanged.connect(self.proof_selection_changed)
        scroll.setWidget(page)
        return scroll

    def refresh_proof_choices(self, selected_role=None, selected_path=None):
        """List valid, non-mismatched scans and preserve deliberate selections."""
        old_before = self.proof_before.currentData()
        old_after = self.proof_after.currentData()
        try:
            entries, _ = list_saved_assessments(readable_assessment_directories(PROJECT_ROOT), limit=100)
        except OSError as exc:
            self.proof_selection_changed()
            self.proof_feedback.setText(f"Cannot load assessments: {exc}")
            return
        entries = [e for e in entries if verify_fingerprint(e.path).status in {"match", "missing"}]
        for picker in (self.proof_before, self.proof_after):
            picker.blockSignals(True)
            picker.clear()
            for entry in entries:
                date = entry.created_at[:19].replace("T", " ")
                label = f"{date} UTC  •  {entry.hostname}  •  {entry.assessment_id[:8]}"
                picker.addItem(label, str(entry.path))
        old_selection = (old_before, old_after)
        first_open = not self.proof_initialized
        for index, picker in enumerate((self.proof_before, self.proof_after)):
            desired = str(selected_path) if selected_role == ("before", "after")[index] and selected_path else old_selection[index]
            target = picker.findData(desired)
            if target < 0:
                if index == 1 and self.proof_waiting_for_followup and not first_open:
                    target = -1
                else:
                    target = (1 if index == 0 and len(entries) > 1 else
                              0 if index == 1 and entries else -1)
            if selected_role == "before" and index == 1:
                target = -1  # A fresh baseline needs a genuinely later follow-up.
            picker.setCurrentIndex(target)
            picker.blockSignals(False)
        self.proof_initialized = True
        pair = (self.proof_before.currentData(), self.proof_after.currentData())
        if all(pair) and self.proof_pair == pair and self._proof_snapshots is not None:
            try:
                current = tuple((s.raw_bytes, s.sidecar_bytes)
                                for s in (load_verified(Path(p)) for p in pair))
            except (OSError, ValueError, TypeError):
                current = None
            if current == self._proof_snapshots:
                return
        self.proof_selection_changed()

    def proof_selection_changed(self, _index=None):
        if self.proof_after.currentData() is not None:
            self.proof_waiting_for_followup = False
        self.proof_pair = None
        self._proof_snapshots = None
        self.proof_export_button.setEnabled(False)
        self.proof_compare_summary.setText(
            "Compare two saved scans to review observed status and evidence changes."
        )

    def proof_capture(self, role):
        if self.worker is not None and self.worker.isRunning():
            self.proof_feedback.setText("A scan is already running.")
            return
        self.proof_pending_capture = role
        if role == "before":
            self.proof_waiting_for_followup = True
        self.proof_feedback.setText(
            f"Running {'baseline' if role == 'before' else 'follow-up'} scan. "
            "The results will be saved and selected automatically."
        )
        self.proof_scan_before.setEnabled(False)
        self.proof_scan_after.setEnabled(False)
        self.start_scan()  # Existing background worker; do not block the UI.

    def proof_review_baseline(self):
        path = self.proof_before.currentData()
        if not path:
            self.proof_feedback.setText("Choose or capture a baseline first.")
            return
        try:
            if verify_fingerprint(Path(path)).status not in {"match", "missing"}:
                raise ValueError("Baseline fingerprint could not be verified")
            baseline = load_saved_assessment(Path(path))
            self.show_results(baseline, path, source="history")
            self.navigate(4)
        except (OSError, ValueError, TypeError, KeyError) as exc:
            self.proof_feedback.setText(f"Cannot open baseline guidance: {exc}")

    def proof_compare(self):
        self.proof_selection_changed()
        before_path = self.proof_before.currentData()
        after_path = self.proof_after.currentData()
        if not before_path or not after_path or before_path == after_path:
            self.proof_feedback.setText("Select two different saved scans first.")
            return
        try:
            before_saved = load_verified(Path(before_path))
            after_saved = load_verified(Path(after_path))
            result = build_comparison_summary(before_saved.assessment, after_saved.assessment)
        except (OSError, ValueError, KeyError, TypeError) as exc:
            self.proof_pair = None
            self.proof_export_button.setEnabled(False)
            self.proof_feedback.setText(f"Cannot compare: {exc}")
            return
        counts = result["counts"]
        self.proof_pair = (before_path, after_path)
        self._proof_snapshots = ((before_saved.raw_bytes, before_saved.sidecar_bytes),
                                 (after_saved.raw_bytes, after_saved.sidecar_bytes))
        self.proof_export_button.setEnabled(True)
        other = sum(counts[key] for key in ("changed", "evidence_changed", "added", "removed"))
        self.proof_compare_summary.setText(
            f"{counts['improved']} improved  •  {counts['regressed']} regressed  •  "
            f"{other} other changes  •  {counts['unchanged']} unchanged."
        )
        legacy = "missing" in (before_saved.fingerprint_status, after_saved.fingerprint_status)
        self.proof_feedback.setText(
            "Comparison ready. " + ("Note: at least one scan has no previous fingerprint. " if legacy else "")
            + "Changes describe observations, not independently verified fixes."
        )

    def proof_open_comparison(self):
        before_path, after_path = self.proof_before.currentData(), self.proof_after.currentData()
        if not before_path or not after_path:
            self.proof_feedback.setText("Choose two scans first.")
            return
        self.navigate(2)
        before_index = self.before_picker.findData(before_path)
        after_index = self.after_picker.findData(after_path)
        if before_index < 0 or after_index < 0:
            self.invalidate_comparison()
            self.comparison_status.setText("Selected proof pair is unavailable. Refresh and select both scans.")
            return
        self.before_picker.setCurrentIndex(before_index)
        self.after_picker.setCurrentIndex(after_index)
        self.run_comparison()

    def proof_export(self):
        pair = (self.proof_before.currentData(), self.proof_after.currentData())
        if self.proof_pair != pair or not all(pair) or self._proof_snapshots is None:
            self.proof_feedback.setText("Compare the selected pair again before exporting.")
            return
        try:
            folder = reports_directory(create=True) / "proof-packages"
            stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S")
            output = folder / f"proof-{stamp}-{uuid4().hex[:8]}.zip"
            created = create_proof_bundle(Path(pair[0]), Path(pair[1]), output,
                                          expected_snapshots=self._proof_snapshots)
            verification = verify_proof_bundle(created)
        except (OSError, ValueError, TypeError, KeyError) as exc:
            self.proof_selection_changed()
            self.proof_feedback.setText(f"Proof package export failed: {exc}")
            return
        self.proof_last_package = created
        self.proof_verify_button.setEnabled(True)
        self.proof_feedback.setText(
            f"Saved: {created}  |  {verification['files_checked']} files checked. "
            "Local consistency only; not authenticated evidence."
        )

    def proof_verify_last(self):
        if self.proof_last_package is None:
            return
        try:
            result = verify_proof_bundle(self.proof_last_package)
        except (OSError, ValueError, TypeError, KeyError) as exc:
            self.proof_feedback.setText(f"ZIP consistency FAILED: {exc}")
            return
        self.proof_feedback.setText(
            f"ZIP consistency PASSED: {self.proof_last_package} "
            f"({result['files_checked']} files). This is not a digital signature."
        )

    def build_verification_page(self):
        """Independent verification view with no changes to saved evidence."""
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        page = QWidget()
        page.setObjectName("mainArea")
        content = QVBoxLayout(page)
        content.setContentsMargins(32, 27, 32, 25)
        content.setSpacing(17)

        top = QHBoxLayout()
        top.addWidget(self.make_label("EVIDENCE / VERIFICATION", "eyebrow"))
        top.addStretch()
        top.addWidget(self.make_label("●  READ-ONLY CHECKS", "offlineBadge"))
        content.addLayout(top)
        content.addWidget(self.make_label("Evidence verification", "historyTitle"))
        content.addWidget(self.make_label(
            "Verify signed collector evidence or inspect local SHA-256 fingerprints "
            "and JSON validity. Invalid assessments are included so you can see "
            "what went wrong.", "historyDescription", True,
        ))

        self.signed_evidence_panel = SignedEvidencePanel(
            page, line_edit_factory=ModernContextLineEdit
        )
        content.addWidget(self.signed_evidence_panel)
        content.addSpacing(5)
        content.addWidget(self.make_label("Local assessment integrity", "sectionTitle"))
        content.addWidget(self.make_label(
            "SHA-256 checks detect changes relative to stored fingerprints; "
            "they do not authenticate the signer.", "sectionHint", True,
        ))

        actions = QHBoxLayout()
        actions.setSpacing(9)
        self.verification_refresh_button = QPushButton("Refresh checks")
        self.verification_refresh_button.setObjectName("secondaryButton")
        self.verification_refresh_button.clicked.connect(self.refresh_verification)
        actions.addWidget(self.verification_refresh_button)

        self.verification_recheck_button = QPushButton("Verify selected")
        self.verification_recheck_button.setObjectName("verificationActionButton")
        self.verification_recheck_button.setEnabled(False)
        self.verification_recheck_button.clicked.connect(self.recheck_verification_selection)
        actions.addWidget(self.verification_recheck_button)

        self.verification_export_button = QPushButton("Export verification JSON")
        self.verification_export_button.setObjectName("secondaryButton")
        self.verification_export_button.setEnabled(False)
        self.verification_export_button.clicked.connect(self.export_verification_selection)
        actions.addWidget(self.verification_export_button)
        actions.addStretch()
        content.addLayout(actions)

        # Immediate, neutral verification feedback. A selected row is not a PASS.
        self.verification_feedback = self.make_label(
            "Choose a saved assessment to inspect its fingerprint and JSON validity.",
            "verificationFeedback", True,
        )
        self.verification_feedback.setProperty("result", "neutral")
        content.addWidget(self.verification_feedback)

        demo_actions = QHBoxLayout()
        demo_actions.addWidget(self.make_label(
            "Try a safe mismatch on a disposable test file — no real scans are changed.",
            "sectionHint", True,
        ))
        demo_actions.addStretch()
        self.verification_demo_button = QPushButton("Safe tamper demo")
        self.verification_demo_button.setObjectName("secondaryButton")
        self.verification_demo_button.clicked.connect(self.show_safe_tamper_demo)
        demo_actions.addWidget(self.verification_demo_button)
        content.addLayout(demo_actions)

        # Show the demo inside the dashboard instead of using a native OS dialog.
        self.demo_result_card = QFrame()
        self.demo_result_card.setObjectName("verificationDemoCard")
        demo_card_layout = QVBoxLayout(self.demo_result_card)
        demo_card_layout.setContentsMargins(18, 15, 18, 17)
        demo_card_layout.setSpacing(10)
        header = QHBoxLayout()
        header.addWidget(self.make_label("SAFE TAMPER DEMONSTRATION", "demoTitle"))
        header.addStretch()
        hide_button = QPushButton("Hide demo")
        hide_button.setObjectName("secondaryButton")
        hide_button.clicked.connect(self.demo_result_card.hide)
        header.addWidget(hide_button)
        demo_card_layout.addLayout(header)
        demo_pair = QHBoxLayout()
        demo_pair.setSpacing(11)
        before_box = QFrame()
        before_box.setObjectName("demoBeforePanel")
        before_layout = QVBoxLayout(before_box)
        before_layout.setContentsMargins(15, 12, 15, 12)
        before_layout.addWidget(self.make_label("BEFORE · ORIGINAL TEST FILE", "demoPanelTitle"))
        self.demo_before_value = self.make_label("—", "demoBeforeValue")
        before_layout.addWidget(self.demo_before_value)
        self.demo_before_schema = self.make_label("", "demoPanelNote")
        before_layout.addWidget(self.demo_before_schema)
        demo_pair.addWidget(before_box, 1)
        after_box = QFrame()
        after_box.setObjectName("demoAfterPanel")
        after_layout = QVBoxLayout(after_box)
        after_layout.setContentsMargins(15, 12, 15, 12)
        after_layout.addWidget(self.make_label("AFTER · MODIFIED TEST FILE", "demoPanelTitle"))
        self.demo_after_value = self.make_label("—", "demoAfterValue")
        after_layout.addWidget(self.demo_after_value)
        self.demo_after_schema = self.make_label("", "demoPanelNote")
        after_layout.addWidget(self.demo_after_schema)
        demo_pair.addWidget(after_box, 1)
        demo_card_layout.addLayout(demo_pair)
        demo_card_layout.addWidget(self.make_label(
            "Only a disposable copy was changed; no real assessments or fingerprints "
            "were modified. A fingerprint mismatch does not automatically mean the JSON is invalid.",
            "demoExplanation", True,
        ))
        self.demo_result_card.hide()
        content.addWidget(self.demo_result_card)

        cards = QHBoxLayout()
        cards.setSpacing(11)
        for label, color in (
            ("FILES", "#17233a"),
            ("HASH MATCH", "#15803d"),
            ("NO FINGERPRINT", "#64748b"),
            ("PROBLEMS", "#dc2626"),
        ):
            card = QFrame()
            card.setObjectName("statCard")
            layout = QVBoxLayout(card)
            layout.setContentsMargins(17, 13, 17, 13)
            layout.setSpacing(4)
            layout.addWidget(self.make_label(label, "statHeading"))
            number = self.make_label("—", "statNumber")
            number.setStyleSheet(f"color: {color};")
            self.verification_numbers[label] = number
            layout.addWidget(number)
            cards.addWidget(card)
        content.addLayout(cards)

        self.verification_table = QTableWidget(0, 4)
        self.verification_table.setObjectName("verificationTable")
        self.verification_table.setHorizontalHeaderLabels([
            "Assessment file", "SHA-256 fingerprint", "JSON schema", "Checked (UTC)"
        ])
        self.verification_table.verticalHeader().setVisible(False)
        self.verification_table.horizontalHeader().setSectionResizeMode(
            0, QHeaderView.ResizeMode.Stretch
        )
        self.verification_table.horizontalHeader().setSectionResizeMode(
            1, QHeaderView.ResizeMode.ResizeToContents
        )
        self.verification_table.horizontalHeader().setSectionResizeMode(
            2, QHeaderView.ResizeMode.ResizeToContents
        )
        self.verification_table.horizontalHeader().setSectionResizeMode(
            3, QHeaderView.ResizeMode.ResizeToContents
        )
        self.verification_table.setMinimumHeight(310)
        self.verification_table.setAlternatingRowColors(True)
        self.verification_table.setShowGrid(False)
        self.verification_table.setMouseTracking(True)
        self.verification_table.setSelectionBehavior(
            QAbstractItemView.SelectionBehavior.SelectRows
        )
        self.verification_table.setSelectionMode(
            QAbstractItemView.SelectionMode.SingleSelection
        )
        self.verification_table.setEditTriggers(
            QAbstractItemView.EditTrigger.NoEditTriggers
        )
        self.verification_table.setItemDelegate(
            VerificationSelectionDelegate(self.verification_table)
        )
        palette = self.verification_table.palette()
        palette.setColor(QPalette.ColorRole.Base, QColor("#ffffff"))
        palette.setColor(QPalette.ColorRole.AlternateBase, QColor("#f3f8fc"))
        palette.setColor(QPalette.ColorRole.Text, QColor("#24364a"))
        palette.setColor(QPalette.ColorRole.Highlight, QColor("#e7effa"))
        palette.setColor(QPalette.ColorRole.HighlightedText, QColor("#24364a"))
        self.verification_table.setPalette(palette)
        self.verification_table.itemSelectionChanged.connect(
            self.verification_selection_changed
        )
        content.addWidget(self.verification_table)

        self.verification_status = self.make_label(
            "Select a file to inspect its verification evidence.",
            "sectionHint", True,
        )
        content.addWidget(self.verification_status)
        content.addWidget(self.make_label(
            "VERIFICATION DETAILS", "detailHeading"
        ))
        self.verification_details_view = QPlainTextEdit()
        self.verification_details_view.setObjectName("comparisonEvidence")
        self.verification_details_view.setReadOnly(True)
        self.verification_details_view.setMinimumHeight(195)
        self.verification_details_view.setPlainText(
            "Select an assessment to see the fingerprint and schema results."
        )
        content.addWidget(self.verification_details_view)
        content.addWidget(self.make_label(
            "A HASH MATCH is not a digital signature or proof of who created the "
            "assessment. A valid JSON schema does not prove its security findings. "
            "Legacy files without fingerprints remain explicitly unverified. "
            "Verification exports are unsigned snapshots.",
            "disclaimer", True,
        ))
        scroll.setWidget(page)
        return scroll

    def set_verification_feedback(self, message, level="neutral"):
        """Show a read-only verification result immediately below the actions."""
        self.verification_feedback.setProperty("result", level)
        self.verification_feedback.setText(message)
        # Force Qt to update the dynamic-property stylesheet after each check.
        self.verification_feedback.style().unpolish(self.verification_feedback)
        self.verification_feedback.style().polish(self.verification_feedback)

    def populate_verification_row(self, row, record):
        """Keep result text and status colors independent of row selection."""
        fingerprint_names = {
            "match": "SHA-256 MATCH",
            "missing": "NO FINGERPRINT",
            "mismatch": "HASH MISMATCH",
            "invalid_manifest": "INVALID HASH",
            "unreadable": "UNREADABLE",
        }
        labels = (
            record.source.name,
            fingerprint_names.get(record.fingerprint_status, "UNKNOWN"),
            record.schema_status.upper(),
            record.checked_at_utc.replace("T", " ").replace("+00:00", ""),
        )
        for column, value in enumerate(labels):
            item = QTableWidgetItem(value)
            ink = "#24364a"
            if column == 1:
                ink = FINGERPRINT_LABELS.get(
                    record.fingerprint_status, ("UNKNOWN", "#64748b")
                )[1]
            elif column == 2:
                ink = "#15803d" if record.schema_status == "valid" else "#dc2626"
            item.setForeground(QBrush(QColor(ink)))
            if column in (1, 2):
                font = item.font()
                font.setBold(True)
                item.setFont(font)
            item.setToolTip(
                record.fingerprint_message if column == 1 else (
                    record.schema_message if column == 2 else record.source.name
                )
            )
            self.verification_table.setItem(row, column, item)
        self.verification_table.setRowHeight(row, 48)

    def refresh_verification_numbers(self):
        """Update counts from the currently displayed verification records."""
        records = self.verification_records
        self.verification_numbers["FILES"].setText(str(len(records)))
        self.verification_numbers["HASH MATCH"].setText(
            str(sum(r.fingerprint_status == "match" for r in records))
        )
        self.verification_numbers["NO FINGERPRINT"].setText(
            str(sum(r.fingerprint_status == "missing" for r in records))
        )
        self.verification_numbers["PROBLEMS"].setText(
            str(sum(r.has_problem for r in records))
        )

    def update_verification_details(self, record):
        """Keep the technical details pane synchronized with the chosen file."""
        self.verification_details_view.setPlainText(
            json.dumps(record.to_export_dict(), indent=2, ensure_ascii=False)
        )

    def refresh_verification(self):
        """Reinspect saved files while preserving the user's selected file."""
        selected = self.selected_verification_record()
        chosen_path = selected.source if selected is not None else None
        try:
            records = list_verification_records(
                readable_assessment_directories(PROJECT_ROOT), limit=100
            )
        except OSError as exc:
            QMessageBox.warning(self, "Verification unavailable", str(exc))
            return

        self.verification_records = records
        self.verification_table.blockSignals(True)
        self.verification_table.clearSelection()
        self.verification_table.setRowCount(len(records))
        for row, record in enumerate(records):
            self.populate_verification_row(row, record)
        self.verification_table.blockSignals(False)
        self.refresh_verification_numbers()

        # Refresh must not suggest a problem was fixed merely by highlighting it.
        restored_row = next(
            (i for i, record in enumerate(records) if record.source == chosen_path),
            -1,
        )
        if restored_row >= 0:
            self.verification_table.selectRow(restored_row)
            record = records[restored_row]
            self.set_verification_feedback(
                f"Refreshed: {record.source.name}  •  "
                f"{FINGERPRINT_LABELS[record.fingerprint_status][0]}  •  "
                f"JSON {record.schema_status.upper()}",
                "problem" if record.has_problem else "neutral",
            )
        else:
            self.verification_recheck_button.setEnabled(False)
            self.verification_export_button.setEnabled(False)
            self.verification_details_view.setPlainText(
                "Select an assessment to inspect its fingerprint and JSON validity."
            )
            self.set_verification_feedback(
                f"Refreshed {len(records)} assessment file(s). Select a row to verify it."
            )
        self.verification_status.setText(
            f"Inspected {len(records)} assessment file(s) (newest 100). "
            "Selecting a row is not a successful verification."
        )

    def selected_verification_record(self):
        selected = self.verification_table.selectionModel().selectedRows()
        row = selected[0].row() if selected else -1
        if 0 <= row < len(self.verification_records):
            return self.verification_records[row]
        return None

    def verification_selection_changed(self):
        record = self.selected_verification_record()
        self.verification_recheck_button.setEnabled(record is not None)
        self.verification_export_button.setEnabled(record is not None)
        if record is None:
            self.verification_details_view.setPlainText(
                "Select an assessment to inspect its verification evidence."
            )
            self.set_verification_feedback("Choose a file to inspect. No verification result is selected.")
            return
        self.update_verification_details(record)
        status = FINGERPRINT_LABELS[record.fingerprint_status][0]
        self.set_verification_feedback(
            f"Selected: {record.source.name}  •  {status}  •  "
            f"JSON {record.schema_status.upper()}. "
            "Click Verify selected to run a new check.",
            "problem" if record.has_problem else "neutral",
        )

    def recheck_verification_selection(self):
        """Recheck exactly one file, update its row, and explain the result visibly."""
        record = self.selected_verification_record()
        if record is None:
            return
        chosen_row = self.verification_table.currentRow()
        if not (0 <= chosen_row < len(self.verification_records)):
            return
        try:
            fresh = inspect_assessment(record.source)
        except (OSError, ValueError, TypeError) as exc:
            self.set_verification_feedback(f"Recheck failed: {exc}", "problem")
            return

        self.verification_records[chosen_row] = fresh
        self.verification_table.blockSignals(True)
        self.populate_verification_row(chosen_row, fresh)
        self.verification_table.blockSignals(False)
        self.verification_table.selectRow(chosen_row)
        self.update_verification_details(fresh)
        self.refresh_verification_numbers()
        status = FINGERPRINT_LABELS[fresh.fingerprint_status][0]
        self.set_verification_feedback(
            f"Verified now ({fresh.checked_at_utc}): {fresh.source.name}  •  "
            f"{status}  •  JSON {fresh.schema_status.upper()}. "
            f"{fresh.fingerprint_message} {fresh.schema_message}",
            "problem" if fresh.has_problem else (
                "unverified" if fresh.fingerprint_status == "missing" else "good"
            ),
        )
        self.verification_status.setText(
            f"Last checked: {fresh.checked_at_utc}  •  "
            "The selected file and any adjacent fingerprint were read, not changed."
        )

    def export_verification_selection(self):
        record = self.selected_verification_record()
        if record is None:
            return
        try:
            path = export_verification_record(
                record.source, reports_directory(create=True) / "verification"
            )
        except (OSError, ValueError, TypeError, KeyError) as exc:
            QMessageBox.warning(self, "Verification export failed", str(exc))
            return
        self.recheck_verification_selection()
        self.verification_status.setText(f"Verification record exported: {path}")
        QDesktopServices.openUrl(QUrl.fromLocalFile(str(path.resolve())))

    def show_safe_tamper_demo(self):
        """Show the demo inline, not in a KDE/Qt operating-system dialog."""
        try:
            result = run_safe_tamper_demo()
        except (OSError, ValueError) as exc:
            self.set_verification_feedback(f"Demo unavailable: {exc}", "problem")
            return
        self.demo_before_value.setText(result["before_fingerprint"].upper())
        self.demo_before_schema.setText(
            f"JSON schema: {result['before_schema'].upper()}"
        )
        self.demo_after_value.setText(result["after_fingerprint"].upper())
        self.demo_after_schema.setText(
            f"JSON schema: {result['after_schema'].upper()}"
        )
        self.demo_result_card.show()
        self.verification_demo_button.setText("Run demo again")
        self.set_verification_feedback(
            "Safe demo complete: disposable assessment changed from "
            "SHA-256 MATCH to HASH MISMATCH. Real assessments were not touched.",
            "neutral",
        )

    def build_guidance_page(self):
        """Read-only finding guidance; never execute commands or alter evidence."""
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        page = QWidget()
        page.setObjectName("mainArea")
        content = QVBoxLayout(page)
        content.setContentsMargins(32, 27, 32, 25)
        content.setSpacing(16)

        top = QHBoxLayout()
        top.addWidget(self.make_label("EVIDENCE / GUIDANCE", "eyebrow"))
        top.addStretch()
        top.addWidget(self.make_label("●  ADVISORY ONLY", "offlineBadge"))
        content.addLayout(top)
        content.addWidget(self.make_label("Remediation guide", "historyTitle"))
        content.addWidget(self.make_label(
            "Understand each finding, review the relevant configuration, and "
            "collect verification evidence. Guidance is tailored to the selected "
            "assessment and never changes your computer.",
            "historyDescription", True,
        ))

        action_row = QHBoxLayout()
        self.guidance_source = self.make_label(
            "Run a scan or open a saved assessment from History.", "sectionHint", True
        )
        action_row.addWidget(self.guidance_source, 1)
        self.guidance_copy_button = QPushButton("Copy full guidance")
        self.guidance_copy_button.setObjectName("secondaryButton")
        self.guidance_copy_button.clicked.connect(self.copy_guidance)
        self.guidance_copy_button.setEnabled(False)
        action_row.addWidget(self.guidance_copy_button)
        content.addLayout(action_row)

        self.guidance_table = QTableWidget(0, 3)
        self.guidance_table.setObjectName("guidanceTable")
        self.guidance_table.setHorizontalHeaderLabels([
            "Security control", "Status", "Suggested next step"
        ])
        self.guidance_table.verticalHeader().setVisible(False)
        self.guidance_table.horizontalHeader().setSectionResizeMode(
            0, QHeaderView.ResizeMode.Stretch
        )
        self.guidance_table.horizontalHeader().setSectionResizeMode(
            1, QHeaderView.ResizeMode.ResizeToContents
        )
        self.guidance_table.horizontalHeader().setSectionResizeMode(
            2, QHeaderView.ResizeMode.Stretch
        )
        self.guidance_table.setSelectionBehavior(
            QAbstractItemView.SelectionBehavior.SelectRows
        )
        self.guidance_table.setSelectionMode(
            QAbstractItemView.SelectionMode.SingleSelection
        )
        self.guidance_table.setEditTriggers(
            QAbstractItemView.EditTrigger.NoEditTriggers
        )
        self.guidance_table.setAlternatingRowColors(True)
        self.guidance_table.setShowGrid(False)
        self.guidance_table.setMouseTracking(True)
        self.guidance_table.setMinimumHeight(312)
        self.guidance_table.setItemDelegate(VerificationSelectionDelegate(self.guidance_table))
        self.guidance_table.setVerticalScrollMode(
            QAbstractItemView.ScrollMode.ScrollPerPixel
        )
        colors = self.guidance_table.palette()
        colors.setColor(QPalette.ColorRole.Base, QColor("#ffffff"))
        colors.setColor(QPalette.ColorRole.AlternateBase, QColor("#f3f8fc"))
        colors.setColor(QPalette.ColorRole.Text, QColor("#24364a"))
        colors.setColor(QPalette.ColorRole.Highlight, QColor("#e7effa"))
        colors.setColor(QPalette.ColorRole.HighlightedText, QColor("#17324d"))
        self.guidance_table.setPalette(colors)
        self.guidance_table.itemSelectionChanged.connect(self.show_guidance_detail)
        content.addWidget(self.guidance_table)

        detail = QFrame()
        detail.setObjectName("guidanceDetailCard")
        detail_layout = QVBoxLayout(detail)
        detail_layout.setContentsMargins(20, 18, 20, 20)
        detail_layout.setSpacing(11)
        top_details = QHBoxLayout()
        self.guidance_title = self.make_label("Choose a security check", "sectionTitle", True)
        top_details.addWidget(self.guidance_title, 1)
        self.guidance_focus = self.make_label("NO SELECTION", "guidanceFocus")
        top_details.addWidget(self.guidance_focus)
        detail_layout.addLayout(top_details)

        self.guidance_observation = self.make_label(
            "No finding selected.", "guidanceObservation", True
        )
        # Saved assessment text is untrusted display data, never rich-text markup.
        self.guidance_title.setTextFormat(Qt.TextFormat.PlainText)
        self.guidance_observation.setTextFormat(Qt.TextFormat.PlainText)
        self.guidance_source.setTextFormat(Qt.TextFormat.PlainText)
        detail_layout.addWidget(self.guidance_observation)
        self.guidance_action = self.make_label("", "guidanceBody", True)
        self.guidance_why = self.make_label("", "guidanceBody", True)
        self.guidance_review = self.make_label("", "guidanceBody", True)
        self.guidance_evidence = self.make_label("", "guidanceBody", True)
        self.guidance_limits = self.make_label("", "guidanceBody", True)

        for heading, label in (
            ("WHAT TO DO NEXT", self.guidance_action),
            ("WHY IT MATTERS", self.guidance_why),
            ("WHAT TO REVIEW", self.guidance_review),
        ):
            detail_layout.addWidget(self.make_label(heading, "guidanceSection"))
            detail_layout.addWidget(label)

        commands_header = QHBoxLayout()
        commands_header.addWidget(self.make_label(
            "READ-ONLY VERIFICATION COMMANDS", "guidanceSection"
        ))
        commands_header.addStretch()
        self.guidance_commands_button = QPushButton("Copy commands")
        self.guidance_commands_button.setObjectName("copyButton")
        self.guidance_commands_button.clicked.connect(self.copy_guidance_commands)
        self.guidance_commands_button.setEnabled(False)
        commands_header.addWidget(self.guidance_commands_button)
        detail_layout.addLayout(commands_header)
        self.guidance_commands_view = QPlainTextEdit()
        self.guidance_commands_view.setObjectName("guidanceCommands")
        self.guidance_commands_view.setReadOnly(True)
        self.guidance_commands_view.setMinimumHeight(100)
        self.guidance_commands_view.setMaximumHeight(150)
        self.guidance_commands_view.setPlainText("No assessment loaded.")
        detail_layout.addWidget(self.guidance_commands_view)

        for heading, label in (
            ("EVIDENCE TO RETAIN", self.guidance_evidence),
            ("LIMITATIONS", self.guidance_limits),
        ):
            detail_layout.addWidget(self.make_label(heading, "guidanceSection"))
            detail_layout.addWidget(label)

        detail_layout.addWidget(self.make_label(
            "Advice is read-only. Nothing on this screen applies a fix. "
            "After any approved manual change, run another scan and use "
            "Before / After to document the observed difference. "
            "A changed status is not, by itself, proof of remediation.",
            "disclaimer", True,
        ))
        content.addWidget(detail)
        content.addStretch()
        scroll.setWidget(page)
        return scroll

    def refresh_guidance(self):
        """Rebuild guidance for the currently loaded, valid assessment."""
        selected = self.guidance_table.selectionModel().selectedRows()
        current_id = None
        if selected and selected[0].row() < len(self.guidance_items):
            current_id = self.guidance_items[selected[0].row()]["check_id"]
        self.guidance_items = (
            [build_guidance(item) for item in self.findings]
            if self.assessment is not None else []
        )
        self.guidance_table.blockSignals(True)
        self.guidance_table.setRowCount(len(self.guidance_items))
        row_to_select = 0
        for row, guide in enumerate(self.guidance_items):
            if guide["check_id"] == current_id:
                row_to_select = row
            for col, text in enumerate((
                guide["title"], guide["status"].upper(), guide["focus"]
            )):
                item = QTableWidgetItem(text)
                item.setForeground(QBrush(QColor(
                    STATUS_COLORS.get(guide["status"], "#64748b")
                    if col == 1 else "#24364a"
                )))
                if col == 1:
                    font = item.font()
                    font.setBold(True)
                    item.setFont(font)
                self.guidance_table.setItem(row, col, item)
            self.guidance_table.setRowHeight(row, 52)
        self.guidance_table.blockSignals(False)
        self.guidance_source.setText(
            f"Selected assessment • {len(self.guidance_items)} checks • "
            f"{self.assessment_path.name if self.assessment_path else 'unsaved'}"
            if self.guidance_items else
            "Run a scan or open a saved assessment from History to see guidance."
        )
        self.guidance_copy_button.setEnabled(bool(self.guidance_items))
        self.guidance_commands_button.setEnabled(False)
        if self.guidance_items:
            self.guidance_table.selectRow(row_to_select)
            self.show_guidance_detail()
        else:
            self.show_guidance_detail()

    def selected_guidance(self):
        selection = self.guidance_table.selectionModel().selectedRows()
        row = selection[0].row() if selection else -1
        return self.guidance_items[row] if 0 <= row < len(self.guidance_items) else None

    def show_guidance_detail(self):
        guide = self.selected_guidance()
        if guide is None:
            self.guidance_title.setText("No check selected")
            self.guidance_focus.setText("NO SELECTION")
            self.guidance_observation.setText("Run or reopen an assessment to begin.")
            for label in (
                self.guidance_action, self.guidance_why,
                self.guidance_review, self.guidance_evidence, self.guidance_limits
            ):
                label.setText("—")
            self.guidance_commands_view.setPlainText("No commands available.")
            self.guidance_commands_button.setEnabled(False)
            return
        self.guidance_title.setText(guide["title"])
        self.guidance_focus.setText(guide["focus"])
        status = guide["status"]
        ink, background = (
            ("#166534", "#dcfce7") if status == "pass" else
            ("#991b1b", "#fee2e2") if status == "fail" else
            ("#92400e", "#fef3c7") if status == "warning" else
            ("#475569", "#e2e8f0")
        )
        self.guidance_focus.setStyleSheet(
            f"color:{ink}; background:{background}; border-radius:9px; "
            "padding:7px 11px; font-size:10px; font-weight:800;"
        )
        self.guidance_observation.setText(
            f"{status.upper()} • {guide['observed_summary']}"
        )
        self.guidance_action.setText(guide["next_action"])
        self.guidance_why.setText(guide["why_it_matters"])
        self.guidance_review.setText(guide["what_to_review"])
        self.guidance_evidence.setText(
            "\n".join(f"• {item}" for item in guide["evidence_to_retain"])
        )
        self.guidance_limits.setText(guide["limitations"])
        self.guidance_commands_view.setPlainText(
            "\n".join(guide["verification_commands"])
            if guide["verification_commands"] else
            "No check-specific verification commands provided."
        )
        self.guidance_copy_button.setText("Copy full guidance")
        self.guidance_commands_button.setText("Copy commands")
        self.guidance_commands_button.setEnabled(bool(guide["verification_commands"]))

    def copy_guidance(self):
        guide = self.selected_guidance()
        if guide is None:
            return
        QApplication.clipboard().setText(format_guidance(guide))
        self.guidance_copy_button.setText("Copied ✓")

    def copy_guidance_commands(self):
        guide = self.selected_guidance()
        if guide is None or not guide["verification_commands"]:
            return
        QApplication.clipboard().setText("\n".join(guide["verification_commands"]))
        self.guidance_commands_button.setText("Copied ✓")

    def open_guidance_for_selected(self):
        selected = self.table.selectionModel().selectedRows()
        row = selected[0].row() if selected else -1
        self.navigate(4)
        if 0 <= row < self.guidance_table.rowCount():
            self.guidance_table.selectRow(row)
            self.show_guidance_detail()

    def build_history_page(self):
        """Create a separate screen for browsing and reopening saved scans."""

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)

        page = QWidget()
        page.setObjectName("mainArea")
        content = QVBoxLayout(page)
        content.setContentsMargins(32, 27, 32, 25)
        content.setSpacing(18)

        topline = QHBoxLayout()
        topline.addWidget(self.make_label("EVIDENCE / HISTORY", "eyebrow"))
        topline.addStretch()
        topline.addWidget(self.make_label("●  STORED LOCALLY", "offlineBadge"))
        content.addLayout(topline)

        content.addWidget(self.make_label("Assessment history", "historyTitle"))
        content.addWidget(self.make_label(
            "Reopen previous JSON assessments without rescanning. "
            "Select an assessment to inspect the original evidence and export its PDF.",
            "historyDescription", True,
        ))

        actions = QHBoxLayout()
        self.open_history_button = QPushButton("Open selected assessment")
        self.open_history_button.setObjectName("primaryButton")
        self.open_history_button.setEnabled(False)
        self.open_history_button.clicked.connect(self.open_history_selection)
        actions.addWidget(self.open_history_button)
        self.refresh_button = QPushButton("Refresh history")
        self.refresh_button.setObjectName("secondaryButton")
        self.refresh_button.clicked.connect(self.refresh_history)
        actions.addWidget(self.refresh_button)
        actions.addStretch()
        content.addLayout(actions)

        self.history_table = QTableWidget(0, 6)
        self.history_table.setObjectName("historyTable")
        self.history_table.setHorizontalHeaderLabels([
            "Assessment date (UTC)", "Hostname", "Checks", "Pass", "Attention", "Fingerprint"
        ])
        self.history_table.verticalHeader().setVisible(False)
        self.history_table.horizontalHeader().setSectionResizeMode(
            0, QHeaderView.ResizeMode.Stretch
        )
        self.history_table.horizontalHeader().setSectionResizeMode(
            1, QHeaderView.ResizeMode.Stretch
        )
        for column in (2, 3, 4, 5):
            self.history_table.horizontalHeader().setSectionResizeMode(
                column, QHeaderView.ResizeMode.ResizeToContents
            )
        self.history_table.setSelectionBehavior(
            QAbstractItemView.SelectionBehavior.SelectRows
        )
        self.history_table.setSelectionMode(
            QAbstractItemView.SelectionMode.SingleSelection
        )
        self.history_table.setEditTriggers(
            QAbstractItemView.EditTrigger.NoEditTriggers
        )
        # Force a bright table palette even with Fedora KDE's dark desktop theme.
        # QTableWidget's alternate rows otherwise inherit the platform palette.
        palette = self.history_table.palette()
        palette.setColor(QPalette.ColorRole.Base, QColor("#ffffff"))
        palette.setColor(QPalette.ColorRole.AlternateBase, QColor("#f3f8fc"))
        palette.setColor(QPalette.ColorRole.Text, QColor("#24364a"))
        palette.setColor(QPalette.ColorRole.Highlight, QColor("#d9f7ee"))
        palette.setColor(QPalette.ColorRole.HighlightedText, QColor("#12434a"))
        self.history_table.setPalette(palette)

        self.history_table.setAlternatingRowColors(True)
        self.history_table.setShowGrid(False)
        self.history_table.setMouseTracking(True)
        self.history_table.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self.history_table.setItemDelegate(CleanSelectionDelegate(self.history_table))
        self.history_table.setVerticalScrollMode(
            QAbstractItemView.ScrollMode.ScrollPerPixel
        )
        self.history_table.setHorizontalScrollMode(
            QAbstractItemView.ScrollMode.ScrollPerPixel
        )
        self.history_table.setMinimumHeight(350)
        self.history_table.itemSelectionChanged.connect(self.history_selection_changed)
        self.history_table.itemDoubleClicked.connect(
            lambda _item: self.open_history_selection()
        )
        content.addWidget(self.history_table)

        # A compact selected-scan preview makes the click feel deliberate,
        # without automatically opening or modifying any assessment.
        selection_card = QFrame()
        selection_card.setObjectName("historySelectionCard")
        selection_layout = QHBoxLayout(selection_card)
        selection_layout.setContentsMargins(15, 11, 15, 11)
        selection_layout.setSpacing(12)
        selection_layout.addWidget(
            self.make_label("●  SELECTED SCAN", "historySelectionCaption")
        )
        self.history_selection_summary = self.make_label(
            "Choose a row to preview its details.", "historySelectionSummary", True
        )
        selection_layout.addWidget(self.history_selection_summary, 1)
        content.addWidget(selection_card)

        self.history_status = self.make_label("Checking saved assessments...", "sectionHint")
        content.addWidget(self.history_status)
        content.addWidget(self.make_label(
            "Only valid saved assessments are listed. Loading a previous scan "
            "never changes the stored JSON, and it does not run new security checks.",
            "disclaimer", True,
        ))
        content.addStretch()
        scroll.setWidget(page)
        return scroll

    def make_compare_card(self, label, color):
        card = QFrame()
        card.setObjectName("statCard")
        layout = QVBoxLayout(card)
        layout.setContentsMargins(17, 12, 17, 12)
        layout.setSpacing(3)
        layout.addWidget(self.make_label(label, "statHeading"))
        number = self.make_label("—", "statNumber")
        number.setStyleSheet(f"color: {color};")
        layout.addWidget(number)
        self.compare_numbers[label] = number
        return card

    def make_compare_selector(self, label, helper):
        card = QFrame()
        card.setObjectName("compareSelector")
        layout = QVBoxLayout(card)
        layout.setContentsMargins(17, 15, 17, 16)
        layout.setSpacing(9)
        layout.addWidget(self.make_label(label, "compareSelectorTitle"))
        picker = ModernComboBox()
        picker.setObjectName("assessmentPicker")
        picker.setAccessibleName("Older assessment" if label.startswith("01") else "Newer assessment")
        picker.setMinimumWidth(220)
        picker.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        picker.setMinimumContentsLength(16)
        layout.addWidget(picker)
        layout.addWidget(self.make_label(helper, "compareSelectorHelp", True))
        return card, picker

    def build_compare_page(self):
        scroll = QScrollArea()
        self.compare_scroll_area = scroll
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        page = QWidget()
        page.setObjectName("mainArea")
        content = QVBoxLayout(page)
        content.setContentsMargins(32, 27, 32, 25)
        content.setSpacing(17)

        top = QHBoxLayout()
        top.addWidget(self.make_label("EVIDENCE / COMPARISON", "eyebrow"))
        top.addStretch()
        top.addWidget(self.make_label("●  LOCAL COMPARISON", "offlineBadge"))
        content.addLayout(top)
        content.addWidget(self.make_label("Before / After", "historyTitle"))
        content.addWidget(self.make_label(
            "Compare two saved assessments of the same computer. See specific status "
            "and evidence changes without running another scan.",
            "historyDescription", True,
        ))

        pickers = QHBoxLayout()
        pickers.setSpacing(11)
        before_card, self.before_picker = self.make_compare_selector(
            "01  BEFORE", "Choose the older assessment."
        )
        after_card, self.after_picker = self.make_compare_selector(
            "02  AFTER", "Choose the newer assessment."
        )
        pickers.addWidget(before_card, 1)
        pickers.addWidget(after_card, 1)
        content.addLayout(pickers)
        self.before_picker.currentIndexChanged.connect(self.invalidate_comparison)
        self.after_picker.currentIndexChanged.connect(self.invalidate_comparison)

        actions = QHBoxLayout()
        actions.setSpacing(10)
        self.compare_button = QPushButton("Compare assessments")
        self.compare_button.setObjectName("primaryButton")
        self.compare_button.clicked.connect(self.run_comparison)
        actions.addWidget(self.compare_button)
        self.swap_button = QPushButton("Swap")
        self.swap_button.setObjectName("secondaryButton")
        self.swap_button.clicked.connect(self.swap_comparison)
        actions.addWidget(self.swap_button)
        self.demo_compare_button = QPushButton("Try demo data")
        self.demo_compare_button.setObjectName("secondaryButton")
        self.demo_compare_button.clicked.connect(self.run_demo_comparison)
        actions.addWidget(self.demo_compare_button)
        self.comparison_pdf_button = QPushButton("Export comparison PDF")
        self.comparison_pdf_button.setObjectName("secondaryButton")
        self.comparison_pdf_button.setEnabled(False)
        self.comparison_pdf_button.clicked.connect(lambda checked=False: self.choose_pdf_mode(comparison=True))
        actions.addStretch()
        actions.addWidget(self.comparison_pdf_button)
        content.addLayout(actions)

        cards = QHBoxLayout()
        cards.setSpacing(11)
        for label, color in (
            ("IMPROVED", "#15803d"),
            ("REGRESSED", "#dc2626"),
            ("OTHER CHANGES", "#b45309"),
            ("UNCHANGED", "#0f766e"),
        ):
            cards.addWidget(self.make_compare_card(label, color))
        content.addLayout(cards)
        self.comparison_status = self.make_label(
            "Choose two assessments, then compare. Existing files are never modified.",
            "compareResultHint", True,
        )
        content.addWidget(self.comparison_status)

        self.comparison_table = QTableWidget(0, 4)
        self.comparison_table.setObjectName("comparisonTable")
        self.comparison_table.setHorizontalHeaderLabels(
            ["Security check", "Before", "After", "Result"]
        )
        self.comparison_table.verticalHeader().setVisible(False)
        self.comparison_table.horizontalHeader().setSectionResizeMode(
            0, QHeaderView.ResizeMode.Stretch
        )
        for col in (1, 2):
            self.comparison_table.horizontalHeader().setSectionResizeMode(
                col, QHeaderView.ResizeMode.ResizeToContents
            )
        self.comparison_table.horizontalHeader().setSectionResizeMode(
            3, QHeaderView.ResizeMode.Stretch
        )
        self.comparison_table.setMinimumHeight(260)
        self.comparison_table.setSelectionBehavior(
            QAbstractItemView.SelectionBehavior.SelectRows
        )
        self.comparison_table.setSelectionMode(
            QAbstractItemView.SelectionMode.SingleSelection
        )
        self.comparison_table.setEditTriggers(
            QAbstractItemView.EditTrigger.NoEditTriggers
        )
        self.comparison_table.setAlternatingRowColors(True)
        self.comparison_table.setShowGrid(False)
        self.comparison_table.setMouseTracking(True)
        self.comparison_table.setItemDelegate(CleanSelectionDelegate(self.comparison_table))
        self.comparison_table.setVerticalScrollMode(
            QAbstractItemView.ScrollMode.ScrollPerPixel
        )
        palette = self.comparison_table.palette()
        palette.setColor(QPalette.ColorRole.Base, QColor("#ffffff"))
        palette.setColor(QPalette.ColorRole.AlternateBase, QColor("#f3f8fc"))
        palette.setColor(QPalette.ColorRole.Text, QColor("#24364a"))
        palette.setColor(QPalette.ColorRole.Highlight, QColor("#d9f7ee"))
        palette.setColor(QPalette.ColorRole.HighlightedText, QColor("#12434a"))
        self.comparison_table.setPalette(palette)
        self.comparison_table.itemSelectionChanged.connect(self.show_comparison_detail)
        content.addWidget(self.comparison_table)
        self.observation_panel = ObservationPanel(self)
        content.addWidget(self.observation_panel)

        content.addWidget(self.make_label(
            "HISTORICAL POLICY OUTCOME PREVIEW",
            "detailHeading",
        ))
        content.addWidget(self.make_label(
            "Compare one expected security fact across the two selected "
            "saved assessments. Matching SHA-256 fingerprints verify file "
            "consistency, not evidence origin or machine identity.",
            "historyDescription", True,
        ))

        policy_controls = QHBoxLayout()
        policy_controls.setSpacing(10)

        self.policy_check_picker = ModernComboBox()
        self.policy_check_picker.setObjectName("assessmentPicker")
        self.policy_check_picker.setAccessibleName("Policy security check")
        self.policy_check_picker.setMinimumWidth(230)

        for check_id in sorted(FACT_IDS):
            self.policy_check_picker.addItem(check_id, check_id)

        policy_controls.addWidget(self.policy_check_picker, 3)

        self.policy_expected_value = ModernContextLineEdit()
        self.policy_expected_value.setObjectName("policyExpectedValue")
        self.policy_expected_value.setAccessibleName(
            "Expected security fact value"
        )
        self.policy_expected_value.setPlaceholderText(
            "Expected: true, 0, enforcing..."
        )
        self.policy_expected_value.setMaxLength(100)

        self.policy_expected_value.setStyleSheet("""
            QLineEdit {
                background-color: #101f35;
                color: #e5f7ff;
                border: 1px solid #29445e;
                border-radius: 9px;
                padding: 9px 13px;
                font-size: 13px;
                selection-background-color: #2563eb;
            }
            QLineEdit:focus {
                border: 1px solid #43b8d3;
            }
        """)
        self.policy_expected_value.setMinimumHeight(42)
        policy_controls.addWidget(self.policy_expected_value, 2)

        self.policy_compare_button = QPushButton(
            "Preview policy outcome"
        )
        self.policy_compare_button.setObjectName("secondaryButton")
        self.policy_compare_button.clicked.connect(
            self.run_policy_timeline_preview
        )
        policy_controls.addWidget(self.policy_compare_button)

        content.addLayout(policy_controls)

        self.policy_preview_result = ModernContextPlainTextEdit()
        self.policy_preview_result.setObjectName("comparisonEvidence")
        self.policy_preview_result.setReadOnly(True)
        self.policy_preview_result.setMinimumHeight(165)

        self.policy_preview_result.setStyleSheet("""
            QPlainTextEdit {
                background-color: #101f35;
                color: #d9faff;
                border: 1px solid #29445e;
                border-radius: 10px;
                padding: 12px;
                font-family: "DejaVu Sans Mono";
                font-size: 12px;
            }
        """)


        content.addWidget(self.make_label(
            "MULTI-POLICY PREVIEW",
            "detailHeading",
        ))

        content.addWidget(self.make_label(
            "Optional: compare several user-defined policy "
            "expectations together. Enter one check=value per line. "
            "No default security baseline is assumed.",
            "historyDescription", True,
        ))

        self.policy_batch_editor = ModernContextPlainTextEdit()
        self.policy_batch_editor.setObjectName(
            "policyBatchEditor"
        )
        self.policy_batch_editor.setAccessibleName(
            "Multiline policy expectations"
        )
        self.policy_batch_editor.setPlaceholderText(
            "linux.selinux.enforcement=enforcing\\n"
            "linux.disk.luks_presence=1"
        )
        self.policy_batch_editor.setMinimumHeight(95)
        self.policy_batch_editor.setMaximumHeight(110)
        self.policy_batch_editor.setStyleSheet("""
            QPlainTextEdit {
                background-color: #101f35;
                color: #e5f7ff;
                border: 1px solid #29445e;
                border-radius: 10px;
                padding: 10px;
                font-family: "DejaVu Sans Mono";
                font-size: 12px;
            }
            QPlainTextEdit:focus {
                border: 1px solid #43b8d3;
            }
        """)
        content.addWidget(self.policy_batch_editor)


        # Friendly policy builder: explicit expectations only.
        content.addWidget(self.make_label(
            "QUICK POLICY BUILDER",
            "detailHeading",
        ))

        quick_row = QHBoxLayout()
        quick_row.setSpacing(10)

        self.policy_quick_picker = ModernComboBox()
        self.policy_quick_picker.setObjectName(
            "assessmentPicker"
        )
        self.policy_quick_picker.setAccessibleName(
            "Choose a security check"
        )
        self.policy_quick_picker.setMinimumWidth(190)

        choices = (
            ("SELinux mode", "linux.selinux.enforcement"),
            ("LUKS device count", "linux.disk.luks_presence"),
            ("Firewall service", "linux.firewalld.service"),
            ("Active firewall zones", "linux.firewalld.runtime_zones"),
            ("SSH server activation", "linux.ssh.server_state"),
            ("SSH exposure observation",
             "linux.ssh.exposure_configuration"),
        )

        for label, check_id in choices:
            self.policy_quick_picker.addItem(label, check_id)

        quick_row.addWidget(self.policy_quick_picker, 3)

        self.policy_quick_expected = ModernContextLineEdit()
        self.policy_quick_expected.setObjectName(
            "policyQuickExpected"
        )
        self.policy_quick_expected.setAccessibleName(
            "Expected value for selected security check"
        )
        self.policy_quick_expected.setPlaceholderText(
            "Expected value"
        )
        self.policy_quick_expected.setMaxLength(100)
        self.policy_quick_expected.setMinimumHeight(42)
        self.policy_quick_expected.setStyleSheet(
            self.policy_expected_value.styleSheet()
        )
        quick_row.addWidget(self.policy_quick_expected, 2)

        self.policy_add_button = QPushButton("Add rule")
        self.policy_add_button.setObjectName(
            "secondaryButton"
        )
        self.policy_add_button.clicked.connect(
            self.add_policy_rule_from_picker
        )
        quick_row.addWidget(self.policy_add_button)

        content.addLayout(quick_row)

        self.policy_add_hint = self.make_label(
            "Choose a check and enter an expected value. "
            "Add rule updates the editable policy set below.",
            "historyDescription", True,
        )
        content.addWidget(self.policy_add_hint)

        batch_actions = QHBoxLayout()
        batch_actions.addStretch()

        self.policy_batch_button = QPushButton(
            "Preview policy set"
        )
        self.policy_batch_button.setObjectName(
            "secondaryButton"
        )
        self.policy_batch_button.clicked.connect(
            self.run_policy_set_preview
        )

        batch_actions.addWidget(
            self.policy_batch_button
        )
        content.addLayout(batch_actions)

        content.addWidget(self.make_label(
            "POLICY RESULTS",
            "detailHeading",
        ))

        self.policy_results_hint = self.make_label(
            "Choose two assessments and preview a policy.",
            "historyDescription",
            True,
        )
        content.addWidget(self.policy_results_hint)

        self.policy_results_table = QTableWidget(0, 4)
        self.policy_results_table.setObjectName(
            "policyResultsTable"
        )
        self.policy_results_table.setHorizontalHeaderLabels([
            "Security check",
            "Before",
            "After",
            "Interpretation",
        ])
        self.policy_results_table.verticalHeader().hide()
        self.policy_results_table.setEditTriggers(
            QAbstractItemView.EditTrigger.NoEditTriggers
        )
        self.policy_results_table.setSelectionBehavior(
            QAbstractItemView.SelectionBehavior.SelectRows
        )
        self.policy_results_table.setSelectionMode(
            QAbstractItemView.SelectionMode.SingleSelection
        )
        self.policy_results_table.setAlternatingRowColors(True)
        self.policy_results_table.setShowGrid(False)
        self.policy_results_table.setMinimumHeight(165)
        self.policy_results_table.setMaximumHeight(350)

        header = self.policy_results_table.horizontalHeader()
        header.setSectionResizeMode(
            0, QHeaderView.ResizeMode.Stretch
        )
        header.setSectionResizeMode(
            1, QHeaderView.ResizeMode.ResizeToContents
        )
        header.setSectionResizeMode(
            2, QHeaderView.ResizeMode.ResizeToContents
        )
        header.setSectionResizeMode(
            3, QHeaderView.ResizeMode.Stretch
        )

        self.policy_results_table.setStyleSheet("""
            QTableWidget {
                background-color: #ffffff;
                alternate-background-color: #eff5fa;
                color: #20374c;
                border: 1px solid #cadbe8;
                border-radius: 10px;
                selection-background-color: #d5f7ed;
                selection-color: #153b43;
                font-size: 12px;
            }
            QHeaderView::section {
                background-color: #dfedf5;
                color: #23445e;
                border: none;
                padding: 10px 8px;
                font-weight: bold;
            }
        """)
        self.policy_results_table.hide()
        content.addWidget(self.policy_results_table)

        copy_actions = QHBoxLayout()
        copy_actions.addStretch()

        self.policy_copy_button = QPushButton(
            "Copy policy summary"
        )
        self.policy_copy_button.setObjectName("secondaryButton")
        self.policy_copy_button.setEnabled(False)
        self.policy_copy_button.setToolTip(
            "Copy policy outcomes without raw evidence or machine paths."
        )
        self.policy_copy_button.clicked.connect(
            self.copy_policy_result_summary
        )

        copy_actions.addWidget(self.policy_copy_button)
        content.addLayout(copy_actions)

        self.policy_details_toggle = QPushButton(
            "Hide technical details"
        )
        self.policy_details_toggle.setObjectName(
            "secondaryButton"
        )
        self.policy_details_toggle.setCheckable(True)
        self.policy_details_toggle.setChecked(True)
        self.policy_details_toggle.toggled.connect(
            self.policy_preview_result.setVisible
        )
        self.policy_details_toggle.toggled.connect(
            lambda visible: self.policy_details_toggle.setText(
                policy_details_toggle_label(visible)
            )
        )
        content.addWidget(self.policy_details_toggle)

        self.policy_preview_result.setMaximumHeight(190)
        content.addWidget(self.policy_preview_result)

        content.addWidget(self.make_label(
            "LIVE LINUX POLICY PREVIEW",
            "detailHeading",
        ))

        content.addWidget(self.make_label(
            "Evaluate the policy set above against fresh observations "
            "from this Linux computer. This is separate from the "
            "historical Before / After comparison. No report is saved.",
            "historyDescription", True,
        ))

        self.policy_live_input_help = self.make_label(
            policy_expectation_help(),
            "historyDescription", True,
        )
        content.addWidget(self.policy_live_input_help)

        policy_file_actions = QHBoxLayout()

        self.policy_save_button = QPushButton(
            "Save policy set"
        )
        self.policy_save_button.setObjectName(
            "secondaryButton"
        )
        self.policy_save_button.clicked.connect(
            self.save_current_policy_set
        )

        self.policy_load_button = QPushButton(
            "Load policy set"
        )
        self.policy_load_button.setObjectName(
            "secondaryButton"
        )
        self.policy_load_button.clicked.connect(
            self.load_current_policy_set
        )

        policy_file_actions.addWidget(
            self.policy_save_button
        )
        policy_file_actions.addWidget(
            self.policy_load_button
        )
        policy_file_actions.addStretch()

        content.addLayout(policy_file_actions)

        self.policy_file_hint = self.make_label(
            "Save reusable expectations locally, or load "
            "a previously saved policy set. Policy files "
            "are not authenticated assessment evidence.",
            "historyDescription", True,
        )

        content.addWidget(self.policy_file_hint)

        live_actions = QHBoxLayout()

        self.policy_live_button = QPushButton(
            "Run live policy scan"
        )
        self.policy_live_button.setObjectName("primaryButton")
        self.policy_live_button.clicked.connect(
            self.run_live_policy_scan
        )

        live_actions.addWidget(self.policy_live_button)
        live_actions.addStretch()
        content.addLayout(live_actions)

        self.policy_live_hint = self.make_label(
            "Enter one or more policy expectations above, "
            "then run a fresh read-only scan.",
            "historyDescription", True,
        )
        content.addWidget(self.policy_live_hint)

        self.policy_live_table = QTableWidget(0, 3)
        self.policy_live_table.setObjectName(
            "livePolicyResultsTable"
        )
        self.policy_live_table.setHorizontalHeaderLabels([
            "Security check",
            "Expected",
            "Live result",
        ])
        self.policy_live_table.verticalHeader().hide()
        self.policy_live_table.setEditTriggers(
            QAbstractItemView.EditTrigger.NoEditTriggers
        )
        self.policy_live_table.setSelectionBehavior(
            QAbstractItemView.SelectionBehavior.SelectRows
        )
        self.policy_live_table.setAlternatingRowColors(True)
        self.policy_live_table.setShowGrid(False)
        self.policy_live_table.setMinimumHeight(135)
        self.policy_live_table.setMaximumHeight(350)

        live_header = self.policy_live_table.horizontalHeader()
        live_header.setSectionResizeMode(
            0, QHeaderView.ResizeMode.Stretch
        )
        live_header.setSectionResizeMode(
            1, QHeaderView.ResizeMode.ResizeToContents
        )
        live_header.setSectionResizeMode(
            2, QHeaderView.ResizeMode.ResizeToContents
        )

        self.policy_live_table.setStyleSheet("""
            QTableWidget {
                background-color: #ffffff;
                alternate-background-color: #eff5fa;
                color: #20374c;
                border: 1px solid #cadbe8;
                border-radius: 10px;
                selection-background-color: #d5f7ed;
                selection-color: #153b43;
                font-size: 12px;
            }
            QHeaderView::section {
                background-color: #dfedf5;
                color: #23445e;
                border: none;
                padding: 10px 8px;
                font-weight: bold;
            }
        """)
        self.policy_live_table.hide()
        content.addWidget(self.policy_live_table)

        self._live_policy_busy = False
        self._live_policy_revision = 0
        self._live_policy_job = None

        self.policy_batch_editor.textChanged.connect(
            self.invalidate_live_policy_results
        )



        self.policy_batch_editor.textChanged.connect(
            self.invalidate_policy_timeline_preview
        )

        self.before_picker.currentIndexChanged.connect(
            self.invalidate_policy_timeline_preview
        )
        self.after_picker.currentIndexChanged.connect(
            self.invalidate_policy_timeline_preview
        )
        self.policy_check_picker.currentIndexChanged.connect(
            self.invalidate_policy_timeline_preview
        )
        self.policy_expected_value.textChanged.connect(
            self.invalidate_policy_timeline_preview
        )
        self.swap_button.clicked.connect(
            self.invalidate_policy_timeline_preview
        )
        self.demo_compare_button.clicked.connect(
            self.invalidate_policy_timeline_preview
        )
        self.invalidate_policy_timeline_preview()

        content.addWidget(self.make_label(
            "EVIDENCE CHANGE INSPECTOR", "detailHeading"
        ))
        inspector = QHBoxLayout()
        inspector.setSpacing(11)
        left = QVBoxLayout()
        left.addWidget(self.make_label("BEFORE EVIDENCE", "compareDetailHeading"))
        self.before_evidence_view = ModernContextPlainTextEdit()
        self.before_evidence_view.setObjectName("comparisonEvidence")
        self.before_evidence_view.setReadOnly(True)
        self.before_evidence_view.setMinimumHeight(185)
        left.addWidget(self.before_evidence_view)
        inspector.addLayout(left, 1)
        right = QVBoxLayout()
        right.addWidget(self.make_label("AFTER EVIDENCE", "compareDetailHeading"))
        self.after_evidence_view = ModernContextPlainTextEdit()
        self.after_evidence_view.setObjectName("comparisonEvidence")
        self.after_evidence_view.setReadOnly(True)
        self.after_evidence_view.setMinimumHeight(185)
        right.addWidget(self.after_evidence_view)
        inspector.addLayout(right, 1)
        content.addLayout(inspector)
        self.before_evidence_view.setPlainText("Choose two assessments and compare.")
        self.after_evidence_view.setPlainText("Select a result row to inspect evidence.")
        content.addWidget(self.make_label(
            "Status improvements reflect only the specific condition tested. "
            "Evidence changes do not prove remediation. UNKNOWN / N/A are not "
            "treated as successful checks. Saved files are not cryptographically verified.",
            "disclaimer", True,
        ))
        scroll.setWidget(page)
        return scroll

    def refresh_compare_choices(self):
        """Update the pickers while preserving deliberate selections."""
        try:
            entries, _ = list_saved_assessments(readable_assessment_directories(PROJECT_ROOT), limit=100)
        except OSError as exc:
            self.invalidate_comparison()
            self.comparison_status.setText(f"Unable to load assessments: {exc}")
            return
        before_previous = self.before_picker.currentData()
        after_previous = self.after_picker.currentData()
        self.before_picker.blockSignals(True)
        self.after_picker.blockSignals(True)
        self.before_picker.clear()
        self.after_picker.clear()
        for entry in entries:
            label = (f"{entry.created_at[:19].replace('T', ' ')} UTC  "
                     f"•  {entry.hostname}  •  {entry.assessment_id[:8]}")
            self.before_picker.addItem(label, str(entry.path))
            self.after_picker.addItem(label, str(entry.path))
        before_index = self.before_picker.findData(before_previous)
        after_index = self.after_picker.findData(after_previous)
        # Default to the two most recent scans, in chronological order.
        self.before_picker.setCurrentIndex(
            before_index if before_index >= 0 else (1 if len(entries) > 1 else -1)
        )
        self.after_picker.setCurrentIndex(
            after_index if after_index >= 0 else (0 if entries else -1)
        )
        self.before_picker.blockSignals(False)
        self.after_picker.blockSignals(False)
        self.compare_button.setEnabled(len(entries) >= 2)
        self.swap_button.setEnabled(len(entries) >= 2)
        current_pair = (self.before_picker.currentData(), self.after_picker.currentData())
        if current_pair != (before_previous, after_previous):
            self.invalidate_policy_timeline_preview()
        if getattr(self, "_comparison_pair", None) != current_pair and not self.compare_is_demo:
            self.invalidate_comparison()
        if len(entries) < 2:
            self.comparison_status.setText(
                "At least two saved scans are needed. Run a new scan on Overview "
                "or select Try demo data to explore the feature."
            )

    def invalidate_comparison(self, _index=None):
        self._comparison_snapshots = None
        self.comparison_result = None
        self.compare_before_data = None
        self.compare_after_data = None
        self.compare_rows = []
        self.compare_is_demo = False
        self.comparison_pdf_button.setEnabled(False)
        self.comparison_table.setRowCount(0)
        self.observation_panel.clear_comparison()
        for number in self.compare_numbers.values():
            number.setText("—")
        self.before_evidence_view.setPlainText("Run a comparison to inspect evidence.")
        self.after_evidence_view.setPlainText("Select a result row to inspect evidence.")
        before_value = self.before_picker.currentData()
        after_value = self.after_picker.currentData()
        if before_value and before_value == after_value:
            hint = "Choose two different scans before comparing."
        elif before_value and after_value and (
            self.before_picker.currentText()[:19] >= self.after_picker.currentText()[:19]
        ):
            hint = "BEFORE must be earlier than AFTER. Choose another scan or press Swap."
        else:
            hint = "Ready to compare. Choose two assessments and click Compare assessments."
        self.comparison_status.setText(hint)
        self._comparison_pair = None
        if hasattr(self, "policy_preview_result"):
            self.invalidate_policy_timeline_preview()

    def swap_comparison(self):
        old_before = self.before_picker.currentIndex()
        old_after = self.after_picker.currentIndex()
        self.before_picker.blockSignals(True)
        self.after_picker.blockSignals(True)
        self.before_picker.setCurrentIndex(old_after)
        self.after_picker.setCurrentIndex(old_before)
        self.before_picker.blockSignals(False)
        self.after_picker.blockSignals(False)
        self.invalidate_comparison()

    def invalidate_policy_timeline_preview(self, *_args):
        """Clear results when policy input or assessment selection changes."""
        update_policy_visual_results(self)
        self.policy_preview_result.setPlainText(
            "Choose two saved assessments and enter an expected fact "
            "value, then select Preview policy outcome. "
            "No security-improvement conclusion is implied."
        )

    def run_policy_timeline_preview(self):
        """Evaluate one policy against two strictly verified saved scans."""
        update_policy_visual_results(self)
        before_path = self.before_picker.currentData()
        after_path = self.after_picker.currentData()
        check_id = self.policy_check_picker.currentData()
        expected_text = self.policy_expected_value.text().strip()

        if not before_path or not after_path or before_path == after_path:
            self.policy_preview_result.setPlainText(
                "Select two different saved assessments."
            )
            return

        if check_id not in FACT_IDS or not expected_text:
            self.policy_preview_result.setPlainText(
                "Choose a security check and enter an expected value."
            )
            return

        try:
            rule = PolicyRule(
                policy_id="remeditrace_gui_preview",
                version="1.0.0",
                check_id=check_id,
                fact_id=FACT_IDS[check_id],
                scope="limited_legacy_scan",
                expected_value=parse_expected(
                    check_id, expected_text
                ),
            )

            result = compare_saved_policy_timeline(
                Path(before_path),
                Path(after_path),
                [rule],
            )

            if len(result.policy_changes) != 1:
                raise ValueError("Unexpected policy result count")

            change = result.policy_changes[0]
            update_policy_visual_results(
                self, [rule], result.policy_changes
            )
            changed_facts = sum(
                item.change_type != "unchanged"
                for item in result.fact_changes
            )

        except (
            OSError, ValueError, TypeError,
            KeyError, UnicodeError,
        ) as exc:
            self.policy_preview_result.setPlainText(
                "POLICY COMPARISON REFUSED\n"
                f"Error category: {type(exc).__name__}\n"
                "Check the expected value, both SHA-256 sidecars, "
                "saved assessment integrity, same-host fields "
                "and chronological order. No results were accepted."
            )
            return

        self.policy_preview_result.setPlainText(
            "HISTORICAL POLICY OUTCOME PREVIEW\n"
            f"Check: {check_id}\n"
            f"Expected fact: {expected_text}\n"
            f"Before: {change.before_status}\n"
            f"After: {change.after_status}\n"
            f"Policy outcome changed: "
            f"{'yes' if change.result_changed else 'no'}\n"
            f"Changed fact records: {changed_facts}\n"
            f"Before SHA-256: {result.before_fingerprint}\n"
            f"After SHA-256: {result.after_fingerprint}\n"
            "Evidence origin: NOT AUTHENTICATED\n"
            "Host identity: NOT CRYPTOGRAPHICALLY VERIFIED\n"
            "No automatic security-improvement conclusion."
        )

    def add_policy_rule_from_picker(self):
        """Add one explicitly selected rule to the editable draft."""
        check_id = self.policy_quick_picker.currentData()
        value = self.policy_quick_expected.text().strip()

        if check_id not in FACT_IDS or not value:
            self.policy_add_hint.setText(
                "Choose a check and enter an expected value."
            )
            return

        existing = self.policy_batch_editor.toPlainText()
        new_line = f"{check_id}={value}"

        if existing.strip():
            candidate = existing.rstrip() + "\n" + new_line
        else:
            candidate = new_line

        try:
            parse_gui_policy_set(candidate)
        except (ValueError, TypeError) as exc:
            self.policy_add_hint.setText(
                "Rule not added: " + str(exc)
            )
            return

        self.policy_batch_editor.setPlainText(candidate)
        self.policy_quick_expected.clear()
        self.policy_add_hint.setText(
            "Rule added to draft. Click Preview policy set "
            "to evaluate the selected assessments."
        )

    def run_policy_set_preview(self):
        """Compare multiple user-specified rules using verified files."""
        update_policy_visual_results(self)
        before_path = self.before_picker.currentData()
        after_path = self.after_picker.currentData()

        if (
            not before_path
            or not after_path
            or before_path == after_path
        ):
            self.policy_preview_result.setPlainText(
                "Select two different saved assessments."
            )
            return

        try:
            rules = parse_gui_policy_set(
                self.policy_batch_editor.toPlainText()
            )

            result = compare_saved_policy_timeline(
                Path(before_path),
                Path(after_path),
                rules,
            )

            if (
                result.before_fingerprint != "match"
                or result.after_fingerprint != "match"
            ):
                raise ValueError(
                    "Unverified assessment fingerprint"
                )

            changes = {
                change.policy_id: change
                for change in result.policy_changes
            }

            expected_ids = {
                rule.policy_id for rule in rules
            }

            if (
                len(changes) != len(rules)
                or set(changes) != expected_ids
            ):
                raise ValueError(
                    "Unexpected policy results"
                )

            lines = [
                "HISTORICAL POLICY SET PREVIEW",
                "=============================",
                f"Policies evaluated: {len(rules)}",
                "",
            ]

            for rule in rules:
                change = changes[rule.policy_id]

                lines.extend([
                    f"Check: {rule.check_id}",
                    f"Expected: {rule.expected_value!r}",
                    f"Before: {change.before_status}",
                    f"After: {change.after_status}",
                    "Outcome changed: "
                    + (
                        "yes" if change.result_changed
                        else "no"
                    ),
                    "",
                ])

            changed_facts = sum(
                item.change_type != "unchanged"
                for item in result.fact_changes
            )

            update_policy_visual_results(
                self, rules, result.policy_changes
            )

            lines.extend([
                f"Changed typed fact records: {changed_facts}",
                "Before SHA-256: match",
                "After SHA-256: match",
                "Evidence origin: NOT AUTHENTICATED",
                "Host identity: NOT CRYPTOGRAPHICALLY VERIFIED",
                "No automatic security-improvement conclusion.",
                "Saved assessments were not modified.",
            ])

        except (
            OSError, ValueError, TypeError,
            KeyError, UnicodeError,
        ) as exc:
            self.policy_preview_result.setPlainText(
                "POLICY SET COMPARISON REFUSED\n"
                f"Error category: {type(exc).__name__}\n"
                "Enter up to six unique check_id=value lines. "
                "Use valid typed values and two intact, "
                "chronologically ordered assessments from "
                "the same reported host."
            )
            return

        self.policy_preview_result.setPlainText(
            "\n".join(lines)
        )

    def copy_policy_result_summary(self):
        """Copy the displayed policy outcomes on explicit user action."""
        rows = getattr(self, "_policy_summary_rows", ())

        if not rows:
            self.policy_results_hint.setText(
                "Preview a policy before copying results."
            )
            return

        summary = format_policy_results_copy(rows)
        QApplication.clipboard().setText(summary)

        self.policy_results_hint.setText(
            "Policy summary copied. Clipboard contents may "
            "be accessible to other local applications."
        )

    def save_current_policy_set(self):
        """Save validated expectations on explicit user request."""

        from PySide6.QtWidgets import QFileDialog
        from security_evidence_reporter.policy_set_storage import (
            save_policy_set,
        )

        try:
            rules = parse_gui_policy_set(
                self.policy_batch_editor.toPlainText()
            )
            validate_live_rules(rules)

        except (ValueError, TypeError):
            self.policy_file_hint.setText(
                "Enter a valid policy set before saving."
            )
            return

        filename, _ = QFileDialog.getSaveFileName(
            self,
            "Save RemediTrace policy set",
            "policy-set.json",
            "RemediTrace policy sets (*.json)",
        )

        if not filename:
            return

        if not filename.lower().endswith(".json"):
            filename += ".json"

        try:
            save_policy_set(
                filename, rules, parse_gui_policy_set
            )

        except FileExistsError:
            self.policy_file_hint.setText(
                "File already exists. Choose a new filename. "
                "Existing files are never overwritten."
            )
            return

        except (OSError, ValueError, TypeError):
            self.policy_file_hint.setText(
                "Policy set could not be saved safely."
            )
            return

        self.policy_file_hint.setText(
            "Policy set saved locally. "
            "No assessment evidence was included."
        )

    def load_current_policy_set(self):
        """Validate a local policy file before changing editor input."""

        from PySide6.QtWidgets import QFileDialog
        from security_evidence_reporter.policy_set_storage import (
            load_policy_set,
        )

        filename, _ = QFileDialog.getOpenFileName(
            self,
            "Load RemediTrace policy set",
            "",
            "RemediTrace policy sets (*.json)",
        )

        if not filename:
            return

        try:
            text, legacy = load_policy_set(
                filename, parse_gui_policy_set, with_legacy=True
            )

        except (
            OSError, ValueError, TypeError,
            RecursionError, OverflowError,
        ):
            self.policy_file_hint.setText(
                "Policy file refused. Invalid format, "
                "unsupported version or inconsistent expectations. "
                "Existing editor input was preserved."
            )
            return

        self.policy_batch_editor.setPlainText(text)

        self.policy_file_hint.setText(
            "Policy set loaded. Review its expectations "
            "before starting a fresh scan."
            + (" Legacy IDs normalized to stable definition IDs; original file unchanged." if legacy else "")
        )

    def invalidate_live_policy_results(self, *_args):
        """Hide results when policy expectations are edited."""
        self._live_policy_revision += 1
        self.policy_live_table.setRowCount(0)
        self.policy_live_table.hide()

        if self._live_policy_busy:
            self.policy_live_hint.setText(
                "Policy input changed during scanning. "
                "The previous scan result will be discarded."
            )
        else:
            self.policy_live_hint.setText(
                "Ready for a fresh read-only policy scan."
            )

    def run_live_policy_scan(self):
        """Start a live policy preview without blocking the GUI."""
        if self._live_policy_busy:
            return

        self.invalidate_live_policy_results()

        try:
            rules = parse_gui_policy_set(
                self.policy_batch_editor.toPlainText()
            )
            validate_live_rules(rules)
        except LiveExpectationError as error:
            self.policy_live_hint.setText(str(error))
            return
        except (ValueError, TypeError):
            self.policy_live_hint.setText(
                "Invalid policy set. Enter one to six unique "
                "check_id=value rules with valid expected values."
            )
            return

        self._live_policy_busy = True
        self.policy_live_button.setEnabled(False)
        self.policy_live_hint.setText(
            "Running read-only Linux checks..."
        )

        revision = self._live_policy_revision
        job = LivePolicyJob(rules, revision)
        self._live_policy_job = job

        job.signals.completed.connect(
            self.receive_live_policy_result
        )

        try:
            QThreadPool.globalInstance().start(job)
        except RuntimeError:
            self._live_policy_busy = False
            self._live_policy_job = None
            self.policy_live_button.setEnabled(True)
            self.policy_live_hint.setText(
                "Unable to start the live scan."
            )

    def receive_live_policy_result(self, payload):
        """Display worker results in the GUI thread."""
        revision, rows = payload

        self._live_policy_busy = False
        self.policy_live_button.setEnabled(True)
        self._live_policy_job = None

        if revision != self._live_policy_revision:
            self.policy_live_hint.setText(
                "Policy inputs changed during the scan. "
                "Run the scan again for the current policy set."
            )
            return

        if rows is None:
            self.policy_live_hint.setText(
                "LIVE POLICY SCAN UNAVAILABLE. "
                "Check the scan environment and available observations. "
                "No result was accepted."
            )
            return

        colors = {
            "PASS": "#15803d",
            "FAIL": "#b91c1c",
            "NOT_EVALUATED": "#64748b",
        }

        self.policy_live_table.setRowCount(len(rows))

        for row_index, values in enumerate(rows):
            for column, value in enumerate(values):
                item = QTableWidgetItem(value)

                if column == 2:
                    item.setForeground(
                        QBrush(QColor(colors[value]))
                    )
                    font = item.font()
                    font.setBold(True)
                    item.setFont(font)

                self.policy_live_table.setItem(
                    row_index, column, item
                )

            self.policy_live_table.setRowHeight(
                row_index, 48
            )

        self.policy_live_table.setFixedHeight(
            max(130, min(350, 48 * len(rows) + 55))
        )
        self.policy_live_table.show()

        statuses = [row[2] for row in rows]

        self.policy_live_hint.setText(
            f"Live policy preview: {statuses.count('PASS')} matched, "
            f"{statuses.count('FAIL')} did not match, "
            f"{statuses.count('NOT_EVALUATED')} not evaluated. "
            "No remediation or report saving performed. "
            "Results do not certify system security."
        )

        self.compare_scroll_area.ensureWidgetVisible(
            self.policy_live_table, 0, 24
        )

    def run_comparison(self):
        before_path = self.before_picker.currentData()
        after_path = self.after_picker.currentData()
        if not before_path or not after_path or before_path == after_path:
            self.invalidate_comparison()
            QMessageBox.warning(self, "Choose two scans", "Select two different saved assessments.")
            return
        self.perform_comparison(Path(before_path), Path(after_path), is_demo=False)

    def run_demo_comparison(self):
        before_path = PROJECT_ROOT / "examples" / "before.json"
        after_path = PROJECT_ROOT / "examples" / "after.json"
        if not before_path.is_file() or not after_path.is_file():
            self.invalidate_comparison()
            QMessageBox.information(
                self, "Demo unavailable", "The examples/before.json and after.json files were not found."
            )
            return
        self.perform_comparison(before_path, after_path, is_demo=True)

    def perform_comparison(self, before_path, after_path, is_demo=False):
        """Load, validate and compare two stored JSON files without writing them."""
        self.invalidate_comparison()
        try:
            before_saved = load_verified(Path(before_path))
            after_saved = load_verified(Path(after_path))
            before, after = before_saved.assessment, after_saved.assessment
            summary = build_comparison_summary(before, after)
        except (OSError, ValueError, KeyError, TypeError, UnicodeError) as exc:
            self.invalidate_comparison()
            QMessageBox.warning(self, "Comparison unavailable", str(exc))
            return
        self.compare_before_data = before
        self.compare_after_data = after
        self.compare_is_demo = is_demo
        self.observation_panel.load_pair(
            before_saved, after_saved, is_demo
        )
        self.comparison_result = summary
        self.compare_rows = summary["changes"]
        self._comparison_pair = (str(before_path), str(after_path))
        self._comparison_snapshots = (before_saved, after_saved)
        self.comparison_pdf_button.setEnabled(True)
        counts = summary["counts"]
        for label, count in (
            ("IMPROVED", counts["improved"]),
            ("REGRESSED", counts["regressed"]),
            ("OTHER CHANGES", sum(counts[k] for k in (
                "changed", "evidence_changed", "added", "removed"
            ))),
            ("UNCHANGED", counts["unchanged"]),
        ):
            self.compare_numbers[label].setText(str(count))

        self.comparison_table.blockSignals(True)
        self.comparison_table.clearSelection()
        self.comparison_table.setRowCount(len(self.compare_rows))
        label_colors = {
            "improved": "#15803d", "regressed": "#dc2626",
            "changed": "#b45309", "evidence_changed": "#b45309",
            "added": "#0f766e", "removed": "#b45309",
            "unchanged": "#64748b",
        }
        for row, change in enumerate(self.compare_rows):
            values = (
                change["title"],
                (change["before_status"] or "—").upper(),
                (change["after_status"] or "—").upper(),
                change["label"],
            )
            for column, value in enumerate(values):
                item = QTableWidgetItem(value)
                item.setForeground(QBrush(QColor(
                    label_colors[change["category"]] if column == 3 else "#24364a"
                )))
                if column == 3:
                    font = item.font()
                    font.setBold(True)
                    item.setFont(font)
                self.comparison_table.setItem(row, column, item)
            self.comparison_table.setRowHeight(row, 54)
        self.comparison_table.blockSignals(False)
        if self.compare_rows:
            self.comparison_table.selectRow(0)
            self.show_comparison_detail()
        else:
            self.before_evidence_view.setPlainText("No checks found.")
            self.after_evidence_view.setPlainText("No checks found.")
        prefix = "DEMO DATA — " if is_demo else "Saved assessments — "
        self.comparison_status.setText(
            f"{prefix}{summary['hostname']}  •  "
            f"{len(self.compare_rows)} check IDs compared  •  "
            f"{counts['improved']} improved  •  {counts['regressed']} regressed. "
            "Status changes do not automatically establish a security fix."
        )

    def show_comparison_detail(self):
        selected = self.comparison_table.selectionModel().selectedRows()
        row = selected[0].row() if selected else -1
        if not (0 <= row < len(self.compare_rows)):
            self.before_evidence_view.setPlainText("Select a finding.")
            self.after_evidence_view.setPlainText("Select a finding.")
            return
        change = self.compare_rows[row]
        for view, finding in (
            (self.before_evidence_view, change["before_finding"]),
            (self.after_evidence_view, change["after_finding"]),
        ):
            if finding is None:
                view.setPlainText("Not present in this assessment.")
            else:
                view.setPlainText(json.dumps({
                    "check_id": finding["check_id"],
                    "status": finding["status"],
                    "summary": finding.get("summary"),
                    "evidence": finding["evidence"],
                    "recommendation": finding.get("recommendation"),
                }, indent=2, ensure_ascii=False))

    def choose_pdf_mode(self, *, comparison=False):
        shareable = choose_export_mode(self, comparison=comparison)
        if shareable is None:
            return
        if comparison:
            self.export_comparison_pdf(shareable=shareable)
        else:
            self.export_pdf(shareable=shareable)

    def export_comparison_pdf(self, *, shareable=False):
        if self.comparison_result is None:
            return
        label = "demo-comparison" if self.compare_is_demo else "comparison"
        try:
            current = tuple(load_verified(Path(p)) for p in self._comparison_pair)
            if current != self._comparison_snapshots:
                raise ValueError("Selected evidence changed. Compare the pair again.")
            if shareable:
                path = reports_directory(create=True) / f"shareable-comparison-{uuid4().hex}.pdf"
                output = generate_shareable_comparison_pdf(current[0], current[1], path)
            else:
                path = reports_directory(create=True) / f"{label}-{uuid4().hex}.pdf"
                output = generate_comparison_pdf(current[0].assessment, current[1].assessment, path, source_snapshots=current)
        except (OSError, ValueError, KeyError, TypeError) as exc:
            self.invalidate_comparison()
            QMessageBox.warning(self, "PDF export failed", str(exc))
            return
        self.comparison_status.setText(f"Comparison PDF saved: {output}")
        QDesktopServices.openUrl(QUrl.fromLocalFile(str(output.resolve())))

    def navigate(self, index):
        """Switch between dashboard and history screens."""

        self.pages.setCurrentIndex(index)
        for button, selected in (
            (self.overview_nav, index == 0),
            (self.history_nav, index == 1),
            (self.compare_nav, index == 2),
            (self.verification_nav, index == 3),
            (self.guidance_nav, index == 4),
            (self.proof_nav, index == 5),
        ):
            button.setObjectName("sideNavActive" if selected else "sideNav")
            button.style().unpolish(button)
            button.style().polish(button)
        if index == 1:
            self.refresh_history()
        elif index == 2:
            self.refresh_compare_choices()
        elif index == 3:
            self.refresh_verification()
        elif index == 4:
            self.refresh_guidance()
        elif index == 5:
            self.refresh_proof_choices()

    def refresh_history(self):
        """Read validated local assessment metadata without modifying files."""

        try:
            entries, skipped = list_saved_assessments(
                readable_assessment_directories(PROJECT_ROOT), limit=100
            )
        except OSError as exc:
            QMessageBox.warning(self, "History unavailable", str(exc))
            return

        self.history_entries = entries
        self.history_table.blockSignals(True)
        self.history_table.clearSelection()
        self.history_table.setRowCount(len(entries))
        for row, entry in enumerate(entries):
            date = entry.created_at[:19].replace("T", " ")
            integrity = verify_fingerprint(entry.path)
            integrity_text, integrity_color = FINGERPRINT_LABELS[integrity.status]
            columns = (
                date, entry.hostname, str(entry.checks),
                str(entry.passed), str(entry.attention), integrity_text
            )
            for column, value in enumerate(columns):
                item = QTableWidgetItem(value)
                # Explicit text colors prevent illegible KDE dark-theme rows.
                item.setForeground(QBrush(QColor("#24364a")))
                if column in (2, 3, 4):
                    item.setTextAlignment(
                        Qt.AlignmentFlag.AlignCenter
                        | Qt.AlignmentFlag.AlignVCenter
                    )
                if column == 3:
                    item.setForeground(QBrush(QColor("#15803d")))
                elif column == 4 and entry.attention:
                    item.setForeground(QBrush(QColor("#b45309")))
                elif column == 5:
                    item.setForeground(QBrush(QColor(integrity_color)))
                    font = item.font()
                    font.setBold(True)
                    item.setFont(font)
                self.history_table.setItem(row, column, item)
            self.history_table.setRowHeight(row, 46)
        self.history_table.blockSignals(False)

        self.open_history_button.setEnabled(False)
        self.history_selection_summary.setText(
            "Choose a row to preview its details."
        )
        message = f"{len(entries)} saved assessments available (most recent 100)."
        if skipped:
            message += f"  {skipped} invalid or unreadable file(s) skipped."
        self.history_status.setText(message)

    def history_selection_changed(self):
        selected_rows = self.history_table.selectionModel().selectedRows()
        row = selected_rows[0].row() if selected_rows else -1
        valid = 0 <= row < len(self.history_entries)
        self.open_history_button.setEnabled(valid)
        if valid:
            entry = self.history_entries[row]
            date = entry.created_at[:19].replace("T", " ")
            self.history_selection_summary.setText(
                f"{date} UTC   •   {entry.hostname}   •   "
                f"{entry.checks} checks   •   {entry.passed} passed   •   "
                f"{entry.attention} attention   •   "
                f"{FINGERPRINT_LABELS[verify_fingerprint(entry.path).status][0]}"
            )
        else:
            self.history_selection_summary.setText(
                "Choose a row to preview its details."
            )

    def open_history_selection(self):
        selected_rows = self.history_table.selectionModel().selectedRows()
        row = selected_rows[0].row() if selected_rows else -1
        if not (0 <= row < len(self.history_entries)):
            return
        entry = self.history_entries[row]
        if not self.fingerprint_allows_use(entry.path):
            return
        try:
            assessment = load_saved_assessment(entry.path)
        except (OSError, ValueError, TypeError, KeyError) as exc:
            QMessageBox.warning(
                self, "Cannot open assessment", f"Assessment file is invalid: {exc}"
            )
            self.refresh_history()
            return

        self.show_results(assessment, str(entry.path), source="history")
        self.navigate(0)

    def apply_styles(self):
        self.setStyleSheet("""
            QWidget#root, QWidget#mainArea { background: #f1f5f9; color: #17233a; }
            QFrame#sidebar { background: #0c172a; }
            QLabel#brandIcon { background: transparent; border: none; }
            QLabel#brandName { color: #f5fffd; font-size: 17px; font-weight: 900; }
            QLabel#brandEdition { color: #5eead4; font-size: 10px; font-weight: 800;
                }
            QLabel#sideCaption { color: #7290ab; font-size: 10px; font-weight: 800; }
            QPushButton#sideNavActive { color: #5eead4; background: #15334a;
                border: 0; text-align: left; padding: 12px;
                border-radius: 9px; font-weight: 700; font-size: 13px; }
            QPushButton#sideNav { color: #cbd5e1; background: transparent;
                border: 0; text-align: left; padding: 12px;
                border-radius: 9px; font-size: 13px; }
            QPushButton#sideNav:hover { color: #5eead4; background: #132940; }
            QLabel#sideStep { color: #cbd5e1; font-size: 12px; padding: 5px 0; }
            QLabel#sideNote { color: #9fb1c6; font-size: 11px; }
            QLabel#sideFooter { color: #64748b; font-size: 10px; }
            QLabel#eyebrow { color: #64748b; font-size: 11px; font-weight: 800; }
            QLabel#offlineBadge { color: #047857; background: #d1fae5;
                border-radius: 11px; padding: 7px 12px; font-size: 10px; font-weight: 800; }
            QFrame#hero { background: qlineargradient(x1:0,y1:0,x2:1,y2:1,
                stop:0 #102741, stop:1 #087e82); border-radius: 18px; }
            QLabel#heroTitle { color: white; font-size: 26px; font-weight: 800; }
            QLabel#heroBody { color: #d8f4f4; font-size: 13px; }
            QPushButton#primaryButton { background: #c6f7db; color: #123c39;
                border: 0; border-radius: 9px; padding: 9px 21px;
                font-weight: 800; font-size: 13px; }
            QPushButton#primaryButton:hover { background: #ecfdf5; }
            QPushButton#primaryButton:disabled { background: #b8c9cc; color: #5d6b70; }
            QFrame#statCard { background: white; border: 1px solid #dfe8ef;
                border-radius: 14px; }
            QLabel#statHeading { color: #64748b; font-size: 10px; font-weight: 800; }
            QLabel#statNumber { font-size: 27px; font-weight: 800; }
            QLabel#statHint { color: #8996a7; font-size: 10px; }
            QLabel#sectionTitle { color: #17233a; font-size: 19px; font-weight: 800; }
            QLabel#historyTitle { color: #17233a; font-size: 29px; font-weight: 800; }
            QLabel#historyDescription { color: #64748b; font-size: 13px; }
            QLabel#sectionHint { color: #64748b; font-size: 11px; }
            QPushButton#secondaryButton { background: white; color: #0f455b;
                border: 1px solid #c9d6e3; border-radius: 8px;
                padding: 10px 15px; font-weight: 700; }
            QPushButton#secondaryButton:hover { background: #e8f4f5; }
            QPushButton#secondaryButton:disabled { color: #94a3b8; background: #f2f5f8; }
            QTableWidget#findingsTable, QTableWidget#historyTable {
                background: white; border: 1px solid #dfe8ef;
                border-radius: 12px; color: #24364a; font-size: 12px;
                selection-background-color: #d9f7ee;
                selection-color: #12434a; }
            QTableWidget#findingsTable::item,
            QTableWidget#historyTable::item { padding: 7px; }
            /* Explicit alternating backgrounds override KDE dark-theme rows. */
            QTableWidget#findingsTable,
            QTableWidget#historyTable {
                background-color: #ffffff;
                alternate-background-color: #f3f8fc;
                color: #24364a;
                gridline-color: transparent;
            }
            /* Smooth, full-row highlight with no focus box on Overview. */
            QTableWidget#findingsTable::item {
                color: #24364a;
                border: none;
                padding: 9px 12px;
            }
            QTableWidget#findingsTable::item:hover:!selected {
                background-color: #eaf8f5;
                color: #17394b;
            }
            QTableWidget#findingsTable::item:selected {
                background-color: #d9f7ee;
                color: #12434a;
                border: none;
            }
            QTableWidget#findingsTable::item:focus {
                outline: none;
                border: none;
            }
            QTableWidget#historyTable::item {
                color: #24364a;
                border: none;
                padding: 9px 12px;
            }
            QTableWidget#historyTable::item:hover:!selected {
                background-color: #eaf8f5;
                color: #17394b;
            }
            QTableWidget#historyTable::item:selected {
                background-color: #d9f7ee;
                color: #12434a;
                border: none;
            }
            QTableWidget#historyTable::item:focus {
                outline: none;
                border: none;
            }
            QTableWidget#findingsTable QHeaderView::section,
            QTableWidget#historyTable QHeaderView::section {
                background: #e8f0f6;
                color: #24425b;
                font-weight: 800;
                border: 0;
                padding: 11px;
            }
            QTableWidget#findingsTable QScrollBar:vertical,
            QTableWidget#historyTable QScrollBar:vertical {
                background: #eef4f8;
                border: none;
                width: 12px;
                margin: 3px 2px;
                border-radius: 6px;
            }
            QTableWidget#findingsTable QScrollBar::handle:vertical,
            QTableWidget#historyTable QScrollBar::handle:vertical {
                background: #c0d3dd;
                min-height: 32px;
                border-radius: 5px;
            }
            QTableWidget#findingsTable QScrollBar::handle:vertical:hover,
            QTableWidget#historyTable QScrollBar::handle:vertical:hover {
                background: #7caeb8;
            }
            QTableWidget#findingsTable QScrollBar::add-line:vertical,
            QTableWidget#findingsTable QScrollBar::sub-line:vertical,
            QTableWidget#historyTable QScrollBar::add-line:vertical,
            QTableWidget#historyTable QScrollBar::sub-line:vertical {
                height: 0px;
                border: none;
            }
            QTableWidget#findingsTable QScrollBar::add-page:vertical,
            QTableWidget#findingsTable QScrollBar::sub-page:vertical,
            QTableWidget#historyTable QScrollBar::add-page:vertical,
            QTableWidget#historyTable QScrollBar::sub-page:vertical {
                background: transparent;
            }
            QFrame#historySelectionCard {
                background: #eaf8f4;
                border: 1px solid #cfede4;
                border-radius: 10px;
            }
            QLabel#historySelectionCaption {
                color: #0f766e;
                font-size: 10px;
                font-weight: 800;
            }
            QLabel#historySelectionSummary {
                color: #24465a;
                font-size: 11px;
            }
            QHeaderView::section { background: #e9eff5; color: #334155;
                font-weight: 800; border: 0; padding: 10px; }
            QFrame#detailCard { background: white; border: 1px solid #dfe8ef;
                border-radius: 12px; }
            QLabel#detailHeading { color: #64748b; font-size: 10px; font-weight: 800; }
            QLabel#selectedFinding { color: #24364a; font-size: 12px;
                font-weight: 700; padding: 2px 1px; }
            QLabel#inspectorBadge { color: #64748b; background: #edf2f7;
                border-radius: 8px; padding: 5px 9px;
                font-size: 10px; font-weight: 800; }
            QPushButton#copyButton { color: #0f766e; background: #effcf8;
                border: 1px solid #bcece1; border-radius: 8px;
                font-size: 11px; font-weight: 800; padding: 7px 11px; }
            QPushButton#copyButton:hover { background: #d9f7ee; }
            QPushButton#copyButton:disabled { color: #94a3b8;
                background: #f1f5f9; border-color: #e2e8f0; }
            QPlainTextEdit#evidenceView { background: #101d30; color: #bde8d7;
                border: 0; border-radius: 9px; padding: 12px;
                font-family: 'DejaVu Sans Mono', monospace; font-size: 11px; }
            QLabel#pathText { color: #475569; font-size: 11px; }
            QLabel#integrityStatus { color: #64748b; font-size: 11px; font-weight: 800; }
            /* Recheck is an action, not a permanent green success indicator. */
            QPushButton#verificationActionButton {
                color: #0c5963; background: #ffffff;
                border: 1px solid #76c9bd; border-radius: 8px;
                padding: 10px 17px; font-weight: 800;
            }
            QPushButton#verificationActionButton:hover {
                color: #083f45; background: #e7f8f3; border-color: #0d9488;
            }
            QPushButton#verificationActionButton:disabled {
                color: #94a3b8; background: #f2f5f8; border-color: #dce5eb;
            }
            QLabel#verificationFeedback {
                color: #30536c; background: #e9f1fb;
                border: 1px solid #d0e0f2; border-radius: 9px;
                padding: 11px 13px; font-size: 12px;
            }
            QLabel#verificationFeedback[result="problem"] {
                color: #8a2528; background: #fff1f1;
                border: 1px solid #f2c8ca;
            }
            QLabel#verificationFeedback[result="good"] {
                color: #166534; background: #ecfdf3;
                border: 1px solid #b9ebc8;
            }
            QLabel#verificationFeedback[result="unverified"] {
                color: #5e6681; background: #f2f4f8;
                border: 1px solid #dce1e9;
            }
            QFrame#verificationDemoCard {
                background: #ffffff; border: 1px solid #cfe6e3;
                border-radius: 13px;
            }
            QLabel#demoTitle { color: #0c6170; font-size: 11px; font-weight: 900; }
            QFrame#demoBeforePanel { background: #eafaf2; border: 1px solid #bce8d2;
                border-radius: 10px; }
            QFrame#demoAfterPanel { background: #fff0f0; border: 1px solid #f3cdcd;
                border-radius: 10px; }
            QLabel#demoPanelTitle { color: #50677a; font-size: 10px; font-weight: 800; }
            QLabel#demoBeforeValue { color: #15803d; font-size: 21px; font-weight: 900; }
            QLabel#demoAfterValue { color: #b91c1c; font-size: 21px; font-weight: 900; }
            QLabel#demoPanelNote { color: #24364a; font-size: 12px; }
            QLabel#demoExplanation { color: #526b7d; font-size: 11px; }
            QTableWidget#verificationTable {
                background-color: #ffffff; alternate-background-color: #f3f8fc;
                color: #24364a; border: 1px solid #dfe8ef;
                border-radius: 12px; selection-background-color: #e7effa;
                selection-color: #24364a; gridline-color: transparent;
                font-size: 12px;
            }
            QTableWidget#verificationTable::item {
                padding: 9px 12px; border: none;
            }
            QTableWidget#verificationTable::item:hover:!selected {
                background-color: #eff4fa;
            }
            QTableWidget#verificationTable::item:selected {
                background-color: #e7effa; border: none;
            }
            QTableWidget#verificationTable QHeaderView::section {
                background: #e8f0f6; color: #24425b;
                font-weight: 800; border: none; padding: 11px;
            }
            QLabel#disclaimer { color: #64748b; font-size: 10px; }
            /* Guided proof action buttons — deep teal with high-contrast white text. */
            QPushButton#proofPrimaryButton {
                color: #ffffff;
                background-color: #08727a;
                border: 1px solid #08636c;
                border-radius: 10px;
                padding: 11px 23px;
                font-size: 13px;
                font-weight: 800;
                min-height: 21px;
            }
            QPushButton#proofPrimaryButton:hover {
                background-color: #095d66;
                border-color: #064f58;
            }
            QPushButton#proofPrimaryButton:pressed {
                background-color: #074a53;
            }
            QPushButton#proofPrimaryButton:focus {
                border: 2px solid #123c51;
            }
            QPushButton#proofPrimaryButton:disabled {
                background-color: #e2e8ed;
                color: #788999;
                border: 1px solid #d4dfe5;
            }
            /* Less-important actions remain clearly clickable but visually quieter. */
            QPushButton#proofSecondaryButton {
                color: #13465c;
                background-color: #ffffff;
                border: 1px solid #b9ccd9;
                border-radius: 10px;
                padding: 11px 20px;
                font-size: 13px;
                font-weight: 750;
                min-height: 21px;
            }
            QPushButton#proofSecondaryButton:hover {
                color: #08636c;
                background-color: #eaf8f5;
                border-color: #5dafa9;
            }
            QPushButton#proofSecondaryButton:pressed {
                background-color: #d5f0eb;
            }
            QPushButton#proofSecondaryButton:focus {
                border: 2px solid #0e817f;
            }
            QPushButton#proofSecondaryButton:disabled {
                color: #94a3b8;
                background-color: #f3f6f9;
                border-color: #dfe7ee;
            }
            QFrame#proofStepCard { background: #ffffff; border: 1px solid #dfe8ef;
                border-radius: 12px; }
            QLabel#proofStepTitle { color: #17324d; font-size: 14px; font-weight: 800; }
            QLabel#proofFeedback { color: #0f766e; font-size: 12px;
                padding: 10px 3px; }
            QFrame#compareSelector { background: #ffffff; border: 1px solid #dfe8ef;
                border-radius: 13px; }
            QLabel#compareSelectorTitle { color: #0f766e; font-size: 10px;
                font-weight: 800; }
            QLabel#compareSelectorHelp { color: #64748b; font-size: 11px; }
            /* Assessment pickers: modern flat buttons, no native KDE arrows. */
            QComboBox#assessmentPicker {
                background: #f8fbfd; color: #17324d;
                border: 1px solid #cadce7; border-radius: 10px;
                padding: 9px 47px 9px 13px;
                font-size: 12px; min-height: 24px;
                selection-background-color: #d9f7ee;
                selection-color: #12434a;
            }
            QComboBox#assessmentPicker:hover {
                background: #ffffff; border: 1px solid #7cc9bb;
            }
            QComboBox#assessmentPicker:focus,
            QComboBox#assessmentPicker:on {
                background: #ffffff; border: 1px solid #0d9488;
            }
            QComboBox#assessmentPicker::drop-down {
                subcontrol-origin: padding;
                subcontrol-position: top right;
                width: 39px;
                background: #ecf7f5;
                border: none;
                border-left: 1px solid #dbe9eb;
                border-top-right-radius: 9px;
                border-bottom-right-radius: 9px;
            }
            QComboBox#assessmentPicker::down-arrow {
                image: none; width: 0px; height: 0px;
            }
            QComboBox#assessmentPicker QAbstractItemView {
                background-color: #ffffff; alternate-background-color: #ffffff;
                color: #17324d; border: 0; outline: 0;
                selection-background-color: #d9f7ee;
                selection-color: #12434a;
            }
            QTableWidget#comparisonTable { background-color: #ffffff;
                alternate-background-color: #f3f8fc; color: #24364a;
                selection-background-color: #d9f7ee; selection-color: #12434a;
                border: 1px solid #dfe8ef; border-radius: 12px;
                gridline-color: transparent; font-size: 12px; }
            QTableWidget#comparisonTable::item { padding: 10px 12px;
                border: none; color: #24364a; }
            QTableWidget#comparisonTable::item:selected { background-color: #d9f7ee;
                color: #12434a; border: none; }
            QTableWidget#comparisonTable::item:hover:!selected {
                background-color: #eaf8f5; }
            QTableWidget#comparisonTable QHeaderView::section { background: #e8f0f6;
                color: #24425b; font-weight: 800; border: none; padding: 11px; }
            QTableWidget#comparisonTable QScrollBar:vertical {
                background: #eef4f8; width: 11px; border: none;
                margin: 3px 2px; border-radius: 5px;
            }
            QTableWidget#comparisonTable QScrollBar::handle:vertical {
                background: #c0d3dd; min-height: 28px; border-radius: 5px;
            }
            QTableWidget#comparisonTable QScrollBar::handle:vertical:hover {
                background: #7caeb8;
            }
            QTableWidget#comparisonTable QScrollBar::add-line:vertical,
            QTableWidget#comparisonTable QScrollBar::sub-line:vertical {
                height: 0px; border: none;
            }
            QTableWidget#comparisonTable QScrollBar::add-page:vertical,
            QTableWidget#comparisonTable QScrollBar::sub-page:vertical {
                background: transparent;
            }
            QLabel#compareResultHint { color: #64748b; font-size: 12px; }
            QLabel#compareDetailHeading { color: #1e3a51; font-size: 12px;
                font-weight: 800; }
            QPlainTextEdit#comparisonEvidence { background: #101d30;
                color: #bde8d7; border: none; border-radius: 9px;
                padding: 12px; font-size: 11px;
                font-family: 'DejaVu Sans Mono', monospace; }
            QTableWidget#guidanceTable { background:#ffffff;
                alternate-background-color:#f3f8fc; color:#24364a;
                border:1px solid #dfe8ef; border-radius:12px;
                gridline-color:transparent; selection-background-color:#e7effa;
                selection-color:#17324d; font-size:12px; }
            QTableWidget#guidanceTable::item { color:#24364a;
                border:none; padding:9px 12px; }
            QTableWidget#guidanceTable::item:selected {
                background:#e7effa; border:none; }
            QTableWidget#guidanceTable::item:hover:!selected { background:#eaf8f5; }
            QTableWidget#guidanceTable QHeaderView::section {
                background:#e8f0f6; color:#24425b; border:none;
                padding:11px; font-weight:800; }
            QFrame#guidanceDetailCard { background:#ffffff;
                border:1px solid #dfe8ef; border-radius:14px; }
            QLabel#guidanceSection { color:#0f766e; font-size:10px;
                font-weight:800; padding-top:9px; }
            QLabel#guidanceBody { color:#334155; font-size:12px; }
            QLabel#guidanceObservation { color:#64748b; font-size:12px; }
            QLabel#guidanceFocus { color:#475569; background:#e2e8f0;
                border-radius:9px; padding:7px 11px; font-size:10px;
                font-weight:800; }
            QPlainTextEdit#guidanceCommands { background:#101d30;
                color:#bde8d7; border:none; border-radius:9px;
                padding:12px; font-size:12px;
                font-family:'DejaVu Sans Mono', monospace; }
        """)

    def start_scan(self):
        if self.worker is not None and self.worker.isRunning():
            return
        self.scan_button.setEnabled(False)
        self.pdf_button.setEnabled(False)
        self.json_button.setEnabled(False)
        self.verify_button.setEnabled(False)
        self.integrity_label.setText("FINGERPRINT: SCAN IN PROGRESS")
        self.scan_status.setText("Scanning... collecting read-only evidence.")
        self._overview_snapshot = None
        self.assessment = None
        self.assessment_path = None
        self.findings = []
        self.guidance_button.setEnabled(False)
        self.refresh_guidance()
        for number in self.stat_numbers.values():
            number.setText("—")
        self.table.setRowCount(0)
        self.evidence_view.setPlainText("Assessment in progress...")
        self.selected_finding_label.setText("Collecting security evidence...")
        self.finding_explanation_label.setText("Assessment in progress; no new result yet.")
        self.inspector_status.setText("SCANNING")
        self.inspector_status.setStyleSheet("")
        self.selected_evidence_json = None
        self.copy_button.setEnabled(False)
        self.copy_button.setText("Copy evidence")
        self.worker = ScanWorker(self)
        self.worker.completed.connect(self.show_results)
        self.worker.failed.connect(self.show_error)
        self.worker.finished.connect(self.scan_finished)
        self.worker.finished.connect(self.worker.deleteLater)
        self.worker.start()

    def show_results(self, assessment, saved_path, source="scan"):
        self.assessment_path = Path(saved_path)
        self._overview_snapshot = None
        try:
            snapshot = load_verified(self.assessment_path)
            if (
                json.dumps(snapshot.assessment, sort_keys=True, allow_nan=False)
                == json.dumps(assessment, sort_keys=True, allow_nan=False)
            ):
                self._overview_snapshot = snapshot
                assessment = snapshot.assessment
        except (OSError, ValueError, TypeError):
            pass
        self.assessment = assessment
        self.findings = assessment["findings"]
        counts = {status: sum(f["status"] == status for f in self.findings)
                  for status in STATUS_COLORS}
        for label, count in (
            ("CHECKS", len(self.findings)),
            ("PASS", counts["pass"]),
            ("ATTENTION", counts["fail"] + counts["warning"]),
            ("UNVERIFIED", counts["unknown"] + counts["not_applicable"]),
        ):
            self.stat_numbers[label].setText(str(count))

        # Prevent partial selection events while replacing existing rows.
        self.table.blockSignals(True)
        self.table.clearSelection()
        self.table.setRowCount(len(self.findings))
        for row, finding in enumerate(self.findings):
            explanation = explain_finding(finding)
            for col, value in enumerate((finding.get("title", finding["check_id"]), finding["status"].upper(),
                                         finding.get("summary", "Not provided"))):
                item = QTableWidgetItem(value)
                if col in (1, 2):
                    item.setToolTip(explanation)
                item.setForeground(QBrush(QColor("#24364a")))
                if col == 1:
                    item.setForeground(QBrush(QColor(STATUS_COLORS.get(
                        finding["status"], "#64748b"))))
                    font = item.font()
                    font.setBold(True)
                    item.setFont(font)
                self.table.setItem(row, col, item)
            self.table.setRowHeight(row, 60)
        self.table.blockSignals(False)
        if self.findings:
            self.table.selectRow(0)
            self.show_selected_finding()
        else:
            self.evidence_view.setPlainText("No findings were produced.")
            self.selected_finding_label.setText("No findings to inspect")
            self.finding_explanation_label.setText("No recorded findings are available.")
            self.inspector_status.setText("NO FINDINGS")
            self.selected_evidence_json = None
            self.copy_button.setEnabled(False)

        verb = "Saved assessment loaded" if source == "history" else "Assessment saved"
        self.scan_status.setText(f"{verb}  •  {len(self.findings)} findings recorded")
        self.path_label.setText(f"Latest JSON: {self.assessment_path}")
        self.verify_button.setEnabled(True)
        self.verify_current_fingerprint(show_dialog=False)
        self.json_button.setEnabled(True)
        self.guidance_button.setEnabled(True)
        self.refresh_guidance()
        if source == "scan":
            self.refresh_history()
            self.refresh_compare_choices()
            pending = self.proof_pending_capture
            self.proof_pending_capture = None
            if pending:
                if pending == "after":
                    self.proof_waiting_for_followup = False
                self.refresh_proof_choices(selected_role=pending, selected_path=saved_path)
                self.proof_feedback.setText(
                    f"{'Baseline' if pending == 'before' else 'Follow-up'} saved: "
                    f"{Path(saved_path).name}. You can continue the workflow."
                )
            else:
                self.refresh_proof_choices()

    def show_selected_finding(self):
        """Keep the inspector in sync with the selected overview row."""
        selected = self.table.selectionModel().selectedRows()
        row = selected[0].row() if selected else -1
        if not (0 <= row < len(self.findings)):
            self.selected_evidence_json = None
            self.copy_button.setEnabled(False)
            self.inspector_status.setText("NO SELECTION")
            self.inspector_status.setStyleSheet("")
            self.selected_finding_label.setText("Select a security check to inspect its evidence.")
            self.finding_explanation_label.setText("Select a finding to see its recorded limitations.")
            self.evidence_view.setPlainText("Select a security check to inspect its evidence.")
            return

        finding = self.findings[row]
        detail = {
            "check_id": finding["check_id"],
            "status": finding["status"],
            "summary": finding.get("summary", "Not provided"),
            "evidence": finding["evidence"],
            "recommendation": finding.get("recommendation", "Not provided"),
        }
        self.selected_evidence_json = json.dumps(
            detail, indent=2, ensure_ascii=False
        )
        self.evidence_view.setPlainText(self.selected_evidence_json)
        self.finding_explanation_label.setText(explain_finding(finding))
        self.selected_finding_label.setText(
            f"{finding.get('title', finding['check_id'])}   •   {finding['check_id']}"
        )

        status = finding["status"]
        badge_colors = {
            "pass": ("#166534", "#dcfce7"),
            "fail": ("#991b1b", "#fee2e2"),
            "warning": ("#92400e", "#fef3c7"),
            "unknown": ("#475569", "#e2e8f0"),
            "not_applicable": ("#475569", "#e2e8f0"),
        }
        ink, background = badge_colors.get(status, ("#475569", "#e2e8f0"))
        self.inspector_status.setText(status.replace("_", " ").upper())
        self.inspector_status.setStyleSheet(
            f"color: {ink}; background-color: {background}; "
            "border-radius: 8px; padding: 5px 9px; "
            "font-size: 10px; font-weight: 800;"
        )
        self.copy_button.setEnabled(True)
        self.copy_button.setText("Copy evidence")

    def copy_selected_evidence(self):
        """Copy only the finding the user explicitly selected."""
        if self.selected_evidence_json is None:
            return
        QApplication.clipboard().setText(self.selected_evidence_json)
        self.copy_button.setText("Copied ✓")

    def show_error(self, message):
        self.scan_status.setText("Scan failed. No new assessment saved.")
        self.evidence_view.setPlainText(message)
        self.selected_finding_label.setText("The scan could not be completed.")
        self.finding_explanation_label.setText("No new assessment result was established.")
        self.inspector_status.setText("ERROR")
        self.inspector_status.setStyleSheet("")
        self.selected_evidence_json = None
        self.copy_button.setEnabled(False)
        if self.proof_pending_capture:
            self.proof_feedback.setText(f"Guided scan failed: {message}")
            self.proof_pending_capture = None
        QMessageBox.warning(self, "Scan error", message)

    def scan_finished(self):
        self.scan_button.setEnabled(True)
        self.proof_scan_before.setEnabled(True)
        self.proof_scan_after.setEnabled(True)
        self.worker = None

    def fingerprint_allows_use(self, path):
        """Block known mismatches; permit legacy files without a fingerprint."""
        result = verify_fingerprint(path)
        if result.status in {"mismatch", "invalid_manifest", "unreadable"}:
            QMessageBox.warning(
                self, "Assessment fingerprint problem",
                result.message + "\n\nThis assessment will not be used for comparison or PDF export. "
                "A SHA-256 fingerprint is only a local change detector, not proof of origin."
            )
            return False
        return True

    def verify_current_fingerprint(self, show_dialog=True):
        """Verify the displayed snapshot, not merely a newly opened path."""
        if self.assessment_path is None:
            return
        try:
            current = load_verified(self.assessment_path)
        except (OSError, ValueError, TypeError) as exc:
            diagnostic = verify_fingerprint(self.assessment_path)
            if diagnostic.status in {"match", "missing"}:
                label, ink = "DISPLAY NOT VERIFIED", "#dc2626"
                message = "Saved assessment could not be loaded or validated. Reopen it before export."
            else:
                label, ink = FINGERPRINT_LABELS[diagnostic.status]
                message = diagnostic.message
            self.pdf_button.setEnabled(False)
        else:
            if self._overview_snapshot is None or current != self._overview_snapshot:
                label, ink = "DISPLAY NOT VERIFIED", "#dc2626"
                message = "Saved evidence changed. Reopen it before exporting."
                self.pdf_button.setEnabled(False)
            else:
                label, ink = FINGERPRINT_LABELS[current.fingerprint_status]
                message = ("Displayed bytes match their recorded fingerprint."
                           if current.fingerprint_status == "match"
                           else "Displayed legacy evidence has no recorded fingerprint.")
                self.pdf_button.setEnabled(True)
        self.integrity_label.setText(f"FINGERPRINT: {label}")
        self.integrity_label.setStyleSheet(f"color: {ink}; font-weight: 800;")
        self.integrity_label.setToolTip(message)
        if show_dialog:
            QMessageBox.information(
                self, "SHA-256 fingerprint check",
                f"{label}\n\n{message}\n\n"
                "A matching hash does not prove the original author, scan time, or authenticity."
            )

    def open_json(self):
        if self.assessment_path is not None:
            QDesktopServices.openUrl(QUrl.fromLocalFile(str(self.assessment_path)))

    def export_pdf(self, *, shareable=False):
        if self.assessment is None or self.assessment_path is None:
            return
        try:
            saved = load_verified(self.assessment_path)
            if self._overview_snapshot is None or saved != self._overview_snapshot:
                self.pdf_button.setEnabled(False)
                raise ValueError("Saved assessment changed or is unverified. Reopen it before exporting.")
            if shareable:
                output_path = reports_directory(create=True) / f"shareable-assessment-{uuid4().hex}.pdf"
                pdf = generate_shareable_pdf(saved, output_path)
            else:
                output_path = reports_directory(create=True) / f"assessment-{uuid4().hex}.pdf"
                pdf = generate_pdf(saved.assessment, output_path, source_snapshot=saved)
        except Exception as exc:
            QMessageBox.warning(self, "PDF export failed", str(exc))
            return
        self.path_label.setText(f"Report saved: {pdf}")
        QDesktopServices.openUrl(QUrl.fromLocalFile(str(pdf.resolve())))

    def showEvent(self, event):
        """Fade in the interface on first launch only, not on minimize/restore."""
        super().showEvent(event)
        if self._startup_fade_played:
            return
        self._startup_fade_played = True

        content = self.centralWidget()
        self._startup_fade_effect = QGraphicsOpacityEffect(content)
        self._startup_fade_effect.setOpacity(0.0)
        content.setGraphicsEffect(self._startup_fade_effect)

        self._startup_fade_animation = QPropertyAnimation(
            self._startup_fade_effect, b"opacity", self
        )
        self._startup_fade_animation.setDuration(380)
        self._startup_fade_animation.setStartValue(0.0)
        self._startup_fade_animation.setEndValue(1.0)
        self._startup_fade_animation.setEasingCurve(QEasingCurve.Type.OutCubic)
        self._startup_fade_animation.finished.connect(self._finish_startup_fade)
        QTimer.singleShot(0, self._startup_fade_animation.start)

    def _finish_startup_fade(self):
        """Return the interface to normal painting after its short animation."""
        if self._startup_fade_effect is not None:
            self._startup_fade_effect.setOpacity(1.0)
            self._startup_fade_effect.setEnabled(False)
            # Defer removal until the animation's finished signal returns.
            QTimer.singleShot(0, self._remove_startup_effect)

    def _remove_startup_effect(self):
        if self._startup_fade_effect is not None:
            self.centralWidget().setGraphicsEffect(None)
            self._startup_fade_effect = None

    def closeEvent(self, event):
        if self.signed_evidence_panel.busy:
            QMessageBox.information(self, "Verification in progress",
                                    "Please finish signature verification before closing.")
            event.ignore()
            return
        if self.worker is not None and self.worker.isRunning():
            QMessageBox.information(self, "Scan in progress",
                                    "Please finish the scan before closing.")
            event.ignore()
            return
        super().closeEvent(event)


def main():
    app = QApplication(sys.argv)
    # Fusion keeps popup menus consistent across Fedora KDE light/dark themes.
    app.setStyle("Fusion")
    window = SecurityDashboard()
    window.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
