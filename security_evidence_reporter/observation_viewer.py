"""Experimental desktop viewer for verified observation comparisons.

The viewer reads assessments but never edits them.
"""

import sys
from pathlib import Path

from PySide6.QtWidgets import (
    QApplication,
    QAbstractItemView,
    QFileDialog,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QMessageBox,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from security_evidence_reporter.observation_bridge import (
    compare_assessment_observations,
)
from security_evidence_reporter.verified_observation_comparison import (
    compare_saved_assessment_observations,
)


CHANGE_TYPES = ("added", "removed", "changed", "unchanged")


def display_value(value, present=True):
    if not present:
        return "—"
    if value is None:
        return "Not observed (null)"
    if type(value) is bool:
        return "true" if value else "false"
    text = str(value)
    return text[:300] + ("…" if len(text) > 300 else "")


def comparison_rows(changes):
    rows = []
    for change in changes:
        kind = change["change_type"]
        rows.append((
            change["check_id"],
            change["key"],
            display_value(
                change["before_value"], kind != "added"
            ),
            display_value(
                change["after_value"], kind != "removed"
            ),
            kind.replace("_", " ").title(),
        ))
    return rows


def demo_comparison():
    def assessment(timestamp, setting):
        return {
            "schema_version": 1,
            "assessment_id": f"DEMO-{timestamp}",
            "created_at": timestamp,
            "system": {
                "hostname": "demo-machine",
                "os": "Linux",
            },
            "findings": [{
                "check_id": "linux.ssh.exposure_configuration",
                "title": "Demo SSH configuration",
                "status": "unknown",
                "summary": "Synthetic example",
                "evidence": {
                    "sshd_T_status": "completed",
                    "config.permitrootlogin": setting,
                },
                "recommendation": "None: demo data",
            }],
        }

    return compare_assessment_observations(
        assessment("2026-11-07T10:00:00+00:00", "yes"),
        assessment("2026-11-07T11:00:00+00:00", "no"),
    )


class ObservationViewer(QWidget):
    def __init__(self):
        super().__init__()

        self.before_path = None
        self.after_path = None

        self.setWindowTitle(
            "RemediTrace — Observation Comparison"
        )
        self.resize(1000, 650)

        layout = QVBoxLayout(self)
        layout.setSpacing(12)

        title = QLabel("Security Observation Comparison")
        font = title.font()
        font.setPointSize(17)
        font.setBold(True)
        title.setFont(font)
        layout.addWidget(title)

        description = QLabel(
            "Compare recorded configuration facts between two "
            "assessments. Changes do not automatically prove "
            "security improvement."
        )
        description.setWordWrap(True)
        layout.addWidget(description)

        controls = QHBoxLayout()

        before_button = QPushButton("Choose earlier scan")
        before_button.clicked.connect(self.choose_before)
        controls.addWidget(before_button)

        after_button = QPushButton("Choose later scan")
        after_button.clicked.connect(self.choose_after)
        controls.addWidget(after_button)

        compare_button = QPushButton("Compare verified scans")
        compare_button.clicked.connect(self.compare_files)
        controls.addWidget(compare_button)

        demo_button = QPushButton("Preview demo")
        demo_button.clicked.connect(self.preview_demo)
        controls.addWidget(demo_button)

        layout.addLayout(controls)

        self.before_label = QLabel("Earlier scan: not selected")
        self.after_label = QLabel("Later scan: not selected")
        layout.addWidget(self.before_label)
        layout.addWidget(self.after_label)

        self.status = QLabel(
            "Select two saved assessments or open the demo."
        )
        self.status.setWordWrap(True)
        layout.addWidget(self.status)

        self.table = QTableWidget(0, 5)
        self.table.setHorizontalHeaderLabels([
            "Security check",
            "Observed fact",
            "Before",
            "After",
            "Difference",
        ])
        self.table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.Stretch
        )
        self.table.setEditTriggers(
            QAbstractItemView.EditTrigger.NoEditTriggers
        )
        self.table.setSelectionBehavior(
            QAbstractItemView.SelectionBehavior.SelectRows
        )
        self.table.setAlternatingRowColors(True)
        layout.addWidget(self.table)

        footer = QLabel(
            "A matching SHA-256 fingerprint is not a digital "
            "signature or proof of the assessment's origin. "
            "This viewer never changes saved evidence."
        )
        footer.setWordWrap(True)
        layout.addWidget(footer)

    def choose_file(self, earlier):
        initial = (
            Path.home() / ".local/share/remeditrace/assessments"
        )
        if not initial.is_dir():
            initial = Path.home()

        filename, _ = QFileDialog.getOpenFileName(
            self,
            "Select earlier assessment" if earlier
            else "Select later assessment",
            str(initial),
            "Assessment JSON (*.json)",
        )

        if not filename:
            return

        path = Path(filename)

        if earlier:
            self.before_path = path
            self.before_label.setText(
                f"Earlier scan: {path.name}"
            )
        else:
            self.after_path = path
            self.after_label.setText(
                f"Later scan: {path.name}"
            )

        self.table.setRowCount(0)
        self.status.setText(
            "Selection changed. Run comparison to see results."
        )

    def choose_before(self):
        self.choose_file(True)

    def choose_after(self):
        self.choose_file(False)

    def compare_files(self):
        if self.before_path is None or self.after_path is None:
            QMessageBox.information(
                self,
                "Select assessments",
                "Choose an earlier scan and a later scan first.",
            )
            return

        try:
            result = compare_saved_assessment_observations(
                self.before_path,
                self.after_path,
            )
        except (OSError, ValueError, TypeError, KeyError) as exc:
            self.table.setRowCount(0)
            self.status.setText(
                "Comparison refused. No assessment was changed."
            )
            QMessageBox.warning(
                self,
                "Comparison could not be completed",
                str(exc)[:700],
            )
            return

        self.render_result(result, verified=True)

    def preview_demo(self):
        self.render_result(
            demo_comparison(),
            verified=False,
        )

    def render_result(self, result, verified):
        changes = result["observation_changes"]
        rows = comparison_rows(changes)

        self.table.setRowCount(len(rows))

        for row_number, values in enumerate(rows):
            for column_number, value in enumerate(values):
                self.table.setItem(
                    row_number,
                    column_number,
                    QTableWidgetItem(value),
                )

        self.table.resizeRowsToContents()

        counts = {
            name: sum(
                change["change_type"] == name
                for change in changes
            )
            for name in CHANGE_TYPES
        }

        prefix = (
            "VERIFIED INPUTS: Both SHA-256 fingerprints match."
            if verified
            else "DEMO DATA ONLY — NOT VERIFIED."
        )

        self.status.setText(
            f"{prefix} "
            f"Changed: {counts['changed']} | "
            f"Added: {counts['added']} | "
            f"Removed: {counts['removed']} | "
            f"Unchanged: {counts['unchanged']}"
        )


def main():
    app = QApplication.instance() or QApplication(sys.argv)
    window = ObservationViewer()
    window.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
