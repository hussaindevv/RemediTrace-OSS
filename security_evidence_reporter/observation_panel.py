"""Inline observation comparison for RemediTrace's main dashboard."""

from PySide6.QtGui import QBrush, QColor
from PySide6.QtWidgets import (
    QAbstractItemView,
    QFrame,
    QHeaderView,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
)

from security_evidence_reporter.observation_bridge import (
    compare_assessment_observations,
)
from security_evidence_reporter.observation_viewer import (
    comparison_rows,
    demo_comparison,
)


KINDS = ("changed", "added", "removed", "unchanged")

CHECK_NAMES = {
    "linux.disk.luks_presence": "LUKS encryption",
    "linux.firewalld.runtime_zones": "Firewall runtime zones",
    "linux.firewalld.service": "Firewall service",
    "linux.selinux.enforcement": "SELinux mode",
    "linux.ssh.exposure_configuration": "OpenSSH configuration",
    "linux.ssh.server_state": "OpenSSH service",
}

FACT_NAMES = {
    "luks_device_count": "Detected LUKS devices",
    "active_zone_count": "Active runtime zones",
    "state": "Service state",
    "mode": "Reported SELinux mode",
    "service_state": "SSH service state",
    "config.permitrootlogin": "PermitRootLogin",
    "config.passwordauthentication": "PasswordAuthentication",
    "config.permitemptypasswords": "PermitEmptyPasswords",
    "config.pubkeyauthentication": "PubkeyAuthentication",
    "config.kbdinteractiveauthentication": "KbdInteractiveAuthentication",
    "config.allowtcpforwarding": "AllowTcpForwarding",
    "config.x11forwarding": "X11Forwarding",
    "config.authenticationmethods": "AuthenticationMethods",
    "unit.sshd.service": "sshd.service state",
    "unit.sshd.socket": "sshd.socket state",
    "unit.ssh.socket": "ssh.socket state",
}


def count_changes(changes):
    counts = {kind: 0 for kind in KINDS}

    for change in changes:
        kind = change["change_type"]
        if kind not in counts:
            raise ValueError("Unknown observation change type")
        counts[kind] += 1

    return counts


def presentation_rows(changes):
    rows = []

    for change in changes:
        values = list(comparison_rows([change])[0])
        values[0] = CHECK_NAMES.get(
            change["check_id"], change["check_id"]
        )
        values[1] = FACT_NAMES.get(
            change["key"], change["key"]
        )

        if change.get("provenance_changed"):
            if change["change_type"] == "unchanged":
                values[4] = "Value same; source changed"
            else:
                values[4] += " (source changed)"

        rows.append(values)

    return rows


class ObservationPanel(QFrame):
    """A read-only section embedded in the main Before/After page."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("compareSelector")

        layout = QVBoxLayout(self)
        layout.setContentsMargins(17, 16, 17, 16)
        layout.setSpacing(10)

        heading = QHBoxLayout()

        title = QLabel("OBSERVED CONFIGURATION DIFFERENCES")
        title.setObjectName("detailHeading")
        heading.addWidget(title)
        heading.addStretch()

        self.preview_button = QPushButton("Preview example")
        self.preview_button.setObjectName("secondaryButton")
        self.preview_button.clicked.connect(self.preview_example)
        heading.addWidget(self.preview_button)

        layout.addLayout(heading)

        description = QLabel(
            "Compare recorded configuration values, even when a "
            "security check's overall status stays the same. "
            "These differences do not automatically prove remediation."
        )
        description.setWordWrap(True)
        description.setStyleSheet("color: #52677c; background: transparent;")
        layout.addWidget(description)

        self.status = QLabel()
        self.status.setWordWrap(True)
        self.status.setObjectName("compareResultHint")
        layout.addWidget(self.status)

        self.table = QTableWidget(0, 5)
        self.table.setObjectName("comparisonTable")
        self.table.setHorizontalHeaderLabels([
            "Security check",
            "Observed fact",
            "Before",
            "After",
            "Difference",
        ])
        self.table.verticalHeader().setVisible(False)

        header = self.table.horizontalHeader()
        for column in (0, 1, 4):
            header.setSectionResizeMode(
                column,
                QHeaderView.ResizeMode.Stretch,
            )
        for column in (2, 3):
            header.setSectionResizeMode(
                column,
                QHeaderView.ResizeMode.ResizeToContents,
            )

        self.table.setEditTriggers(
            QAbstractItemView.EditTrigger.NoEditTriggers
        )
        self.table.setSelectionBehavior(
            QAbstractItemView.SelectionBehavior.SelectRows
        )
        self.table.setSelectionMode(
            QAbstractItemView.SelectionMode.NoSelection
        )
        self.table.setAlternatingRowColors(True)
        self.table.setMinimumHeight(190)
        self.table.setMaximumHeight(330)
        layout.addWidget(self.table)

        note = QLabel(
            "Matching SHA-256 sidecars establish consistency with "
            "stored hashes, not authenticity or authorship. "
            "Original assessment files are never changed here."
        )
        note.setObjectName("disclaimer")
        note.setWordWrap(True)
        note.setStyleSheet("color: #64748b; background: transparent;")
        layout.addWidget(note)

        self.clear_comparison()

    def clear_comparison(self):
        self.table.setRowCount(0)
        self.status.setText(
            "Run a comparison above to inspect recorded facts, "
            "or select Preview example."
        )

    def preview_example(self):
        """A clearly labeled synthetic example, not selected scans."""
        self.show_result(
            demo_comparison(),
            "SYNTHETIC EXAMPLE — unrelated to selected scans.",
        )

    def load_pair(
        self,
        before_saved,
        after_saved,
        is_demo=False,
    ):
        """Show facts for the pair compared by the main dashboard."""
        self.table.setRowCount(0)

        try:
            if is_demo:
                result = compare_assessment_observations(
                    before_saved.assessment,
                    after_saved.assessment,
                )
                label = (
                    "DEMO ASSESSMENTS — synthetic, not verified."
                )
            else:
                if any(
                    saved.fingerprint_status != "match"
                    for saved in (before_saved, after_saved)
                ):
                    raise ValueError("Both assessments require matching fingerprints.")
                result = compare_assessment_observations(
                    before_saved.assessment,
                    after_saved.assessment,
                )
                label = (
                    "SHA-256 MATCH — both stored fingerprints "
                    "match the compared byte snapshots."
                )

        except (OSError, ValueError, TypeError, KeyError,
                UnicodeError) as exc:
            self.status.setText(
                "Typed comparison unavailable: "
                + str(exc)[:300]
                + " Existing saved evidence was not changed."
            )
            return

        self.show_result(result, label)

    def show_result(self, result, label):
        changes = result["observation_changes"]
        counts = count_changes(changes)
        rows = presentation_rows(changes)

        self.table.setRowCount(len(rows))

        status_colors = {
            "changed": "#b45309",
            "added": "#0f766e",
            "removed": "#b91c1c",
            "unchanged": "#64748b",
        }
        status_backgrounds = {
            "changed": "#fffbeb",
            "added": "#ecfdf5",
            "removed": "#fef2f2",
            "unchanged": "#f1f5f9",
        }

        for row, (change, values) in enumerate(zip(changes, rows)):
            kind = change["change_type"]

            for col, value in enumerate(values):
                item = QTableWidgetItem(str(value))

                if col == 0:
                    tooltip = change["check_id"]
                elif col == 1:
                    tooltip = change["key"]
                else:
                    tooltip = str(value)

                item.setToolTip(tooltip[:1200])

                if col == 4:
                    color = status_colors[kind]
                    if change.get("provenance_changed"):
                        color = "#b45309"

                    item.setForeground(QBrush(QColor(color)))
                    item.setBackground(
                        QBrush(QColor(status_backgrounds[kind]))
                    )

                    font = item.font()
                    font.setBold(True)
                    item.setFont(font)
                else:
                    item.setForeground(
                        QBrush(QColor("#24364a"))
                    )

                self.table.setItem(row, col, item)

        self.table.resizeRowsToContents()

        totals = (
            f"Changed: {counts['changed']} | "
            f"Added: {counts['added']} | "
            f"Removed: {counts['removed']} | "
            f"Unchanged: {counts['unchanged']}"
        )

        source_changes = sum(
            bool(change.get("provenance_changed"))
            for change in changes
        )
        if source_changes:
            totals += f" | Collection source changed: {source_changes}"

        if not changes:
            self.status.setText(
                label + " No supported typed observations "
                "were found in this pair of assessments."
            )
        else:
            self.status.setText(label + " " + totals)
