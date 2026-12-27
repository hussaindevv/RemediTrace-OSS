"""Desktop verification of signed collector evidence; no scanning or writes."""
from pathlib import Path
import re

from PySide6.QtCore import QObject, QRunnable, QThreadPool, Qt, Signal, Slot
from PySide6.QtGui import QColor, QPalette
from PySide6.QtWidgets import (
    QFileDialog, QFrame, QHBoxLayout, QLabel, QLineEdit, QPushButton, QVBoxLayout,
)

from security_evidence_reporter.collector_policy_cli import (
    load_signed_document, evaluate_document_policy,
)


def verification_result(evidence, store, fingerprint, policy=None):
    """Verify one bounded snapshot; expose only safe summary information."""
    if not evidence or not store or not re.fullmatch(r"[0-9a-f]{64}", fingerprint):
        return ("problem", "Select an evidence file and trust directory, and enter the 64-character lowercase signer fingerprint.")
    try:
        document = load_signed_document(Path(evidence), Path(store), fingerprint)
        outcomes = evaluate_document_policy(document, Path(policy)) if policy else None
    except ImportError:
        return ("problem", "Signing dependency unavailable. Install the collector signing requirements.")
    except FileNotFoundError:
        return ("problem", "Verification refused: evidence, policy, trust directory or enrolled key was not found. Check your selections.")
    except (OSError, ValueError, TypeError, KeyError, RecursionError, OverflowError):
        return ("problem", "Verification refused: invalid evidence or policy, mismatched signature or unsafe trust files. Check your selections.")
    count = len(document["assessment"]["findings"])
    message = (f"Signature verified against enrolled key. Recorded findings: {count}. "
               "Physical machine identity, evidence accuracy and freshness are not established. No live scan performed.")
    if outcomes is not None:
        statuses = [row[2] for row in outcomes]
        message += "\n\nOFFLINE POLICY OUTCOMES — supplied historical evidence"
        for check, expected, status in outcomes:
            value = str(expected).lower() if type(expected) is bool else str(expected)
            message += f"\n{check}: {status} (expected: {value})"
        message += (f"\n\nMatched: {statuses.count('PASS')}  |  "
                    f"Mismatched: {statuses.count('FAIL')}  |  "
                    f"Not evaluated: {statuses.count('NOT_EVALUATED')}")
        message += "\nPolicy matches are not security certification. Policy file is not authenticated by the evidence signature."
        if any(status != "PASS" for status in statuses):
            return ("unverified", message)
    return ("good", message)


class VerificationSignals(QObject):
    completed = Signal(object)


class VerificationJob(QRunnable):
    def __init__(self, inputs):
        super().__init__()
        self.inputs = inputs
        self.signals = VerificationSignals()

    def run(self):
        try:
            result = verification_result(*self.inputs)
        except Exception:
            result = ("problem", "Verification could not be completed safely.")
        self.signals.completed.emit(result)


class SignedEvidencePanel(QFrame):
    """Separate signed verification from ordinary SHA-256 checks."""

    def __init__(self, parent=None, *, line_edit_factory=QLineEdit):
        super().__init__(parent)
        self.setObjectName("verificationDemoCard")
        self._job = None
        self._revision = 0
        self._submitted_revision = None
        layout = QVBoxLayout(self)
        layout.setContentsMargins(18, 16, 18, 16)
        layout.setSpacing(8)

        def label(text, name):
            item = QLabel(text)
            item.setObjectName(name)
            item.setTextFormat(Qt.TextFormat.PlainText)
            item.setWordWrap(True)
            return item

        layout.addWidget(label("Signed collector evidence", "sectionTitle"))
        layout.addWidget(label(
            "Verify evidence against a previously enrolled public key. Confirm the signer "
            "fingerprint through a separate trusted channel.", "historyDescription"))

        self.evidence = line_edit_factory()
        self.evidence.setPlaceholderText("Choose signed evidence JSON")
        self.store = line_edit_factory()
        self.store.setPlaceholderText("Choose local trust directory")
        self.policy = line_edit_factory()
        self.policy.setPlaceholderText("Choose saved policy set (optional)")
        self.fingerprint = line_edit_factory()
        self.fingerprint.setPlaceholderText("Paste the 64-character SHA-256 fingerprint")
        for edit, title in (
            (self.evidence, "Evidence file"),
            (self.store, "Local trust store"),
            (self.fingerprint, "Expected signer fingerprint"),
            (self.policy, "Optional saved policy set"),
        ):
            edit.setObjectName("signedEvidenceInput")
            edit.setAccessibleName(title)
            edit.setMinimumHeight(42)
            palette = edit.palette()
            palette.setColor(QPalette.ColorRole.PlaceholderText, QColor("#91aac3"))
            edit.setPalette(palette)
            edit.setStyleSheet("""
                QLineEdit {
                    background-color: #101f35;
                    color: #e5f7ff;
                    border: 1px solid #29445e;
                    border-radius: 9px;
                    padding: 9px 13px;
                    font-size: 13px;
                    selection-background-color: #2563eb;
                    selection-color: #ffffff;
                }
                QLineEdit:focus { border: 1px solid #43b8d3; }
                QLineEdit:disabled { color: #91aac3; border-color: #29445e; }
            """)

        self.evidence_button = QPushButton("Browse evidence")
        self.store_button = QPushButton("Browse trust store")
        self.policy_button = QPushButton("Browse policy")
        for button in (self.evidence_button, self.store_button, self.policy_button):
            button.setObjectName("secondaryButton")
            button.setMinimumHeight(42)
            button.setMinimumWidth(148)

        for title, edit, button in (
            ("Evidence file", self.evidence, self.evidence_button),
            ("Local trust store", self.store, self.store_button),
        ):
            layout.addWidget(label(title, "sectionHint"))
            row = QHBoxLayout()
            row.addWidget(edit, 1)
            row.addWidget(button)
            layout.addLayout(row)

        layout.addWidget(label("Expected signer fingerprint", "sectionHint"))
        layout.addWidget(self.fingerprint)
        layout.addWidget(label("Saved policy set (optional)", "sectionHint"))
        policy_row = QHBoxLayout()
        policy_row.addWidget(self.policy, 1)
        policy_row.addWidget(self.policy_button)
        layout.addLayout(policy_row)

        self.verify_button = QPushButton("Verify signed evidence")
        self.verify_button.setObjectName("primaryButton")
        self.verify_button.setMinimumHeight(40)
        actions = QHBoxLayout()
        actions.addStretch()
        self.evaluate_button = QPushButton("Verify and evaluate policy")
        self.evaluate_button.setObjectName("primaryButton")
        self.evaluate_button.setMinimumHeight(40)
        actions.addWidget(self.verify_button)
        actions.addWidget(self.evaluate_button)
        layout.addLayout(actions)
        self.feedback = label("", "verificationFeedback")
        layout.addWidget(self.feedback)

        self.evidence_button.clicked.connect(self.choose_evidence)
        self.store_button.clicked.connect(self.choose_store)
        self.policy_button.clicked.connect(self.choose_policy)
        self.verify_button.clicked.connect(lambda: self.start_verification())
        self.evaluate_button.clicked.connect(lambda: self.start_verification(evaluate=True))
        for edit in (self.evidence, self.store, self.fingerprint, self.policy):
            edit.textChanged.connect(self.invalidate_result)
        self.invalidate_result()

    @property
    def busy(self):
        return self._job is not None

    def inputs(self):
        return (self.evidence.text().strip(), self.store.text().strip(),
                self.fingerprint.text().strip())

    def feedback_message(self, level, message):
        self.feedback.setText(message)
        self.feedback.setProperty("result", level)
        style = self.feedback.style()
        style.unpolish(self.feedback)
        style.polish(self.feedback)

    def invalidate_result(self, *_):
        self._revision += 1
        evidence, store, fingerprint = self.inputs()
        ready = not self.busy and bool(evidence and store
            and re.fullmatch(r"[0-9a-f]{64}", fingerprint))
        self.verify_button.setEnabled(ready)
        self.evaluate_button.setEnabled(ready and bool(self.policy.text().strip()))
        self.feedback_message("neutral", "Not verified. Select evidence, trust store and signer fingerprint.")

    def choose_evidence(self):
        filename, _ = QFileDialog.getOpenFileName(
            self, "Select signed collector evidence", "", "JSON files (*.json);;All files (*)")
        if filename:
            self.evidence.setText(filename)

    def choose_store(self):
        directory = QFileDialog.getExistingDirectory(self, "Select existing trust directory")
        if directory:
            self.store.setText(directory)

    def choose_policy(self):
        filename, _ = QFileDialog.getOpenFileName(
            self, "Select saved policy set", "", "JSON files (*.json);;All files (*)")
        if filename:
            self.policy.setText(filename)

    def set_inputs_enabled(self, enabled):
        for widget in (self.evidence, self.store, self.fingerprint,
                       self.evidence_button, self.store_button, self.policy, self.policy_button):
            widget.setEnabled(enabled)

    def start_verification(self, *, evaluate=False):
        button = self.evaluate_button if evaluate else self.verify_button
        if self.busy or not button.isEnabled():
            return
        inputs = self.inputs()
        if evaluate:
            inputs = (*inputs, self.policy.text().strip())
        job = VerificationJob(inputs)
        self._job = job
        self._submitted_revision = self._revision
        self.set_inputs_enabled(False)
        self.verify_button.setEnabled(False)
        self.evaluate_button.setEnabled(False)
        self.feedback_message("neutral", "Verifying signature against the enrolled key...")
        job.signals.completed.connect(self.receive_result, Qt.ConnectionType.QueuedConnection)
        try:
            QThreadPool.globalInstance().start(job)
        except RuntimeError:
            self.receive_result(("problem", "Unable to start verification."))

    @Slot(object)
    def receive_result(self, result):
        self._job = None
        self.set_inputs_enabled(True)
        if self._submitted_revision != self._revision:
            self.invalidate_result()
            return
        self.verify_button.setEnabled(True)
        self.evaluate_button.setEnabled(bool(self.policy.text().strip()))
        self.feedback_message(*result)
