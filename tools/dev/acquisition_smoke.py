"""Offscreen GUI smoke test using only disposable fictional evidence.

Run with python -m tools.dev.acquisition_smoke from the Git checkout.
This is not a real scan, visual accessibility review or fresh installation test.
"""
import json
import os
import shutil
import tempfile
from pathlib import Path
from unittest.mock import patch

from security_evidence_reporter.integrity import create_fingerprint
from security_evidence_reporter.verified_loader import load_verified
from security_evidence_reporter.proof_bundle import verify_proof_bundle


def main():
    os.environ["QT_QPA_PLATFORM"] = "offscreen"
    from PySide6.QtWidgets import QApplication
    from security_evidence_reporter.gui import SecurityDashboard
    from security_evidence_reporter.finding_explanation import explain_finding
    root = Path(__file__).resolve().parents[2]
    with tempfile.TemporaryDirectory(prefix="remeditrace-gui-smoke-") as directory:
        data_home = Path(directory)
        with patch.dict(os.environ, {"XDG_DATA_HOME": str(data_home)}):
            assessments = data_home / "remeditrace" / "assessments"
            reports = data_home / "remeditrace" / "reports"
            assessments.mkdir(parents=True, mode=0o700)
            before = assessments / "assessment-before.json"
            after = assessments / "assessment-after.json"
            for name, target in (("before.json", before), ("after.json", after)):
                shutil.copyfile(root / "examples" / name, target)
                create_fingerprint(target)
            app = QApplication.instance() or QApplication([])
            with patch("security_evidence_reporter.gui.QMessageBox") as dialogs, \
                 patch("security_evidence_reporter.gui.QDesktopServices"):
                window = SecurityDashboard()
                try:
                    window.show()
                    app.processEvents()
                    window.show_results(load_verified(before).assessment, before, source="history")
                    # Confirm presentation guidance and raw evidence remain separate.
                    assert window.findings, "Missing fictional findings"
                    for row, finding in enumerate(window.findings):
                        window.table.selectRow(row)
                        app.processEvents()
                        expected = explain_finding(finding)
                        assert window.finding_explanation_label.text() == expected
                        assert window.table.item(row, 2).toolTip() == expected
                        copied = json.loads(window.selected_evidence_json)
                        assert copied["evidence"] == finding["evidence"]
                        assert copied["status"] == finding["status"]
                        assert copied["summary"] == finding.get("summary", "Not provided")
                        assert "explanation" not in copied
                    window.table.clearSelection()
                    app.processEvents()
                    assert window.selected_evidence_json is None
                    assert not window.copy_button.isEnabled()
                    assert "Select a finding" in window.finding_explanation_label.text()
                    window.table.selectRow(0)
                    app.processEvents()
                    window.verify_button.click()
                    assert dialogs.information.called, "Fingerprint details dialog was suppressed"
                    assert window.pdf_button.isEnabled(), "Verified assessment could not be exported"
                    window.export_pdf()
                    window.export_pdf()
                    assert len(list(reports.glob("assessment-*.pdf"))) == 2, "PDFs not published separately"
                    with patch("security_evidence_reporter.gui.choose_export_mode", return_value=None):
                        window.pdf_button.click()
                    assert not list(reports.glob("shareable-*.pdf")), "Cancelled export created a PDF"
                    with patch("security_evidence_reporter.gui.choose_export_mode", return_value=True):
                        window.pdf_button.click()
                    assert len(list(reports.glob("shareable-assessment-*.pdf"))) == 1
                    with patch(
                        "security_evidence_reporter.verified_observation_comparison.load_verified",
                        side_effect=AssertionError("Unexpected second evidence read"),
                    ) as extra_read:
                        window.perform_comparison(before, after)
                        extra_read.assert_not_called()
                    assert window.observation_panel.status.text().startswith(
                        "SHA-256 MATCH"
                    ), "Typed comparison did not reuse the loaded snapshots"
                    assert window.comparison_pdf_button.isEnabled(), "Comparison failed"
                    window.export_comparison_pdf()
                    assert len(list(reports.glob("comparison-*.pdf"))) == 1, "Comparison PDF missing"
                    with patch("security_evidence_reporter.gui.choose_export_mode", return_value=True):
                        window.comparison_pdf_button.click()
                    assert len(list(reports.glob("shareable-comparison-*.pdf"))) == 1
                    window.refresh_proof_choices()
                    for picker, path in ((window.proof_before, before), (window.proof_after, after)):
                        index = picker.findData(str(path))
                        assert index >= 0, "Fixture missing from Guided Proof picker"
                        picker.setCurrentIndex(index)
                    window.proof_compare()
                    assert window.proof_export_button.isEnabled(), "Guided Proof comparison failed"
                    window.refresh_proof_choices()
                    assert window.proof_export_button.isEnabled(), "Unchanged proof pair was lost on refresh"
                    window.proof_export()
                    assert window.proof_last_package is not None, "Proof ZIP was not published"
                    assert verify_proof_bundle(window.proof_last_package)["status"] == "internally_consistent"
                    # Replace only a disposable fixture. Old fingerprint must refuse export.
                    after.write_bytes(after.read_bytes() + b"\n")
                    window.export_comparison_pdf(shareable=True)
                    assert len(list(reports.glob("shareable-comparison-*.pdf"))) == 1
                    window.export_comparison_pdf()
                    assert not window.comparison_pdf_button.isEnabled(), "Stale comparison remains exportable"
                    assert len(list(reports.glob("comparison-*.pdf"))) == 1
                    print("OFFSCREEN GUI SMOKE PASSED")
                finally:
                    window.close()
                    app.processEvents()


if __name__ == "__main__":
    main()
