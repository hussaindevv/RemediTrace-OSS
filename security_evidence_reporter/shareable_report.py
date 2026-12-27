"""Explicitly limited PDF summaries. No arbitrary source text is rendered."""
from io import BytesIO
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from security_evidence_reporter.comparison_summary import build_comparison_summary
from security_evidence_reporter.private_output import publish_pdf
from security_evidence_reporter.report_provenance import describe_source
from security_evidence_reporter.verified_loader import VerifiedAssessment

# Explicit release-controlled allowlist. Never use imported titles or IDs as labels.
CHECK_LABELS = {
    "linux.firewalld.service": "Firewall service state",
    "linux.disk.luks_presence": "LUKS encryption presence",
    "linux.ssh.server_state": "OpenSSH unit state",
    "linux.selinux.enforcement": "SELinux enforcement mode",
    "linux.firewalld.runtime_zones": "Firewall runtime zones",
    "linux.ssh.exposure_configuration": "OpenSSH exposure inspection",
}
STATUS_LABELS = {
    "pass": "PASS", "fail": "FAIL", "warning": "WARNING",
    "unknown": "UNKNOWN", "not_applicable": "NOT APPLICABLE",
    None: "NOT PRESENT",
}
CHANGE_LABELS = {
    "improved": "Improved status", "regressed": "Regressed status",
    "changed": "Other status change", "evidence_changed": "Evidence changed",
    "added": "New check", "removed": "Removed check", "unchanged": "Unchanged",
}
DISPOSITIONS = {
    "match": "MATCH - source JSON bytes match the recorded fingerprint.",
    "missing": "MISSING - no pre-existing fingerprint baseline.",
}
NOTICE = (
    "Limited summary: host and system details, assessment identifiers, source timestamps, "
    "source hashes, raw evidence and imported free-form text are omitted. "
    "Statuses and counts still disclose security posture. Review before sharing. "
    "PDF metadata may contain the export time. This is not anonymous evidence."
)
LIMITS = (
    "PASS applies only to the specific recorded check. UNKNOWN means no conclusive "
    "verdict; NOT APPLICABLE is not a PASS. This unsigned PDF is not proof of "
    "authenticity, trusted time, compliance or overall security. Source fingerprint "
    "disposition describes local byte consistency at export, not PDF integrity. "
    "The original evidence is required for detailed review."
)


def _source(snapshot):
    if not isinstance(snapshot, VerifiedAssessment):
        raise ValueError("Shareable export requires a saved source snapshot")
    assessment, _ = describe_source(snapshot.assessment, snapshot)
    return assessment, DISPOSITIONS[snapshot.fingerprint_status]


def _render(path, title, sections):
    """Render only internally constructed strings and tables into a fresh PDF."""
    styles = getSampleStyleSheet()
    memory = BytesIO()
    document = SimpleDocTemplate(memory, pagesize=A4, leftMargin=42, rightMargin=42,
                                 topMargin=42, bottomMargin=48, title=title,
                                 author="RemediTrace", subject="Limited security summary")
    story = [Paragraph(title, styles["Title"]), Paragraph(NOTICE, styles["BodyText"])]
    for heading, content in sections:
        story.append(Paragraph(heading, styles["Heading2"]))
        if isinstance(content, str):
            story.append(Paragraph(content, styles["BodyText"]))
        else:
            table = Table(content, repeatRows=1, hAlign="LEFT")
            table.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#E8EFF5")),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 9),
                ("GRID", (0, 0), (-1, -1), .4, colors.lightgrey),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ]))
            story.append(table)
        story.append(Spacer(1, 6))
    story.extend([Paragraph("Interpretation limits", styles["Heading2"]),
                  Paragraph(LIMITS, styles["BodyText"])])
    def footer(canvas, doc):
        canvas.setFont("Helvetica", 8)
        canvas.drawString(42, 28, "RemediTrace | SHAREABLE SUMMARY")
        canvas.drawRightString(A4[0] - 42, 28, f"Page {doc.page}")
    document.build(story, onFirstPage=footer, onLaterPages=footer)
    return publish_pdf(Path(path), memory.getvalue())


def generate_shareable_pdf(snapshot, output_path):
    assessment, disposition = _source(snapshot)
    findings = {f["check_id"]: f["status"] for f in assessment["findings"]}
    counts = [["Status", "Findings"]] + [
        [label, str(sum(value == status for value in findings.values()))]
        for status, label in STATUS_LABELS.items() if status is not None
    ]
    rows = [["Built-in check", "Recorded status"]] + [
        [label, STATUS_LABELS[findings[check_id]]]
        for check_id, label in CHECK_LABELS.items() if check_id in findings
    ]
    omitted = len(findings.keys() - CHECK_LABELS.keys())
    return _render(output_path, "SHAREABLE SECURITY SUMMARY", [
        ("Source fingerprint at export", disposition),
        ("Recorded finding counts", counts),
        ("Built-in check results", rows),
        ("Other checks", f"{omitted} unlisted findings included in counts; their identities are omitted."),
    ])


def generate_shareable_comparison_pdf(before_snapshot, after_snapshot, output_path):
    before, old_disposition = _source(before_snapshot)
    after, new_disposition = _source(after_snapshot)
    summary = build_comparison_summary(before, after)
    counts = [["Classification", "Count"]] + [
        [label, str(summary["counts"][key])] for key, label in CHANGE_LABELS.items()
    ]
    changes = {change["check_id"]: change for change in summary["changes"]}
    rows = [["Built-in check", "Before", "After", "Classification"]]
    for key, label in CHECK_LABELS.items():
        if key not in changes:
            continue
        change = changes[key]
        rows.append([label, STATUS_LABELS[change["before_status"]],
                     STATUS_LABELS[change["after_status"]], CHANGE_LABELS[change["category"]]])
    omitted = len(changes.keys() - CHECK_LABELS.keys())
    return _render(output_path, "SHAREABLE COMPARISON SUMMARY", [
        ("Before source fingerprint at export", old_disposition),
        ("After source fingerprint at export", new_disposition),
        ("Change counts", counts),
        ("Built-in check changes", rows),
        ("Other checks", f"{omitted} unlisted changes included in counts; their identities are omitted."),
        ("Comparison scope", "Improved and regressed describe relative status labels, not proof of remediation. "
                             "Evidence changed discloses a difference, not the underlying values. "
                             "Matching reported system metadata does not authenticate machine identity."),
    ])
