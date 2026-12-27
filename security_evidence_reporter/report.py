
"""Professional offline PDF security evidence reports."""

from io import BytesIO
from pathlib import Path
from security_evidence_reporter.private_output import publish_pdf
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import (
    getSampleStyleSheet,
    ParagraphStyle,
)
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.units import inch
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    HRFlowable,
)

from security_evidence_reporter.validation import validate_assessment
from security_evidence_reporter.report_provenance import describe_source, PDF_ASSURANCE
from security_evidence_reporter.finding_explanation import explain_finding


# REPORT COLORS
NAVY = colors.HexColor("#17324D")
BLUE = colors.HexColor("#2563EB")
LIGHT_BLUE = colors.HexColor("#EFF6FF")
LIGHT_GRAY = colors.HexColor("#F3F4F6")
DARK_GRAY = colors.HexColor("#374151")

STATUS_COLORS = {
    "pass": colors.HexColor("#15803D"),
    "fail": colors.HexColor("#DC2626"),
    "warning": colors.HexColor("#B45309"),
    "unknown": colors.HexColor("#6B7280"),
    "not_applicable": colors.HexColor("#6B7280"),
}


def safe_text(value):
    """Prevent text from being interpreted as PDF markup."""
    return escape(str(value))


def draw_page(canvas, document):
    """Draw the header and footer on every page."""

    canvas.saveState()

    width, height = A4

    canvas.setStrokeColor(BLUE)
    canvas.setLineWidth(2)

    canvas.line(
        45,
        height - 38,
        width - 45,
        height - 38,
    )

    canvas.setFont("Helvetica-Bold", 8)
    canvas.setFillColor(NAVY)

    canvas.drawString(
        45,
        height - 28,
        "REMEDITRACE",
    )

    canvas.setStrokeColor(colors.lightgrey)
    canvas.setLineWidth(0.5)

    canvas.line(45, 42, width - 45, 42)

    canvas.setFont("Helvetica", 8)
    canvas.setFillColor(DARK_GRAY)

    canvas.drawString(
        45,
        29,
        "Proof Edition | Offline Security Assessment",
    )

    canvas.drawRightString(
        width - 45,
        29,
        f"Page {document.page}",
    )

    canvas.restoreState()


def make_table(rows, widths):
    """Create a consistent table for the report."""

    table = Table(
        rows,
        colWidths=widths,
        hAlign="LEFT",
        repeatRows=0,
    )

    table.setStyle(
        TableStyle([
            ("BACKGROUND", (0, 0), (0, -1), LIGHT_GRAY),
            ("GRID", (0, 0), (-1, -1),
             0.4, colors.lightgrey),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 10),
            ("RIGHTPADDING", (0, 0), (-1, -1), 10),
            ("TOPPADDING", (0, 0), (-1, -1), 8),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
        ])
    )

    return table


def generate_pdf(assessment: dict, output_path: Path, *, source_snapshot=None) -> Path:
    """Generate a professional PDF from validated evidence."""

    assessment, provenance = describe_source(assessment, source_snapshot)
    validate_assessment(assessment)

    output_path = Path(output_path)
    memory = BytesIO()
    document = SimpleDocTemplate(
        memory,
        pagesize=A4,
        leftMargin=45,
        rightMargin=45,
        topMargin=65,
        bottomMargin=60,
        title="RemediTrace Security Report",
        author="RemediTrace - Proof Edition",
    )

    styles = getSampleStyleSheet()

    styles.add(
        ParagraphStyle(
            name="SERTitle",
            parent=styles["Title"],
            fontSize=20,
            leading=25,
            textColor=NAVY,
            alignment=TA_CENTER,
            spaceAfter=16,
        )
    )

    styles.add(
        ParagraphStyle(
            name="SERHeading",
            parent=styles["Heading2"],
            fontSize=13,
            leading=18,
            textColor=NAVY,
            spaceBefore=15,
            spaceAfter=10,
            keepWithNext=True,
        )
    )

    styles.add(
        ParagraphStyle(
            name="SERBody",
            parent=styles["BodyText"],
            fontSize=9,
            leading=14,
            textColor=DARK_GRAY,
            spaceAfter=7,
            wordWrap="CJK",
        )
    )

    styles.add(
        ParagraphStyle(
            name="SERFinding",
            parent=styles["Heading3"],
            fontSize=11,
            leading=15,
            textColor=NAVY,
            spaceBefore=12,
            spaceAfter=7,
            keepWithNext=True,
        )
    )

    body = styles["SERBody"]
    story = []

    # TITLE
    story.append(
        Paragraph(
            "SECURITY EVIDENCE REPORT",
            styles["SERTitle"],
        )
    )

    story.append(
        Paragraph(
            "RemediTrace - Proof Edition",
            styles["Normal"],
        )
    )

    story.append(Spacer(1, 0.25 * inch))

    # EXECUTIVE SUMMARY
    story.append(
        Paragraph(
            "Executive Summary",
            styles["SERHeading"],
        )
    )

    findings = assessment["findings"]

    counts = {
        status: sum(
            finding["status"] == status
            for finding in findings
        )
        for status in STATUS_COLORS
    }

    story.append(
        Paragraph(
            f"This assessment recorded "
            f"<b>{len(findings)}</b> findings, including any unevaluated checks. "
            "Results represent the specific checks performed, "
            "not an overall security certification.",
            body,
        )
    )

    summary_rows = [
        [
            Paragraph("<b>Status</b>", body),
            Paragraph("<b>Findings</b>", body),
        ]
    ]

    for status, count in counts.items():
        color = STATUS_COLORS[status]

        summary_rows.append([
            Paragraph(
                f'<font color="{color.hexval()}">'
                f'<b>{safe_text(status.upper())}</b>'
                "</font>",
                body,
            ),
            Paragraph(str(count), body),
        ])

    summary = Table(
        summary_rows,
        colWidths=[245, 245],
        hAlign="LEFT",
    )

    summary.setStyle(
        TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), LIGHT_BLUE),
            ("GRID", (0, 0), (-1, -1),
             0.4, colors.lightgrey),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 10),
            ("TOPPADDING", (0, 0), (-1, -1), 6),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ])
    )

    story.append(summary)

    # SYSTEM DETAILS
    story.append(
        Paragraph(
            "Assessment Information",
            styles["SERHeading"],
        )
    )

    system = assessment["system"]

    information = [
        ("Assessment ID", assessment["assessment_id"]),
        ("Date", assessment["created_at"]),
        ("Operating System", system.get("os", "Unknown")),
        ("OS Release", system.get("release", "Unknown")),
        ("Architecture", system.get("architecture", "Unknown")),
        ("Hostname", system.get("hostname", "Unknown")),
    ]

    rows = [
        [
            Paragraph(f"<b>{safe_text(k)}</b>", body),
            Paragraph(safe_text(v), body),
        ]
        for k, v in information
    ]

    story.append(
        make_table(rows, [150, 340])
    )

    story.append(Paragraph("Source Evidence Identification", styles["SERHeading"]))
    for line in (*provenance, PDF_ASSURANCE):
        story.append(Paragraph(safe_text(line), body))

    # INDIVIDUAL SECURITY FINDINGS
    story.append(
        Paragraph(
            "Detailed Security Findings",
            styles["SERHeading"],
        )
    )

    for number, finding in enumerate(findings, start=1):
        status = finding["status"]
        color = STATUS_COLORS[status]

        story.append(
            Paragraph(
                f"{number}. {safe_text(finding.get('title', finding['check_id']))}",
                styles["SERFinding"],
            )
        )

        story.append(
            Paragraph(
                f'<font color="{color.hexval()}">'
                f"<b>Status: {safe_text(status.upper())}</b>"
                "</font>",
                body,
            )
        )

        story.append(
            Paragraph(
                "<b>Check ID:</b> "
                + safe_text(finding["check_id"]),
                body,
            )
        )

        story.append(
            Paragraph(
                "<b>Summary:</b> "
                + safe_text(finding.get("summary", "Not provided")),
                body,
            )
        )

        story.append(Paragraph("<b>Result Explanation:</b> " + safe_text(explain_finding(finding)), body))
        story.append(
            Paragraph("<b>Recorded Evidence</b>", body)
        )

        for key, value in finding["evidence"].items():
            story.append(
                Paragraph(
                    f"<b>{safe_text(key)}:</b> {safe_text(value)}",
                    body,
                )
            )

        story.append(
            Paragraph(
                "<b>Recommendation:</b> "
                + safe_text(
                    finding.get("recommendation", "Not provided")
                ),
                body,
            )
        )

        story.append(Spacer(1, 10))

        story.append(
            HRFlowable(
                width="100%",
                thickness=0.5,
                color=colors.lightgrey,
            )
        )

    # LIMITATIONS
    story.append(
        Paragraph(
            "Assessment Limitations",
            styles["SERHeading"],
        )
    )

    story.append(
        Paragraph(
            "This report contains observations from limited, "
            "read-only security checks. A PASS result applies "
            "only to its individual condition and does not "
            "prove the entire system is secure. UNKNOWN and "
            "NOT APPLICABLE must not be interpreted as successful "
            "security verification. The evidence is not "
            "cryptographically authenticated, and results "
            "may require independent verification.",
            body,
        )
    )

    document.build(
        story,
        onFirstPage=draw_page,
        onLaterPages=draw_page,
    )

    return publish_pdf(output_path, memory.getvalue())
