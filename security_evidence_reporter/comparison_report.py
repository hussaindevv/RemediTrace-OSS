"""Offline PDF report for changes between two validated assessments."""

import json
from io import BytesIO
from pathlib import Path
from security_evidence_reporter.private_output import publish_pdf
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.platypus import (
    HRFlowable,
    KeepTogether,
    LongTable,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    TableStyle,
)

from security_evidence_reporter.comparison_summary import build_comparison_summary
from security_evidence_reporter.report_provenance import describe_source, PDF_ASSURANCE

INK = colors.HexColor("#17324D")
TEAL = colors.HexColor("#0F766E")
SOFT = colors.HexColor("#EAF8F5")
GRAY = colors.HexColor("#475569")


def _safe(value):
    return escape(str(value))


def _footer(canvas, document):
    canvas.saveState()
    width, _ = A4
    canvas.setStrokeColor(colors.HexColor("#CBD5E1"))
    canvas.line(45, 47, width - 45, 47)
    canvas.setFont("Helvetica", 8)
    canvas.setFillColor(GRAY)
    canvas.drawString(45, 33, "RemediTrace | Before / After")
    canvas.drawRightString(width - 45, 33, f"Page {document.page}")
    canvas.restoreState()


def generate_comparison_pdf(before: dict, after: dict, output_path: Path, *, source_snapshots=None) -> Path:
    """Create a comparison PDF without modifying assessment evidence files."""
    sources = (None, None) if source_snapshots is None else source_snapshots
    old, new = sources
    before, before_provenance = describe_source(before, old)
    after, after_provenance = describe_source(after, new)
    result = build_comparison_summary(before, after)
    path = Path(output_path)
    memory = BytesIO()
    document = SimpleDocTemplate(
        memory, pagesize=A4, leftMargin=45, rightMargin=45,
        topMargin=49, bottomMargin=62,
        title="Before and After Security Evidence Comparison",
        author="RemediTrace - Proof Edition",
    )
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(
        name="SERCompareTitle", parent=styles["Title"],
        fontSize=19, leading=24, textColor=INK, spaceAfter=13,
    ))
    styles.add(ParagraphStyle(
        name="SERCompareSection", parent=styles["Heading2"],
        fontSize=12, leading=16, textColor=INK, spaceBefore=14, spaceAfter=7,
        keepWithNext=True,
    ))
    styles.add(ParagraphStyle(
        name="SERCompareBody", parent=styles["BodyText"],
        fontSize=9, leading=13, textColor=GRAY, spaceAfter=5, wordWrap="CJK",
    ))
    styles.add(ParagraphStyle(
        name="SERCompareSmall", parent=styles["BodyText"],
        fontSize=8, leading=11, textColor=GRAY, spaceAfter=4, wordWrap="CJK",
    ))
    heading = styles["SERCompareSection"]
    body = styles["SERCompareBody"]
    small = styles["SERCompareSmall"]
    story = [
        Paragraph("BEFORE / AFTER EVIDENCE REPORT", styles["SERCompareTitle"]),
        Paragraph("RemediTrace - Proof Edition", body),
        Paragraph("Assessment comparison", heading),
        Paragraph(f"<b>Host:</b> {_safe(result['hostname'])} | <b>OS:</b> {_safe(result['os'])}", body),
        Paragraph(f"<b>BEFORE:</b> {_safe(result['before_created_at'])} | {_safe(result['before_assessment_id'])}", small),
        Paragraph(f"<b>AFTER:</b> {_safe(result['after_created_at'])} | {_safe(result['after_assessment_id'])}", small),
        Paragraph("Source Evidence Identification", heading),
        *(Paragraph(_safe("BEFORE | " + line), small) for line in before_provenance),
        *(Paragraph(_safe("AFTER | " + line), small) for line in after_provenance),
        Paragraph(_safe(PDF_ASSURANCE), body),
        Paragraph("Change summary", heading),
    ]
    counts = result["counts"]
    rows = [[Paragraph("<b>Classification</b>", small), Paragraph("<b>Count</b>", small)]]
    for key, label in (
        ("improved", "Improved status"),
        ("regressed", "Regressed status"),
        ("changed", "Other status change"),
        ("evidence_changed", "Evidence only changed"),
        ("added", "New check"),
        ("removed", "Removed check"),
        ("unchanged", "Unchanged"),
    ):
        rows.append([Paragraph(label, small), Paragraph(str(counts[key]), small)])
    table = LongTable(rows, colWidths=[350, 150], repeatRows=1, hAlign="LEFT")
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), SOFT),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#DCE7ED")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 10),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
    ]))
    story.append(table)
    story.append(Paragraph("Detailed changes", heading))
    for change in result["changes"]:
        before_status = change["before_status"] or "not present"
        after_status = change["after_status"] or "not present"
        section = [
            Paragraph(_safe(change["title"]), heading),
            Paragraph(f"<b>Check:</b> {_safe(change['check_id'])}", small),
            Paragraph(
                f"<b>BEFORE:</b> {_safe(before_status)} &nbsp; "
                f"<b>AFTER:</b> {_safe(after_status)} &nbsp; "
                f"<b>Classification:</b> {_safe(change['label'])}", body,
            ),
        ]
        # Keep the heading/status on the same page; larger evidence text may break.
        story.append(KeepTogether(section))
        for label, finding in (("Before", change["before_finding"]),
                               ("After", change["after_finding"])):
            if finding is None:
                continue
            evidence = json.dumps(finding["evidence"], ensure_ascii=False, sort_keys=True)
            story.append(Paragraph(f"<b>{label} evidence:</b> {_safe(evidence)}", small))
        story.append(Spacer(1, 4))
        story.append(HRFlowable(width="100%", thickness=0.4,
                               color=colors.HexColor("#DCE7ED")))
    story.append(Paragraph("Interpretation limits", heading))
    story.append(Paragraph(
        "This report compares saved, self-reported security observations from read-only checks. "
        "Matching reported system metadata does not authenticate machine identity. "
        "IMPROVED and REGRESSED refer to the relative status labels of the specific check, "
        "not a verified fix or proof of overall system security. A change to UNKNOWN or NOT "
        "APPLICABLE is not treated as an improvement. These JSON/PDF artifacts are not "
        "cryptographically authenticated and may be altered after creation.", body,
    ))
    document.build(story, onFirstPage=_footer, onLaterPages=_footer)
    return publish_pdf(path, memory.getvalue())
