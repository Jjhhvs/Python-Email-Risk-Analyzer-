"""
report_generator.py
-------------------
Generates a professional PDF Security Audit Report for Email Risk Analyzer
using ReportLab.

Includes a lightweight pure-Python PDF 1.4 fallback if ReportLab is not yet
installed in the environment, while using ReportLab's rich layout engine
whenever available (as specified in requirements.txt).
"""

from __future__ import annotations

from datetime import datetime
import os
import textwrap
from typing import Any
from xml.sax.saxutils import escape

try:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import inch
    from reportlab.platypus import (
        HRFlowable,
        Paragraph,
        SimpleDocTemplate,
        Spacer,
        Table,
        TableStyle,
    )

    REPORTLAB_AVAILABLE = True
except ImportError:
    REPORTLAB_AVAILABLE = False


def _risk_color_hex(risk_level: str) -> str:
    """Return a clean hex color matching LOW, MEDIUM, or HIGH risk."""
    if risk_level == "HIGH RISK":
        return "#B91C1C"
    if risk_level == "MEDIUM RISK":
        return "#B45309"
    return "#15803D"


def _auth_color_hex(status: str) -> str:
    """Return color hex for SPF/DKIM/DMARC statuses."""
    if status == "PASS":
        return "#15803D"
    if status in {"FAIL", "SOFTFAIL"}:
        return "#B91C1C"
    return "#475569"  # UNKNOWN / NEUTRAL / NONE


def _safe_para_text(value: Any) -> str:
    """Escape XML special characters so ReportLab Paragraph renders arbitrary email text safely."""
    return escape(str(value or ""))


def _generate_reportlab_pdf(report_data: dict[str, Any], output_path: str) -> None:
    """Build a styled multi-section PDF Security Audit Report using ReportLab."""
    headers = report_data["headers"]
    body = report_data["body"]
    risk = report_data["risk"]
    auth = headers["authentication"]

    doc = SimpleDocTemplate(
        output_path,
        pagesize=A4,
        leftMargin=0.6 * inch,
        rightMargin=0.6 * inch,
        topMargin=0.6 * inch,
        bottomMargin=0.6 * inch,
        title="Email Risk Analyzer - Security Audit Report",
        author="Email Risk Analyzer",
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "AuditTitle",
        parent=styles["Heading1"],
        fontSize=18,
        leading=22,
        textColor=colors.HexColor("#0F172A"),
        spaceAfter=4,
    )
    subtitle_style = ParagraphStyle(
        "AuditSubtitle",
        parent=styles["Normal"],
        fontSize=9,
        textColor=colors.HexColor("#475569"),
        spaceAfter=10,
    )
    section_style = ParagraphStyle(
        "SectionHeader",
        parent=styles["Heading2"],
        fontSize=12,
        leading=15,
        textColor=colors.HexColor("#1E293B"),
        spaceBefore=12,
        spaceAfter=6,
    )
    body_style = ParagraphStyle(
        "AuditBody",
        parent=styles["Normal"],
        fontSize=9.2,
        leading=13,
        textColor=colors.HexColor("#1E293B"),
    )
    cell_style = ParagraphStyle(
        "CellText",
        parent=styles["Normal"],
        fontSize=8.5,
        leading=11.5,
        textColor=colors.HexColor("#0F172A"),
    )
    cell_bold = ParagraphStyle(
        "CellBold",
        parent=cell_style,
        fontName="Helvetica-Bold",
    )

    risk_hex = _risk_color_hex(risk["risk_level"])
    generated_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    story: list[Any] = []

    # Banner Title
    story.append(Paragraph("Email Risk Analyzer — Security Audit Report", title_style))
    story.append(
        Paragraph(
            f"Generated: {_safe_para_text(generated_at)} &nbsp;|&nbsp; "
            f"Analyzed File: <b>{_safe_para_text(report_data.get('filename', 'email.eml'))}</b>",
            subtitle_style,
        )
    )
    story.append(HRFlowable(width="100%", thickness=1.5, color=colors.HexColor("#CBD5E1"), spaceAfter=10))

    # Risk Summary Banner Table
    score_badge = Paragraph(
        f'<font color="white"><b>{_safe_para_text(risk["risk_level"])}<br/>'
        f'Score: {risk["score"]} / 100</b></font>',
        ParagraphStyle("Badge", parent=body_style, alignment=1, fontSize=11, leading=14),
    )
    rec_para = Paragraph(
        f'<b>Executive Summary:</b> {_safe_para_text(risk["summary"])}<br/><br/>'
        f'<b>Final Security Recommendation:</b> {_safe_para_text(risk["recommendation"])}',
        cell_style,
    )
    summary_table = Table([[score_badge, rec_para]], colWidths=[1.7 * inch, 5.3 * inch])
    summary_table.setStyle(
        TableStyle([
            ("BACKGROUND", (0, 0), (0, 0), colors.HexColor(risk_hex)),
            ("BACKGROUND", (1, 0), (1, 0), colors.HexColor("#F8FAFC")),
            ("BOX", (0, 0), (-1, -1), 0.8, colors.HexColor("#CBD5E1")),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("LEFTPADDING", (0, 0), (-1, -1), 10),
            ("RIGHTPADDING", (0, 0), (-1, -1), 10),
            ("TOPPADDING", (0, 0), (-1, -1), 10),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 10),
        ])
    )
    story.append(summary_table)

    # 1. Sender & Header Information
    story.append(Paragraph("1. Sender & Header Information", section_style))
    header_rows = [
        [Paragraph("<b>Field</b>", cell_bold), Paragraph("<b>Observed Value</b>", cell_bold)],
        [Paragraph("From", cell_bold), Paragraph(_safe_para_text(headers["from_raw"]), cell_style)],
        [Paragraph("Reply-To", cell_bold), Paragraph(_safe_para_text(headers["reply_to_raw"]), cell_style)],
        [Paragraph("Return-Path", cell_bold), Paragraph(_safe_para_text(headers["return_path_raw"]), cell_style)],
        [Paragraph("To", cell_bold), Paragraph(_safe_para_text(headers["to"]), cell_style)],
        [Paragraph("Subject", cell_bold), Paragraph(_safe_para_text(headers["subject"]), cell_style)],
        [Paragraph("Date", cell_bold), Paragraph(_safe_para_text(headers["date"]), cell_style)],
        [
            Paragraph("Received Hops", cell_bold),
            Paragraph(
                _safe_para_text(
                    f"{headers['received_count']} hop(s)"
                    + (f" — IPs: {', '.join(headers['received_ips'])}" if headers["received_ips"] else "")
                ),
                cell_style,
            ),
        ],
    ]
    header_table = Table(header_rows, colWidths=[1.5 * inch, 5.5 * inch])
    header_table.setStyle(
        TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#E2E8F0")),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 6),
            ("RIGHTPADDING", (0, 0), (-1, -1), 6),
            ("TOPPADDING", (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ])
    )
    story.append(header_table)

    # 2. Email Authentication Results
    story.append(Paragraph("2. Email Authentication Results (SPF / DKIM / DMARC)", section_style))
    auth_rows = [
        [
            Paragraph("<b>Protocol</b>", cell_bold),
            Paragraph("<b>Status</b>", cell_bold),
            Paragraph("<b>Verification Details</b>", cell_bold),
        ]
    ]
    for proto in ("spf", "dkim", "dmarc"):
        status = auth[proto]["status"]
        color_hex = _auth_color_hex(status)
        auth_rows.append([
            Paragraph(proto.upper(), cell_bold),
            Paragraph(f'<font color="{color_hex}"><b>{_safe_para_text(status)}</b></font>', cell_style),
            Paragraph(_safe_para_text(auth[proto]["detail"]), cell_style),
        ])

    auth_table = Table(auth_rows, colWidths=[1.1 * inch, 1.2 * inch, 4.7 * inch])
    auth_table.setStyle(
        TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#E2E8F0")),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 6),
            ("RIGHTPADDING", (0, 0), (-1, -1), 6),
            ("TOPPADDING", (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ])
    )
    story.append(auth_table)

    if risk["notes"]:
        story.append(Spacer(1, 4))
        for note in risk["notes"]:
            story.append(Paragraph(f"<i>Note: {_safe_para_text(note)}</i>", cell_style))

    # 3. Detected Threats & Risk Breakdown
    story.append(Paragraph("3. Detected Threats & Risk Breakdown", section_style))
    if risk["findings"]:
        finding_rows = [
            [
                Paragraph("<b>Category</b>", cell_bold),
                Paragraph("<b>Severity</b>", cell_bold),
                Paragraph("<b>Pts</b>", cell_bold),
                Paragraph("<b>Finding & Explanation</b>", cell_bold),
            ]
        ]
        for f in risk["findings"]:
            sev_color = "#B91C1C" if f["severity"] == "HIGH" else "#B45309"
            finding_rows.append([
                Paragraph(_safe_para_text(f["category"]), cell_style),
                Paragraph(f'<font color="{sev_color}"><b>{_safe_para_text(f["severity"])}</b></font>', cell_style),
                Paragraph(f"+{f['points']}", cell_bold),
                Paragraph(
                    f"<b>{_safe_para_text(f['title'])}</b><br/>{_safe_para_text(f['explanation'])}",
                    cell_style,
                ),
            ])
        finding_table = Table(finding_rows, colWidths=[1.2 * inch, 0.85 * inch, 0.55 * inch, 4.4 * inch])
        finding_table.setStyle(
            TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#E2E8F0")),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ])
        )
        story.append(finding_table)
    else:
        story.append(Paragraph("No security threats or phishing indicators were triggered.", body_style))

    # 4. Inspected URLs & Attachments
    story.append(Paragraph("4. Inspected Links (Defanged) & Attachments", section_style))
    if body["urls"]:
        url_rows = [
            [
                Paragraph("<b>Defanged URL</b>", cell_bold),
                Paragraph("<b>Status</b>", cell_bold),
                Paragraph("<b>Observations</b>", cell_bold),
            ]
        ]
        for u in body["urls"]:
            status_txt = "SUSPICIOUS" if u["is_suspicious"] else "CLEAN"
            status_col = "#B91C1C" if u["is_suspicious"] else "#15803D"
            obs = "; ".join(u["flags"]) if u["flags"] else "No suspicious patterns detected."
            url_rows.append([
                Paragraph(_safe_para_text(u["defanged_url"]), cell_style),
                Paragraph(f'<font color="{status_col}"><b>{status_txt}</b></font>', cell_style),
                Paragraph(_safe_para_text(obs), cell_style),
            ])
        url_table = Table(url_rows, colWidths=[2.7 * inch, 1.0 * inch, 3.3 * inch])
        url_table.setStyle(
            TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#E2E8F0")),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ])
        )
        story.append(url_table)
    else:
        story.append(Paragraph("No HTTP/HTTPS URLs were found in this email.", body_style))

    story.append(Spacer(1, 6))
    if body["attachments"]:
        att_lines = [
            f"- {att['filename']} ({att['source']}, Risk: {att['risk']})"
            for att in body["attachments"]
        ]
        story.append(
            Paragraph(
                "<b>Attachments / File References:</b><br/>"
                + "<br/>".join(_safe_para_text(line) for line in att_lines),
                body_style,
            )
        )
    else:
        story.append(Paragraph("<b>Attachments:</b> None detected.", body_style))

    story.append(Spacer(1, 14))
    story.append(HRFlowable(width="100%", thickness=0.8, color=colors.HexColor("#CBD5E1"), spaceAfter=6))
    story.append(
        Paragraph(
            "Static Analysis Notice: Email Risk Analyzer inspects headers and text passively. "
            "No external links were opened and no attachments were downloaded or executed.",
            subtitle_style,
        )
    )

    doc.build(story)


def _pdf_escape(text: str) -> str:
    """Escape characters for PDF literal text strings in fallback mode."""
    ascii_text = text.encode("latin-1", errors="replace").decode("latin-1")
    return ascii_text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _generate_basic_pdf_fallback(report_data: dict[str, Any], output_path: str) -> None:
    """
    Pure-Python PDF 1.4 fallback generator used only when ReportLab is not installed.
    Ensures valid, readable PDF reports can still be produced offline.
    """
    headers = report_data["headers"]
    body = report_data["body"]
    risk = report_data["risk"]
    auth = headers["authentication"]

    lines: list[str] = [
        "EMAIL RISK ANALYZER - SECURITY AUDIT REPORT",
        f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} | File: {report_data.get('filename', 'email.eml')}",
        "=" * 78,
        f"RISK CLASSIFICATION: {risk['risk_level']}   |   RISK SCORE: {risk['score']} / 100",
        "",
        "EXECUTIVE SUMMARY:",
        *textwrap.wrap(risk["summary"], width=82),
        "",
        "FINAL SECURITY RECOMMENDATION:",
        *textwrap.wrap(risk["recommendation"], width=82),
        "",
        "1. SENDER & HEADER INFORMATION",
        f"   From:        {headers['from_raw']}",
        f"   Reply-To:    {headers['reply_to_raw']}",
        f"   Return-Path: {headers['return_path_raw']}",
        f"   To:          {headers['to']}",
        f"   Subject:     {headers['subject']}",
        f"   Date:        {headers['date']}",
        f"   Hops:        {headers['received_count']} Received header(s)",
        "",
        "2. AUTHENTICATION RESULTS (Missing headers shown as UNKNOWN)",
        f"   SPF:   {auth['spf']['status']} - {auth['spf']['detail']}",
        f"   DKIM:  {auth['dkim']['status']} - {auth['dkim']['detail']}",
        f"   DMARC: {auth['dmarc']['status']} - {auth['dmarc']['detail']}",
        "",
        "3. DETECTED THREATS & RISK BREAKDOWN",
    ]

    if risk["findings"]:
        for idx, f in enumerate(risk["findings"], start=1):
            lines.append(f"   {idx}. [{f['severity']} | +{f['points']} pts] {f['title']}")
            for wrapped in textwrap.wrap(f["explanation"], width=76):
                lines.append(f"      {wrapped}")
    else:
        lines.append("   No threats or phishing indicators detected.")

    lines.append("")
    lines.append("4. INSPECTED URLS (DEFANGED) & ATTACHMENTS")
    if body["urls"]:
        for u in body["urls"]:
            tag = "SUSPICIOUS" if u["is_suspicious"] else "CLEAN"
            lines.append(f"   - [{tag}] {u['defanged_url']}")
    else:
        lines.append("   - No URLs found.")

    if body["attachments"]:
        for att in body["attachments"]:
            lines.append(f"   - Attachment [{att['risk']}]: {att['filename']} ({att['source']})")
    else:
        lines.append("   - No attachments detected.")

    # Paginate at ~52 lines per page (A4: 595 x 842 pt)
    lines_per_page = 52
    pages = [lines[i : i + lines_per_page] for i in range(0, len(lines), lines_per_page)] or [[]]

    objects: list[bytes] = []
    # Obj 1: Catalog, Obj 2: Pages, Obj 3: Font (Helvetica)
    objects.append(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n")
    page_ids = [4 + idx * 2 for idx in range(len(pages))]
    kids_ref = " ".join(f"{pid} 0 R" for pid in page_ids)
    objects.append(f"2 0 obj\n<< /Type /Pages /Kids [{kids_ref}] /Count {len(pages)} >>\nendobj\n".encode("latin-1"))
    objects.append(b"3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>\nendobj\n")

    for idx, page_lines in enumerate(pages):
        page_obj_id = 4 + idx * 2
        content_obj_id = page_obj_id + 1
        stream_cmds = ["BT", "/F1 9 Tf", "42 795 Td", "13.5 TL"]
        for line in page_lines:
            stream_cmds.append(f"({_pdf_escape(line[:95])}) Tj T*")
        stream_cmds.append("ET")
        stream_bytes = "\n".join(stream_cmds).encode("latin-1")

        objects.append(
            f"{page_obj_id} 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] "
            f"/Resources << /Font << /F1 3 0 R >> >> /Contents {content_obj_id} 0 R >>\nendobj\n".encode("latin-1")
        )
        objects.append(
            f"{content_obj_id} 0 obj\n<< /Length {len(stream_bytes)} >>\nstream\n".encode("latin-1")
            + stream_bytes
            + b"\nendstream\nendobj\n"
        )

    pdf_chunks = [b"%PDF-1.4\n"]
    offsets = [0]
    for obj in objects:
        offsets.append(sum(len(c) for c in pdf_chunks))
        pdf_chunks.append(obj)

    xref_offset = sum(len(c) for c in pdf_chunks)
    xref_lines = [f"xref\n0 {len(offsets)}\n0000000000 65535 f \n"]
    for off in offsets[1:]:
        xref_lines.append(f"{off:010d} 00000 n \n")

    trailer = (
        f"trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\n"
        f"startxref\n{xref_offset}\n%%EOF\n"
    )
    pdf_chunks.append("".join(xref_lines).encode("latin-1"))
    pdf_chunks.append(trailer.encode("latin-1"))

    with open(output_path, "wb") as fh:
        fh.write(b"".join(pdf_chunks))


def generate_pdf_report(report_data: dict[str, Any], output_path: str) -> str:
    """
    Generate a PDF Security Audit Report at `output_path` and return the path.
    Uses ReportLab when installed, or falls back to the built-in PDF writer.
    """
    os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)
    if REPORTLAB_AVAILABLE:
        _generate_reportlab_pdf(report_data, output_path)
    else:
        _generate_basic_pdf_fallback(report_data, output_path)
    return output_path
