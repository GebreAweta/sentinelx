"""Report rendering helpers (reportlab is imported lazily in workers)."""

from __future__ import annotations

import csv
import io
import json
import uuid
from typing import Any


def render_json(payload: dict[str, Any]) -> bytes:
    return json.dumps(payload, indent=2, sort_keys=True, default=str).encode("utf-8")


def render_csv(payload: dict[str, Any]) -> bytes:
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["rule_id", "title", "severity", "status", "asset", "first_seen"])
    for finding in payload.get("findings", []):
        writer.writerow(
            [
                finding.get("rule_id", ""),
                finding.get("title", ""),
                finding.get("severity", ""),
                finding.get("status", ""),
                finding.get("asset", ""),
                finding.get("first_seen", ""),
            ]
        )
    return buffer.getvalue().encode("utf-8")


def render_pdf(payload: dict[str, Any], *, title: str, organization_id: uuid.UUID) -> bytes:
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    buffer = io.BytesIO()
    document = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        leftMargin=18 * mm,
        rightMargin=18 * mm,
        topMargin=18 * mm,
        bottomMargin=18 * mm,
        title=title,
    )
    styles = getSampleStyleSheet()
    story: list[Any] = [
        Paragraph(f"SentinelX Assessment Report — {title}", styles["Title"]),
        Paragraph(f"Organization: {organization_id}", styles["Normal"]),
        Spacer(1, 8 * mm),
        Paragraph(
            f"Scans: {payload.get('summary', {}).get('scans_total', 0)} · "
            f"Findings: {payload.get('summary', {}).get('findings_total', 0)}",
            styles["Normal"],
        ),
        Spacer(1, 6 * mm),
    ]
    rows: list[list[str]] = [["Rule", "Title", "Severity", "Status"]]
    for finding in payload.get("findings", [])[:200]:
        rows.append(
            [
                str(finding.get("rule_id", ""))[:28],
                str(finding.get("title", ""))[:60],
                str(finding.get("severity", "")),
                str(finding.get("status", "")),
            ]
        )
    table = Table(rows, colWidths=[35 * mm, 85 * mm, 25 * mm, 30 * mm], repeatRows=1)
    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), "#1f2937"),
                ("TEXTCOLOR", (0, 0), (-1, 0), "#ffffff"),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("GRID", (0, 0), (-1, -1), 0.25, "#9ca3af"),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ]
        )
    )
    story.append(table)
    document.build(story)
    return buffer.getvalue()


def render(report_type: str, payload: dict[str, Any], *, title: str, organization_id: uuid.UUID) -> bytes:
    if report_type == "pdf":
        return render_pdf(payload, title=title, organization_id=organization_id)
    if report_type == "csv":
        return render_csv(payload)
    if report_type == "json":
        return render_json(payload)
    raise ValueError("Unsupported report type")
