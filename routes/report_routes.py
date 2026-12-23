"""Downloadable PDF and CSV audit evidence report generation routes."""

from __future__ import annotations

import csv
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from flask import (
    Blueprint,
    abort,
    current_app,
    flash,
    redirect,
    render_template,
    request,
    send_file,
    url_for,
)
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import (
    Image as RLImage,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from analyzer.audit_engine import generate_audit_charts
from database.db import get_db
from models.audit_model import (
    get_full_audit_bundle,
    list_generated_reports,
    record_generated_report,
)
from routes import resolve_audit
from utils.helpers import category_label, format_timestamp
from utils.security import safe_resolve_under, sanitize_csv_value

report_bp = Blueprint("reports", __name__)

# Warm archival / pine / terracotta / burgundy colors (zero blue)
_RL_PINE = colors.HexColor("#1B4D3E")
_RL_INK = colors.HexColor("#1C1B18")
_RL_MUTED = colors.HexColor("#5C564E")
_RL_STONE = colors.HexColor("#EDEAE2")
_RL_BORDER = colors.HexColor("#D6D1C7")
_RL_PAPER = colors.HexColor("#FAF8F4")
_RL_BURGUNDY = colors.HexColor("#9E2A2B")


def _audit_pdf_table_style() -> TableStyle:
    """Shared archival paper table styling for PDF audit exports."""
    return TableStyle(
        [
            ("BACKGROUND", (0, 0), (-1, 0), _RL_STONE),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, _RL_PAPER]),
            ("BOX", (0, 0), (-1, -1), 0.7, _RL_BORDER),
            ("INNERGRID", (0, 0), (-1, -1), 0.4, _RL_BORDER),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("TOPPADDING", (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ]
    )


def _generate_pdf_report(bundle: dict[str, Any], output_path: Path, charts_dir: Path) -> None:
    """Build a multi-section executive ReportLab PDF report with embedded Matplotlib charts."""
    audit = bundle["audit"]
    users = bundle["users"]
    findings = bundle["findings"]
    summary = audit.get("summary", {})

    # Ensure fresh Matplotlib charts exist
    chart_paths = summary.get("chart_paths") or {}
    if not chart_paths or not all(Path(p).exists() for p in chart_paths.values()):
        chart_paths = generate_audit_charts(
            audit_code=audit["audit_code"],
            risk_distribution=summary.get("risk_distribution", {}),
            department_summaries=summary.get("departments", []),
            category_counts=summary.get("category_counts", {}),
            output_dir=charts_dir,
        )

    doc = SimpleDocTemplate(
        str(output_path),
        pagesize=letter,
        leftMargin=0.6 * inch,
        rightMargin=0.6 * inch,
        topMargin=0.65 * inch,
        bottomMargin=0.65 * inch,
        title=f"AccessAudit Report - {audit['audit_code']}",
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "AuditTitle",
        parent=styles["Heading1"],
        fontSize=19,
        leading=23,
        textColor=_RL_PINE,
        spaceAfter=4,
    )
    sub_style = ParagraphStyle(
        "AuditSubtitle",
        parent=styles["Normal"],
        fontSize=9.5,
        textColor=_RL_MUTED,
        spaceAfter=12,
    )
    h2_style = ParagraphStyle(
        "SectionH2",
        parent=styles["Heading2"],
        fontSize=12.5,
        leading=16,
        textColor=_RL_INK,
        spaceBefore=12,
        spaceAfter=6,
    )
    cell_style = ParagraphStyle(
        "TableCell",
        parent=styles["Normal"],
        fontSize=8.2,
        leading=10.5,
        textColor=_RL_INK,
    )
    cell_bold = ParagraphStyle(
        "TableCellBold",
        parent=cell_style,
        fontName="Helvetica-Bold",
    )

    story: list[Any] = [
        Paragraph("AccessAudit — User Permission Risk & Compliance Report", title_style),
        Paragraph(
            f"Audit Reference: <b>{audit['audit_code']}</b> &nbsp;|&nbsp; "
            f"Scope: <b>{audit['title']}</b> &nbsp;|&nbsp; "
            f"Generated: {format_timestamp(audit['created_at'])}",
            sub_style,
        ),
    ]

    # Executive Metrics Table
    kpi_data = [
        ["Total Users", "Active / Inactive", "High-Risk Users", "Excessive Access", "SoD Conflicts", "Org Risk Score"],
        [
            str(audit["total_users"]),
            f"{audit['active_users']} / {audit['inactive_users']}",
            str(audit["high_risk_users"]),
            str(audit["excessive_count"]),
            str(audit["conflict_count"]),
            f"{audit['overall_risk_score']} ({audit['overall_risk_level']})",
        ],
    ]
    kpi_table = Table(kpi_data, colWidths=[1.05 * inch, 1.2 * inch, 1.15 * inch, 1.2 * inch, 1.1 * inch, 1.6 * inch])
    kpi_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), _RL_PINE),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, 0), 8.5),
                ("BACKGROUND", (0, 1), (-1, 1), _RL_PAPER),
                ("TEXTCOLOR", (0, 1), (-1, 1), _RL_INK),
                ("FONTNAME", (0, 1), (-1, 1), "Helvetica-Bold"),
                ("FONTSIZE", (0, 1), (-1, 1), 10.5),
                ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("BOX", (0, 0), (-1, -1), 0.75, _RL_BORDER),
                ("INNERGRID", (0, 0), (-1, -1), 0.5, _RL_BORDER),
                ("TOPPADDING", (0, 0), (-1, -1), 7),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
            ]
        )
    )
    story.extend([kpi_table, Spacer(1, 12)])

    policy_name = audit.get("policy", {}).get("policy_name", "Enterprise Baseline")
    story.append(
        Paragraph(
            f"<b>Policy Baseline Applied:</b> {policy_name} &nbsp;|&nbsp; "
            f"Inactivity Threshold: {audit.get('policy', {}).get('inactivity_days_threshold', 90)} days &nbsp;|&nbsp; "
            f"Duplicate Assignments Flagged: {audit['duplicate_count']}",
            sub_style,
        )
    )

    # Embedded Matplotlib Charts
    chart_order = ["risk_distribution", "department_risk", "findings_category"]
    rendered_charts = [Path(chart_paths[k]) for k in chart_order if k in chart_paths and Path(chart_paths[k]).exists()]
    if rendered_charts:
        story.append(Paragraph("Risk Posture & Exposure Charts", h2_style))
        for img_path in rendered_charts[:2]:
            story.append(RLImage(str(img_path), width=6.7 * inch, height=3.3 * inch))
            story.append(Spacer(1, 8))

    # Top High-Risk Identities Table
    story.append(Paragraph("High-Priority Identity Risk Roster", h2_style))
    user_rows: list[list[Any]] = [
        [
            Paragraph("User ID", cell_bold),
            Paragraph("Employee", cell_bold),
            Paragraph("Department", cell_bold),
            Paragraph("Status", cell_bold),
            Paragraph("Assigned Roles", cell_bold),
            Paragraph("Score / Tier", cell_bold),
        ]
    ]
    for u in users[:15]:
        roles_str = ", ".join(r["role_name"] for r in u.get("assigned_roles", [])) or "None"
        user_rows.append(
            [
                Paragraph(u["user_id"], cell_style),
                Paragraph(u["name"], cell_style),
                Paragraph(u["department"], cell_style),
                Paragraph(u["status"], cell_style),
                Paragraph(roles_str, cell_style),
                Paragraph(f"{u['risk_score']} ({u['risk_level']})", cell_bold if u["risk_level"] in ("Critical", "High") else cell_style),
            ]
        )

    user_table = Table(
        user_rows,
        colWidths=[0.7 * inch, 1.35 * inch, 0.95 * inch, 0.85 * inch, 2.25 * inch, 1.2 * inch],
        repeatRows=1,
    )
    user_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), _RL_STONE),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, _RL_PAPER]),
                ("BOX", (0, 0), (-1, -1), 0.7, _RL_BORDER),
                ("INNERGRID", (0, 0), (-1, -1), 0.4, _RL_BORDER),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    story.extend([user_table, Spacer(1, 14)])

    # Detailed Findings & Audit Evidence
    story.append(Paragraph("Prioritized Audit Evidence & Recommended Actions", h2_style))
    if not findings:
        story.append(Paragraph("No policy violations or risk findings detected in this scan.", cell_style))
    else:
        finding_rows: list[list[Any]] = [
            [
                Paragraph("Code", cell_bold),
                Paragraph("Identity", cell_bold),
                Paragraph("Category & Severity", cell_bold),
                Paragraph("Evidence & Finding", cell_bold),
                Paragraph("Recommended Action & Review", cell_bold),
            ]
        ]
        for f in findings[:30]:
            rule_text = f.get("evidence", {}).get("rule") or f.get("evidence", {}).get("rationale") or ""
            evidence_html = f"<b>{f['title']}</b><br/>{f['description']}"
            if rule_text:
                evidence_html += f"<br/><i>Evidence Rule:</i> {rule_text}"
            action_html = f"{f['recommended_action']}<br/><b>Status:</b> {f['review_status']}"
            if f.get("reviewer_note"):
                action_html += f" ({f['reviewer_note']})"
            finding_rows.append(
                [
                    Paragraph(f["finding_code"], cell_bold),
                    Paragraph(f"{f['user_name']}<br/>({f['user_id']} · {f['department']})", cell_style),
                    Paragraph(f"{category_label(f['category'])}<br/><b>{f['severity']}</b>", cell_style),
                    Paragraph(evidence_html, cell_style),
                    Paragraph(action_html, cell_style),
                ]
            )

        finding_table = Table(
            finding_rows,
            colWidths=[0.75 * inch, 1.15 * inch, 1.1 * inch, 2.35 * inch, 1.95 * inch],
            repeatRows=1,
        )
        finding_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), _RL_STONE),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, _RL_PAPER]),
                    ("BOX", (0, 0), (-1, -1), 0.7, _RL_BORDER),
                    ("INNERGRID", (0, 0), (-1, -1), 0.4, _RL_BORDER),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("TOPPADDING", (0, 0), (-1, -1), 5),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                ]
            )
        )
        story.append(finding_table)

    doc.build(story)


def _generate_findings_csv(bundle: dict[str, Any], output_path: Path) -> None:
    """Export prioritized audit findings with evidence and reviewer sign-off to CSV."""
    with output_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(
            [
                "Audit Code",
                "Finding Code",
                "Priority Score",
                "Severity",
                "Category",
                "User ID",
                "User Name",
                "Department",
                "Title",
                "Description",
                "Policy Rule / Evidence",
                "Recommended Action",
                "Review Status",
                "Reviewer Note",
            ]
        )
        audit_code = bundle["audit"]["audit_code"]
        for f in bundle["findings"]:
            ev = f.get("evidence", {})
            rule_summary = ev.get("rule") or ev.get("rationale") or str(ev)
            writer.writerow(
                [
                    sanitize_csv_value(audit_code),
                    sanitize_csv_value(f["finding_code"]),
                    f["priority_score"],
                    sanitize_csv_value(f["severity"]),
                    sanitize_csv_value(category_label(f["category"])),
                    sanitize_csv_value(f["user_id"]),
                    sanitize_csv_value(f["user_name"]),
                    sanitize_csv_value(f["department"]),
                    sanitize_csv_value(f["title"]),
                    sanitize_csv_value(f["description"]),
                    sanitize_csv_value(rule_summary),
                    sanitize_csv_value(f["recommended_action"]),
                    sanitize_csv_value(f["review_status"]),
                    sanitize_csv_value(f.get("reviewer_note", "")),
                ]
            )


def _generate_users_csv(bundle: dict[str, Any], output_path: Path) -> None:
    """Export audited user risk matrix and effective permissions to CSV."""
    with output_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(
            [
                "User ID",
                "Name",
                "Email",
                "Department",
                "Job Title",
                "Status",
                "Last Login",
                "Assigned Roles",
                "Effective Permissions",
                "Least-Privilege Excess",
                "Risk Score",
                "Risk Tier",
                "Finding Count",
            ]
        )
        for u in bundle["users"]:
            roles_str = "; ".join(r["role_name"] for r in u.get("assigned_roles", []))
            perms_str = "; ".join(u.get("effective_permissions", []))
            gap_str = "; ".join(u.get("least_privilege_gap", []))
            writer.writerow(
                [
                    sanitize_csv_value(u["user_id"]),
                    sanitize_csv_value(u["name"]),
                    sanitize_csv_value(u.get("email", "")),
                    sanitize_csv_value(u["department"]),
                    sanitize_csv_value(u.get("job_title", "")),
                    sanitize_csv_value(u["status"]),
                    sanitize_csv_value(u.get("last_login", "")),
                    sanitize_csv_value(roles_str),
                    sanitize_csv_value(perms_str),
                    sanitize_csv_value(gap_str),
                    u["risk_score"],
                    sanitize_csv_value(u["risk_level"]),
                    u["finding_count"],
                ]
            )


@report_bp.route("/reports")
def reports_hub():
    """Render report generation center and history of exported files."""
    db = get_db()
    audit, audits = resolve_audit()
    recent_reports = list_generated_reports(db)
    return render_template(
        "reports.html",
        audit=audit,
        audits=audits,
        recent_reports=recent_reports,
    )


@report_bp.route("/reports/generate", methods=["POST"])
def generate_report():
    """Generate a PDF, findings CSV, or user matrix CSV report and serve/save it."""
    db = get_db()
    audit_id = request.form.get("audit_id", type=int)
    report_type = (request.form.get("report_type") or "pdf").strip().lower()

    if not audit_id:
        latest, _ = resolve_audit()
        if not latest:
            flash("Run an audit first before generating reports.", "warning")
            return redirect(url_for("reports.reports_hub"))
        audit_id = latest["id"]

    bundle = get_full_audit_bundle(db, audit_id)
    if not bundle:
        flash("Selected audit was not found.", "danger")
        return redirect(url_for("reports.reports_hub"))

    reports_dir = Path(current_app.config["REPORTS_FOLDER"])
    reports_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    audit_code = bundle["audit"]["audit_code"]

    if report_type == "pdf":
        filename = f"{audit_code}_audit_report_{stamp}.pdf"
        out_path = reports_dir / filename
        _generate_pdf_report(bundle, out_path, charts_dir=reports_dir)
    elif report_type == "users_csv":
        filename = f"{audit_code}_user_risk_matrix_{stamp}.csv"
        out_path = reports_dir / filename
        _generate_users_csv(bundle, out_path)
    else:
        report_type = "evidence_csv"
        filename = f"{audit_code}_findings_evidence_{stamp}.csv"
        out_path = reports_dir / filename
        _generate_findings_csv(bundle, out_path)

    file_size = out_path.stat().st_size if out_path.exists() else 0
    record_generated_report(
        db=db,
        audit_id=audit_id,
        report_type=report_type,
        filename=filename,
        file_path=str(out_path),
        file_size=file_size,
    )

    if request.form.get("immediate_download", "1") == "1":
        return send_file(str(out_path), as_attachment=True, download_name=filename)

    flash(f"Generated report '{filename}'.", "success")
    return redirect(url_for("reports.reports_hub", audit_id=audit_id))


@report_bp.route("/reports/download/<filename>")
def download_report(filename: str):
    """Safely download a previously generated PDF, CSV, or chart file."""
    reports_dir = current_app.config["REPORTS_FOLDER"]
    resolved = safe_resolve_under(reports_dir, filename)
    if resolved is None:
        abort(404)
    as_attach = request.args.get("inline", "0") != "1"
    return send_file(str(resolved), as_attachment=as_attach, download_name=resolved.name)
