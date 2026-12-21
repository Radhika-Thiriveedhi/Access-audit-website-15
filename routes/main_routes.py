"""Home overview and executive dashboard routes."""

from __future__ import annotations

from flask import Blueprint, render_template

from database.db import get_db
from models.audit_model import get_active_policy, get_audit_findings
from models.user_model import get_audit_users
from routes import resolve_audit

main_bp = Blueprint("main", __name__)


@main_bp.route("/")
def index():
    """Render the AccessAudit workbench overview page."""
    db = get_db()
    audit, audits = resolve_audit()
    policy = get_active_policy(db)
    top_findings = get_audit_findings(db, audit["id"])[:4] if audit else []
    return render_template(
        "index.html",
        audit=audit,
        audits=audits,
        policy=policy,
        top_findings=top_findings,
    )


@main_bp.route("/dashboard")
def dashboard():
    """Render the main IAM risk posture dashboard."""
    db = get_db()
    audit, audits = resolve_audit()
    if not audit:
        return render_template(
            "dashboard.html",
            audit=None,
            audits=audits,
            top_users=[],
            top_findings=[],
            review_counts={},
        )

    users = get_audit_users(db, audit["id"])
    findings = get_audit_findings(db, audit["id"])
    review_counts = {
        "Pending Review": 0,
        "Revoke Recommended": 0,
        "Confirmed Exception": 0,
        "Mitigated": 0,
    }
    for f in findings:
        st = f.get("review_status", "Pending Review")
        review_counts[st] = review_counts.get(st, 0) + 1

    return render_template(
        "dashboard.html",
        audit=audit,
        audits=audits,
        top_users=users[:8],
        top_findings=findings[:8],
        all_findings_count=len(findings),
        review_counts=review_counts,
    )
