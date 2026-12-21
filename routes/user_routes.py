"""User account directory and individual user risk dossier routes."""

from __future__ import annotations

from flask import Blueprint, jsonify, render_template, request

from database.db import get_db
from models.user_model import get_audit_user_detail, get_audit_users
from routes import resolve_audit

user_bp = Blueprint("users", __name__)


@user_bp.route("/users")
@user_bp.route("/audit/<int:audit_id>/users")
def list_users(audit_id: int | None = None):
    """Render searchable and filterable audited user accounts table."""
    db = get_db()
    audit, audits = resolve_audit(audit_id)
    if not audit:
        return render_template(
            "users.html",
            audit=None,
            audits=audits,
            users=[],
            departments=[],
            search="",
            selected_dept="",
            selected_risk="",
            selected_status="",
        )

    search = request.args.get("search", "").strip()
    department = request.args.get("department", "").strip()
    risk_level = request.args.get("risk_level", "").strip()
    status = request.args.get("status", "").strip()

    all_users = get_audit_users(db, audit["id"])
    departments = sorted({u["department"] for u in all_users})
    filtered_users = get_audit_users(
        db,
        audit["id"],
        search=search,
        department=department,
        risk_level=risk_level,
        status=status,
    )

    return render_template(
        "users.html",
        audit=audit,
        audits=audits,
        users=filtered_users,
        departments=departments,
        search=search,
        selected_dept=department,
        selected_risk=risk_level,
        selected_status=status,
    )


@user_bp.route("/api/audit/<int:audit_id>/users/<user_id>")
def user_detail_api(audit_id: int, user_id: str):
    """Return full JSON dossier for a single audited user account."""
    db = get_db()
    user = get_audit_user_detail(db, audit_id, user_id)
    if not user:
        return jsonify({"error": "User not found"}), 404
    return jsonify(user)
