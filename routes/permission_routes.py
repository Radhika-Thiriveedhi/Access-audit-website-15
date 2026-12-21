"""Permission matrix, role catalog, and effective access explorer routes."""

from __future__ import annotations

from flask import Blueprint, render_template, request

from database.db import get_db
from models.role_model import get_audit_permissions, get_audit_roles
from models.user_model import get_audit_users
from routes import resolve_audit

permission_bp = Blueprint("permissions", __name__)


@permission_bp.route("/permissions")
@permission_bp.route("/audit/<int:audit_id>/permissions")
def permission_matrix(audit_id: int | None = None):
    """Render the User x Role x Permission matrix and catalogs."""
    db = get_db()
    audit, audits = resolve_audit(audit_id)
    if not audit:
        return render_template(
            "permissions.html",
            audit=None,
            audits=audits,
            users=[],
            roles=[],
            permissions=[],
            departments=[],
            search="",
            selected_dept="",
            selected_sensitivity="",
        )

    search = request.args.get("search", "").strip()
    department = request.args.get("department", "").strip()
    sensitivity = request.args.get("sensitivity", "").strip()

    all_users = get_audit_users(db, audit["id"])
    departments = sorted({u["department"] for u in all_users})
    users = get_audit_users(db, audit["id"], search=search, department=department)
    roles = get_audit_roles(db, audit["id"])
    permissions = get_audit_permissions(
        db, audit["id"], sensitivity=sensitivity, search=search
    )

    return render_template(
        "permissions.html",
        audit=audit,
        audits=audits,
        users=users,
        roles=roles,
        permissions=permissions,
        departments=departments,
        search=search,
        selected_dept=department,
        selected_sensitivity=sensitivity,
    )
