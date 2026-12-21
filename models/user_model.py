"""User account query helpers for AccessAudit."""

from __future__ import annotations

import json
import sqlite3
from typing import Any


def _row_to_user(row: sqlite3.Row) -> dict[str, Any]:
    data = dict(row)
    data["assigned_roles"] = json.loads(data.pop("assigned_roles_json", "[]") or "[]")
    data["raw_role_assignments"] = json.loads(
        data.pop("raw_role_assignments_json", "[]") or "[]"
    )
    data["effective_permissions"] = json.loads(
        data.pop("effective_permissions_json", "[]") or "[]"
    )
    data["score_breakdown"] = json.loads(
        data.pop("score_breakdown_json", "[]") or "[]"
    )
    data["least_privilege_gap"] = json.loads(
        data.pop("least_privilege_gap_json", "[]") or "[]"
    )
    return data


def get_audit_users(
    db: sqlite3.Connection,
    audit_id: int,
    search: str = "",
    department: str = "",
    risk_level: str = "",
    status: str = "",
) -> list[dict[str, Any]]:
    """Fetch audited users with optional search and attribute filters."""
    query = "SELECT * FROM audit_users WHERE audit_id = ?"
    params: list[Any] = [audit_id]

    if department:
        query += " AND department = ?"
        params.append(department)
    if risk_level:
        query += " AND risk_level = ?"
        params.append(risk_level)
    if status:
        if status.lower() == "inactive":
            query += " AND LOWER(status) != 'active'"
        elif status.lower() == "active":
            query += " AND LOWER(status) = 'active'"
        else:
            query += " AND status = ?"
            params.append(status)
    if search:
        like = f"%{search.strip()}%"
        query += " AND (user_id LIKE ? OR name LIKE ? OR email LIKE ? OR department LIKE ? OR job_title LIKE ?)"
        params.extend([like, like, like, like, like])

    query += " ORDER BY risk_score DESC, user_id ASC"
    rows = db.execute(query, params).fetchall()
    return [_row_to_user(r) for r in rows]


def get_audit_user_detail(
    db: sqlite3.Connection, audit_id: int, user_id: str
) -> dict[str, Any] | None:
    """Fetch a single audited user plus all findings associated with that account."""
    row = db.execute(
        "SELECT * FROM audit_users WHERE audit_id = ? AND user_id = ?",
        (audit_id, user_id),
    ).fetchone()
    if row is None:
        return None
    user = _row_to_user(row)
    finding_rows = db.execute(
        """
        SELECT * FROM audit_findings
        WHERE audit_id = ? AND user_id = ?
        ORDER BY priority_score DESC, id ASC
        """,
        (audit_id, user_id),
    ).fetchall()
    findings = []
    for f in finding_rows:
        fd = dict(f)
        fd["evidence"] = json.loads(fd.pop("evidence_json", "{}") or "{}")
        findings.append(fd)
    user["findings"] = findings
    return user
