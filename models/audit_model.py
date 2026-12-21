"""Audit run, finding review, policy baseline, and generated report persistence."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from typing import Any

from config import get_default_policy
from models.role_model import get_audit_permissions, get_audit_roles
from models.user_model import get_audit_users


def _row_to_audit(row: sqlite3.Row | None) -> dict[str, Any] | None:
    if row is None:
        return None
    data = dict(row)
    data["policy"] = json.loads(data.pop("policy_snapshot_json", "{}") or "{}")
    data["summary"] = json.loads(data.pop("summary_json", "{}") or "{}")
    return data


def _row_to_finding(row: sqlite3.Row) -> dict[str, Any]:
    data = dict(row)
    data["evidence"] = json.loads(data.pop("evidence_json", "{}") or "{}")
    return data


def save_audit_run(
    db: sqlite3.Connection,
    title: str,
    source_type: str,
    result: dict[str, Any],
    csv_paths: dict[str, str] | None = None,
) -> int:
    """Persist a complete audit result set atomically and return its audit ID."""
    now_iso = datetime.now(timezone.utc).isoformat()
    summary = result["summary"]
    paths = csv_paths or {}

    cur = db.cursor()
    cur.execute(
        """
        INSERT INTO audits (
            audit_code, title, source_type, created_at,
            total_users, active_users, inactive_users, total_roles, total_permissions,
            excessive_count, inactive_risk_count, duplicate_count, conflict_count, outlier_count,
            high_risk_users, overall_risk_score, overall_risk_level,
            policy_snapshot_json, summary_json,
            users_csv_path, roles_csv_path, permissions_csv_path, assignments_csv_path
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            result["audit_code"],
            title,
            source_type,
            now_iso,
            summary["total_users"],
            summary["active_users"],
            summary["inactive_users"],
            summary["total_roles"],
            summary["total_permissions"],
            summary["excessive_count"],
            summary["inactive_risk_count"],
            summary["duplicate_count"],
            summary["conflict_count"],
            summary["outlier_count"],
            summary["high_risk_users"],
            summary["overall_risk_score"],
            summary["overall_risk_level"],
            json.dumps(result["policy"]),
            json.dumps(summary),
            paths.get("users", ""),
            paths.get("roles", ""),
            paths.get("permissions", ""),
            paths.get("assignments", ""),
        ),
    )
    audit_id = int(cur.lastrowid)

    user_rows = [
        (
            audit_id,
            u["user_id"],
            u["name"],
            u.get("email", ""),
            u["department"],
            u.get("job_title", ""),
            u["status"],
            u.get("last_login", ""),
            u.get("days_since_login"),
            json.dumps(u.get("assigned_roles", [])),
            json.dumps(u.get("raw_role_assignments", [])),
            json.dumps(u.get("effective_permissions", [])),
            u["risk_score"],
            u["risk_level"],
            json.dumps(u.get("score_breakdown", [])),
            len(u.get("findings", [])),
            int(bool(u.get("is_inactive_risk"))),
            int(bool(u.get("is_excessive_risk"))),
            int(bool(u.get("has_duplicate_roles"))),
            int(bool(u.get("has_conflicts"))),
            int(bool(u.get("is_dept_outlier"))),
            json.dumps(u.get("least_privilege_gap", [])),
        )
        for u in result["users"]
    ]
    cur.executemany(
        """
        INSERT INTO audit_users (
            audit_id, user_id, name, email, department, job_title, status,
            last_login, days_since_login, assigned_roles_json, raw_role_assignments_json,
            effective_permissions_json, risk_score, risk_level, score_breakdown_json,
            finding_count, is_inactive_risk, is_excessive_risk, has_duplicate_roles,
            has_conflicts, is_dept_outlier, least_privilege_gap_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        user_rows,
    )

    role_rows = [
        (
            audit_id,
            r["role_id"],
            r["role_name"],
            r.get("description", ""),
            r["privilege_level"],
            json.dumps(r.get("permissions", [])),
            r["assigned_user_count"],
            int(bool(r["is_privileged"])),
        )
        for r in result["roles"]
    ]
    cur.executemany(
        """
        INSERT INTO audit_roles (
            audit_id, role_id, role_name, description, privilege_level,
            permissions_json, assigned_user_count, is_privileged
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        role_rows,
    )

    perm_rows = [
        (
            audit_id,
            p["permission_name"],
            p.get("category", "General"),
            p.get("sensitivity", "Low"),
            p.get("description", ""),
            p["role_count"],
            p["user_count"],
        )
        for p in result["permissions"]
    ]
    cur.executemany(
        """
        INSERT INTO audit_permissions (
            audit_id, permission_name, category, sensitivity, description, role_count, user_count
        ) VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        perm_rows,
    )

    finding_rows = [
        (
            audit_id,
            f["finding_code"],
            f["user_id"],
            f["user_name"],
            f["department"],
            f["category"],
            f["severity"],
            f.get("priority_score", 0),
            f["title"],
            f["description"],
            json.dumps(f.get("evidence", {})),
            f["recommended_action"],
            "Pending Review",
            "",
            now_iso,
        )
        for f in result["findings"]
    ]
    cur.executemany(
        """
        INSERT INTO audit_findings (
            audit_id, finding_code, user_id, user_name, department, category,
            severity, priority_score, title, description, evidence_json,
            recommended_action, review_status, reviewer_note, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        finding_rows,
    )

    db.commit()
    return audit_id


def get_latest_audit(db: sqlite3.Connection) -> dict[str, Any] | None:
    """Return the most recently created audit record."""
    row = db.execute("SELECT * FROM audits ORDER BY id DESC LIMIT 1").fetchone()
    return _row_to_audit(row)


def get_audit_by_id(db: sqlite3.Connection, audit_id: int) -> dict[str, Any] | None:
    """Return a single audit record by primary key."""
    row = db.execute("SELECT * FROM audits WHERE id = ?", (audit_id,)).fetchone()
    return _row_to_audit(row)


def list_audits(db: sqlite3.Connection, limit: int = 50) -> list[dict[str, Any]]:
    """Return historical audits sorted newest first."""
    rows = db.execute(
        "SELECT * FROM audits ORDER BY id DESC LIMIT ?", (limit,)
    ).fetchall()
    return [_row_to_audit(r) for r in rows if r is not None]


def get_audit_findings(
    db: sqlite3.Connection,
    audit_id: int,
    category: str = "",
    severity: str = "",
    review_status: str = "",
    search: str = "",
) -> list[dict[str, Any]]:
    """Query findings for an audit with optional filters."""
    query = "SELECT * FROM audit_findings WHERE audit_id = ?"
    params: list[Any] = [audit_id]

    if category:
        if category == "excessive_access":
            query += " AND category IN ('excessive_access', 'least_privilege_bloat')"
        else:
            query += " AND category = ?"
            params.append(category)
    if severity:
        query += " AND severity = ?"
        params.append(severity)
    if review_status:
        query += " AND review_status = ?"
        params.append(review_status)
    if search:
        like = f"%{search.strip()}%"
        query += " AND (user_id LIKE ? OR user_name LIKE ? OR title LIKE ? OR description LIKE ? OR department LIKE ?)"
        params.extend([like, like, like, like, like])

    query += " ORDER BY priority_score DESC, id ASC"
    rows = db.execute(query, params).fetchall()
    return [_row_to_finding(r) for r in rows]


def update_finding_review(
    db: sqlite3.Connection,
    finding_id: int,
    review_status: str,
    reviewer_note: str = "",
) -> dict[str, Any] | None:
    """Update auditor review decision and note on a finding."""
    allowed_statuses = {
        "Pending Review",
        "Revoke Recommended",
        "Confirmed Exception",
        "Mitigated",
    }
    clean_status = review_status if review_status in allowed_statuses else "Pending Review"
    now_iso = datetime.now(timezone.utc).isoformat()
    db.execute(
        """
        UPDATE audit_findings
        SET review_status = ?, reviewer_note = ?, updated_at = ?
        WHERE id = ?
        """,
        (clean_status, reviewer_note.strip(), now_iso, finding_id),
    )
    db.commit()
    row = db.execute("SELECT * FROM audit_findings WHERE id = ?", (finding_id,)).fetchone()
    return _row_to_finding(row) if row else None


def get_full_audit_bundle(db: sqlite3.Connection, audit_id: int) -> dict[str, Any] | None:
    """Load an audit along with its users, roles, permissions, and findings."""
    audit = get_audit_by_id(db, audit_id)
    if not audit:
        return None
    return {
        "audit": audit,
        "users": get_audit_users(db, audit_id),
        "roles": get_audit_roles(db, audit_id),
        "permissions": get_audit_permissions(db, audit_id),
        "findings": get_audit_findings(db, audit_id),
    }


def delete_audit(db: sqlite3.Connection, audit_id: int) -> bool:
    """Delete an audit record and cascade its child rows."""
    cur = db.execute("DELETE FROM audits WHERE id = ?", (audit_id,))
    db.commit()
    return cur.rowcount > 0


def get_active_policy(db: sqlite3.Connection) -> dict[str, Any]:
    """Retrieve the active company access policy configuration."""
    row = db.execute("SELECT policy_json FROM policy_settings WHERE id = 1").fetchone()
    if row and row["policy_json"]:
        try:
            return json.loads(row["policy_json"])
        except json.JSONDecodeError:
            pass
    return get_default_policy()


def save_active_policy(db: sqlite3.Connection, policy_dict: dict[str, Any]) -> None:
    """Save updated company access policy configuration."""
    now_iso = datetime.now(timezone.utc).isoformat()
    db.execute(
        """
        INSERT INTO policy_settings (id, policy_json, updated_at)
        VALUES (1, ?, ?)
        ON CONFLICT(id) DO UPDATE SET policy_json = excluded.policy_json, updated_at = excluded.updated_at
        """,
        (json.dumps(policy_dict), now_iso),
    )
    db.commit()


def record_generated_report(
    db: sqlite3.Connection,
    audit_id: int,
    report_type: str,
    filename: str,
    file_path: str,
    file_size: int,
) -> int:
    """Record metadata for a generated PDF or CSV report."""
    now_iso = datetime.now(timezone.utc).isoformat()
    cur = db.execute(
        """
        INSERT INTO generated_reports (audit_id, report_type, filename, file_path, file_size, created_at)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (audit_id, report_type, filename, file_path, file_size, now_iso),
    )
    db.commit()
    return int(cur.lastrowid)


def list_generated_reports(db: sqlite3.Connection, limit: int = 40) -> list[dict[str, Any]]:
    """List generated report artifacts joined with audit title and code."""
    rows = db.execute(
        """
        SELECT r.*, a.audit_code, a.title AS audit_title
        FROM generated_reports r
        JOIN audits a ON a.id = r.audit_id
        ORDER BY r.id DESC
        LIMIT ?
        """,
        (limit,),
    ).fetchall()
    return [dict(r) for r in rows]
