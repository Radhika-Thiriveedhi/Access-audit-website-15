"""Role and permission query helpers for AccessAudit."""

from __future__ import annotations

import json
import sqlite3
from typing import Any


def get_audit_roles(db: sqlite3.Connection, audit_id: int) -> list[dict[str, Any]]:
    """Return all roles analyzed in a given audit sorted by member count."""
    rows = db.execute(
        """
        SELECT * FROM audit_roles
        WHERE audit_id = ?
        ORDER BY is_privileged DESC, assigned_user_count DESC, role_id ASC
        """,
        (audit_id,),
    ).fetchall()
    roles: list[dict[str, Any]] = []
    for r in rows:
        item = dict(r)
        item["permissions"] = json.loads(item.pop("permissions_json", "[]") or "[]")
        roles.append(item)
    return roles


def get_audit_permissions(
    db: sqlite3.Connection,
    audit_id: int,
    sensitivity: str = "",
    search: str = "",
) -> list[dict[str, Any]]:
    """Return analyzed permissions with optional sensitivity and search filtering."""
    query = "SELECT * FROM audit_permissions WHERE audit_id = ?"
    params: list[Any] = [audit_id]

    if sensitivity:
        query += " AND sensitivity = ?"
        params.append(sensitivity)
    if search:
        like = f"%{search.strip()}%"
        query += " AND (permission_name LIKE ? OR category LIKE ? OR description LIKE ?)"
        params.extend([like, like, like])

    query += " ORDER BY user_count DESC, permission_name ASC"
    rows = db.execute(query, params).fetchall()
    return [dict(r) for r in rows]
