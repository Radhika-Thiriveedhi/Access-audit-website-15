"""SQLite database initialization and connection management for AccessAudit."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from flask import current_app, g

from config import get_default_policy

SCHEMA_SQL = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS audits (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    audit_code TEXT NOT NULL UNIQUE,
    title TEXT NOT NULL,
    source_type TEXT NOT NULL DEFAULT 'upload',
    created_at TEXT NOT NULL,
    total_users INTEGER NOT NULL DEFAULT 0,
    active_users INTEGER NOT NULL DEFAULT 0,
    inactive_users INTEGER NOT NULL DEFAULT 0,
    total_roles INTEGER NOT NULL DEFAULT 0,
    total_permissions INTEGER NOT NULL DEFAULT 0,
    excessive_count INTEGER NOT NULL DEFAULT 0,
    inactive_risk_count INTEGER NOT NULL DEFAULT 0,
    duplicate_count INTEGER NOT NULL DEFAULT 0,
    conflict_count INTEGER NOT NULL DEFAULT 0,
    outlier_count INTEGER NOT NULL DEFAULT 0,
    high_risk_users INTEGER NOT NULL DEFAULT 0,
    overall_risk_score REAL NOT NULL DEFAULT 0.0,
    overall_risk_level TEXT NOT NULL DEFAULT 'Low',
    policy_snapshot_json TEXT NOT NULL DEFAULT '{}',
    summary_json TEXT NOT NULL DEFAULT '{}',
    users_csv_path TEXT DEFAULT '',
    roles_csv_path TEXT DEFAULT '',
    permissions_csv_path TEXT DEFAULT '',
    assignments_csv_path TEXT DEFAULT ''
);

CREATE TABLE IF NOT EXISTS audit_users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    audit_id INTEGER NOT NULL,
    user_id TEXT NOT NULL,
    name TEXT NOT NULL,
    email TEXT DEFAULT '',
    department TEXT NOT NULL,
    job_title TEXT DEFAULT '',
    status TEXT NOT NULL,
    last_login TEXT DEFAULT '',
    days_since_login INTEGER,
    assigned_roles_json TEXT NOT NULL DEFAULT '[]',
    raw_role_assignments_json TEXT NOT NULL DEFAULT '[]',
    effective_permissions_json TEXT NOT NULL DEFAULT '[]',
    risk_score REAL NOT NULL DEFAULT 0.0,
    risk_level TEXT NOT NULL DEFAULT 'Low',
    score_breakdown_json TEXT NOT NULL DEFAULT '[]',
    finding_count INTEGER NOT NULL DEFAULT 0,
    is_inactive_risk INTEGER NOT NULL DEFAULT 0,
    is_excessive_risk INTEGER NOT NULL DEFAULT 0,
    has_duplicate_roles INTEGER NOT NULL DEFAULT 0,
    has_conflicts INTEGER NOT NULL DEFAULT 0,
    is_dept_outlier INTEGER NOT NULL DEFAULT 0,
    least_privilege_gap_json TEXT NOT NULL DEFAULT '[]',
    FOREIGN KEY (audit_id) REFERENCES audits(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS audit_roles (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    audit_id INTEGER NOT NULL,
    role_id TEXT NOT NULL,
    role_name TEXT NOT NULL,
    description TEXT DEFAULT '',
    privilege_level TEXT NOT NULL DEFAULT 'Standard',
    permissions_json TEXT NOT NULL DEFAULT '[]',
    assigned_user_count INTEGER NOT NULL DEFAULT 0,
    is_privileged INTEGER NOT NULL DEFAULT 0,
    FOREIGN KEY (audit_id) REFERENCES audits(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS audit_permissions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    audit_id INTEGER NOT NULL,
    permission_name TEXT NOT NULL,
    category TEXT DEFAULT 'General',
    sensitivity TEXT NOT NULL DEFAULT 'Low',
    description TEXT DEFAULT '',
    role_count INTEGER NOT NULL DEFAULT 0,
    user_count INTEGER NOT NULL DEFAULT 0,
    FOREIGN KEY (audit_id) REFERENCES audits(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS audit_findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    audit_id INTEGER NOT NULL,
    finding_code TEXT NOT NULL,
    user_id TEXT NOT NULL,
    user_name TEXT NOT NULL,
    department TEXT NOT NULL,
    category TEXT NOT NULL,
    severity TEXT NOT NULL,
    priority_score INTEGER NOT NULL DEFAULT 0,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    evidence_json TEXT NOT NULL DEFAULT '{}',
    recommended_action TEXT NOT NULL,
    review_status TEXT NOT NULL DEFAULT 'Pending Review',
    reviewer_note TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL,
    FOREIGN KEY (audit_id) REFERENCES audits(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS policy_settings (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    policy_json TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS generated_reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    audit_id INTEGER NOT NULL,
    report_type TEXT NOT NULL,
    filename TEXT NOT NULL,
    file_path TEXT NOT NULL,
    file_size INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    FOREIGN KEY (audit_id) REFERENCES audits(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_audit_users_audit_id ON audit_users(audit_id);
CREATE INDEX IF NOT EXISTS idx_audit_findings_audit_id ON audit_findings(audit_id);
CREATE INDEX IF NOT EXISTS idx_audit_findings_category ON audit_findings(audit_id, category);
CREATE INDEX IF NOT EXISTS idx_audit_roles_audit_id ON audit_roles(audit_id);
"""


def get_connection(db_path: str | Path) -> sqlite3.Connection:
    """Create a configured SQLite connection with row dictionary access."""
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def get_db() -> sqlite3.Connection:
    """Return the per-request SQLite connection stored on Flask g."""
    if "db" not in g:
        db_path = current_app.config["DATABASE_PATH"]
        g.db = get_connection(db_path)
    return g.db


def close_db(_error: Any = None) -> None:
    """Close the per-request SQLite connection if open."""
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db(db_path: str | Path) -> None:
    """Initialize SQLite schema and ensure default policy row exists."""
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = get_connection(path)
    try:
        conn.executescript(SCHEMA_SQL)
        existing = conn.execute("SELECT id FROM policy_settings WHERE id = 1").fetchone()
        if not existing:
            now_iso = datetime.now(timezone.utc).isoformat()
            conn.execute(
                "INSERT INTO policy_settings (id, policy_json, updated_at) VALUES (1, ?, ?)",
                (json.dumps(get_default_policy()), now_iso),
            )
        conn.commit()
    finally:
        conn.close()
