"""Flask blueprint registration and shared audit selection helpers."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from flask import Flask, request

from database.db import get_db
from models.audit_model import get_audit_by_id, get_latest_audit, list_audits


def generate_audit_code(db) -> str:
    """Create a readable unique audit code such as AUD-20261221-001."""
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d")
    row = db.execute("SELECT COUNT(*) AS cnt FROM audits").fetchone()
    seq = (int(row["cnt"]) if row else 0) + 1
    candidate = f"AUD-{stamp}-{seq:03d}"
    while db.execute("SELECT 1 FROM audits WHERE audit_code = ?", (candidate,)).fetchone():
        seq += 1
        candidate = f"AUD-{stamp}-{seq:03d}"
    return candidate


def resolve_audit(audit_id: int | None = None) -> tuple[dict[str, Any] | None, list[dict[str, Any]]]:
    """Resolve explicit or query-selected audit plus list of recent audits."""
    db = get_db()
    audits = list_audits(db, limit=30)
    chosen_id = audit_id or request.args.get("audit_id", type=int)
    if chosen_id:
        audit = get_audit_by_id(db, chosen_id)
        if audit:
            return audit, audits
    return get_latest_audit(db), audits


def register_blueprints(app: Flask) -> None:
    """Register all AccessAudit route blueprints."""
    from routes.api_routes import api_bp
    from routes.audit_routes import audit_bp
    from routes.history_routes import history_bp
    from routes.main_routes import main_bp
    from routes.permission_routes import permission_bp
    from routes.report_routes import report_bp
    from routes.upload_routes import upload_bp
    from routes.user_routes import user_bp

    app.register_blueprint(main_bp)
    app.register_blueprint(upload_bp)
    app.register_blueprint(audit_bp)
    app.register_blueprint(user_bp)
    app.register_blueprint(permission_bp)
    app.register_blueprint(history_bp)
    app.register_blueprint(report_bp)
    app.register_blueprint(api_bp)
