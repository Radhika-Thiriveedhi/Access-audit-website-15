"""Read-only JSON REST endpoints for health, audit metrics, policy, and analytics."""

from __future__ import annotations

from flask import Blueprint, current_app, jsonify, request

from database.db import get_db
from models.audit_model import get_active_policy, get_audit_by_id, get_audit_findings, list_audits
from models.user_model import get_audit_users
from utils.security import audit_runtime_config

api_bp = Blueprint("api", __name__, url_prefix="/api")


def _load_audit_or_404(audit_id: int):
    audit = get_audit_by_id(get_db(), audit_id)
    if audit is None:
        return None, (jsonify({"ok": False, "error": "Audit snapshot not found."}), 404)
    return audit, None


@api_bp.route("/health")
def api_health():
    """Return service health, SQLite audit count, and runtime security posture."""
    db = get_db()
    cnt = int(db.execute("SELECT COUNT(*) FROM audits").fetchone()[0])
    tables = [r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()]
    return jsonify(
        {
            "ok": True,
            "service": "accessaudit",
            "total_audits": cnt,
            "table_count": len(tables),
            "config_posture": audit_runtime_config(current_app.config),
        }
    )


@api_bp.route("/audits")
def api_list_audits():
    """List saved IAM audit snapshots with summary counts."""
    limit = min(100, max(1, request.args.get("limit", default=25, type=int)))
    audits = list_audits(get_db(), limit=limit)
    return jsonify({"ok": True, "count": len(audits), "audits": audits})


@api_bp.route("/audits/<int:audit_id>")
def api_get_audit(audit_id: int):
    """Return high-level metrics and risk breakdown for one saved audit."""
    audit, err = _load_audit_or_404(audit_id)
    if err is not None:
        return err
    return jsonify({"ok": True, "audit": audit})


@api_bp.route("/audits/<int:audit_id>/findings")
def api_audit_findings(audit_id: int):
    """Query prioritized IAM findings filtered by category, severity, or status."""
    audit, err = _load_audit_or_404(audit_id)
    if err is not None:
        return err
    findings = get_audit_findings(
        get_db(),
        audit["id"],
        category=request.args.get("category", "").strip(),
        severity=request.args.get("severity", "").strip(),
        review_status=request.args.get("status", "").strip(),
        search=request.args.get("q", "").strip(),
    )
    return jsonify({"ok": True, "audit_code": audit["audit_code"], "count": len(findings), "findings": findings})


@api_bp.route("/audits/<int:audit_id>/users")
def api_audit_users(audit_id: int):
    """List audited user directories filtered by department or risk tier."""
    audit, err = _load_audit_or_404(audit_id)
    if err is not None:
        return err
    users = get_audit_users(
        get_db(),
        audit["id"],
        department=request.args.get("department", "").strip(),
        risk_level=request.args.get("risk_level", "").strip(),
        search=request.args.get("q", "").strip(),
    )
    return jsonify({"ok": True, "audit_code": audit["audit_code"], "count": len(users), "users": users})


@api_bp.route("/audits/<int:audit_id>/departments")
def api_audit_departments(audit_id: int):
    """Expose per-department entitlement summary metrics for an audit."""
    audit, err = _load_audit_or_404(audit_id)
    if err is not None:
        return err
    depts = audit.get("summary", {}).get("departments", [])
    return jsonify({"ok": True, "audit_code": audit["audit_code"], "departments": depts})


@api_bp.route("/policy")
def api_active_policy():
    """Return active enterprise SoD and department baseline policy JSON."""
    policy = get_active_policy(get_db())
    return jsonify({"ok": True, "policy_name": policy.get("policy_name"), "policy": policy})


@api_bp.route("/diagnostics")
def api_diagnostics():
    """Return active IAM policy control counts and diagnostic metadata."""
    from analyzer.diagnostics import summarize_policy_controls

    policy = get_active_policy(get_db())
    return jsonify({"ok": True, "diagnostics": summarize_policy_controls(policy)})


@api_bp.route("/analytics/controls")
def api_workspace_controls():
    """Return workspace-wide IAM control exposure and SoD conflict telemetry."""
    from analyzer.control_analytics import summarize_workspace_controls

    audits = list_audits(get_db(), limit=50)
    return jsonify({"ok": True, "controls": summarize_workspace_controls(audits)})


@api_bp.route("/audits/<int:audit_id>/controls")
def api_audit_controls(audit_id: int):
    """Return detailed control breakdown and department hotspots for one audit."""
    from analyzer.control_analytics import summarize_audit_controls

    audit, err = _load_audit_or_404(audit_id)
    if err is not None:
        return err
    return jsonify({"ok": True, "controls": summarize_audit_controls(audit)})


@api_bp.route("/analytics/remediation")
def api_workspace_remediation():
    """Return workspace remediation readiness telemetry across stored audits."""
    from analyzer.remediation_metrics import summarize_workspace_remediation

    audits = list_audits(get_db(), limit=50)
    return jsonify({"ok": True, "remediation": summarize_workspace_remediation(audits)})


@api_bp.route("/audits/<int:audit_id>/remediation-audit")
def api_audit_remediation(audit_id: int):
    """Return per-audit finding completion progress and priority identity queue."""
    from analyzer.remediation_metrics import audit_remediation_posture

    audit, err = _load_audit_or_404(audit_id)
    if err is not None:
        return err
    db = get_db()
    findings = get_audit_findings(db, audit["id"])
    users = get_audit_users(db, audit["id"])
    return jsonify({"ok": True, "remediation": audit_remediation_posture(audit, findings, users)})
