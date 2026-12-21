"""Audit execution, findings review, risk graph, policy tuning, and dept comparison."""

from __future__ import annotations

import copy

from flask import (
    Blueprint,
    current_app,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    url_for,
)

from analyzer.audit_engine import run_audit
from config import get_default_policy
from database.db import get_db
from models.audit_model import (
    get_active_policy,
    get_audit_findings,
    save_active_policy,
    save_audit_run,
    update_finding_review,
)
from models.user_model import get_audit_users
from routes import generate_audit_code, resolve_audit
from utils.file_handler import get_sample_dataset_paths

audit_bp = Blueprint("audit", __name__)


@audit_bp.route("/audit/run-sample", methods=["POST"])
def run_sample_audit():
    """Execute an audit immediately against the bundled sample_data CSV set."""
    db = get_db()
    policy = get_active_policy(db)
    sample_paths = get_sample_dataset_paths(current_app.config["SAMPLE_DATA_FOLDER"])

    missing = [k for k, p in sample_paths.items() if k != "permissions" and not p.exists()]
    if missing:
        flash(f"Sample CSV files missing: {', '.join(missing)}", "danger")
        return redirect(url_for("upload.upload_data"))

    audit_code = generate_audit_code(db)
    custom_title = (request.form.get("audit_title") or "").strip()
    title = custom_title or f"Baseline Enterprise Sample Audit ({audit_code})"

    result = run_audit(
        users_path=sample_paths["users"],
        roles_path=sample_paths["roles"],
        assignments_path=sample_paths["assignments"],
        permissions_path=sample_paths["permissions"] if sample_paths["permissions"].exists() else None,
        policy=policy,
        audit_code=audit_code,
        charts_output_dir=current_app.config["REPORTS_FOLDER"],
    )

    audit_id = save_audit_run(
        db=db,
        title=title,
        source_type="sample",
        result=result,
        csv_paths={k: str(v) for k, v in sample_paths.items() if v.exists()},
    )
    flash(
        f"Sample dataset analyzed ({audit_code}): {result['summary']['high_risk_users']} high-risk users "
        f"and {len(result['findings'])} findings detected.",
        "success",
    )
    return redirect(url_for("audit.audit_results", audit_id=audit_id))


@audit_bp.route("/audit/policy", methods=["POST"])
def update_policy():
    """Save customized company access policies (and optionally reset to defaults)."""
    db = get_db()
    if request.form.get("action") == "reset":
        default_policy = get_default_policy()
        save_active_policy(db, default_policy)
        flash("Company policy baseline restored to factory defaults.", "success")
        return redirect(request.referrer or url_for("upload.upload_data"))

    policy = copy.deepcopy(get_active_policy(db))

    days_raw = request.form.get("inactivity_days_threshold", "").strip()
    if days_raw.isdigit() and 7 <= int(days_raw) <= 730:
        policy["inactivity_days_threshold"] = int(days_raw)

    priv_raw = request.form.get("privileged_permissions", "").strip()
    if priv_raw:
        policy["privileged_permissions"] = [
            p.strip() for p in priv_raw.split(",") if p.strip()
        ]

    admin_kw_raw = request.form.get("admin_role_keywords", "").strip()
    if admin_kw_raw:
        policy["admin_role_keywords"] = [
            k.strip() for k in admin_kw_raw.split(",") if k.strip()
        ]

    # Department allow_admin toggles
    dept_policies = policy.get("department_policies", {})
    for dept in dept_policies:
        field_name = f"allow_admin_{dept}"
        if field_name in request.form or request.form.get("submitted_dept_flags") == "1":
            dept_policies[dept]["allow_admin"] = request.form.get(field_name) == "on"

    save_active_policy(db, policy)
    flash("Updated company access policy baseline saved.", "success")
    return redirect(request.referrer or url_for("upload.upload_data"))


@audit_bp.route("/audit/results")
@audit_bp.route("/audit/<int:audit_id>/results")
def audit_results(audit_id: int | None = None):
    """Display detailed categorized findings with evidence and reviewer sign-off."""
    db = get_db()
    audit, audits = resolve_audit(audit_id)
    if not audit:
        return render_template(
            "audit_results.html",
            audit=None,
            audits=audits,
            findings=[],
            selected_category="",
            selected_severity="",
            selected_status="",
            search="",
        )

    category = request.args.get("category", "").strip()
    severity = request.args.get("severity", "").strip()
    review_status = request.args.get("review_status", "").strip()
    search = request.args.get("search", "").strip()

    findings = get_audit_findings(
        db,
        audit["id"],
        category=category,
        severity=severity,
        review_status=review_status,
        search=search,
    )

    return render_template(
        "audit_results.html",
        audit=audit,
        audits=audits,
        findings=findings,
        selected_category=category,
        selected_severity=severity,
        selected_status=review_status,
        search=search,
    )


@audit_bp.route("/audit/finding/<int:finding_id>/review", methods=["POST"])
def review_finding(finding_id: int):
    """Update reviewer decision and note for a specific audit finding."""
    db = get_db()
    if request.is_json:
        payload = request.get_json(silent=True) or {}
        review_status = payload.get("review_status", "Pending Review")
        reviewer_note = payload.get("reviewer_note", "")
        updated = update_finding_review(db, finding_id, review_status, reviewer_note)
        if not updated:
            return jsonify({"error": "Finding not found"}), 404
        return jsonify({"ok": True, "finding": updated})

    review_status = request.form.get("review_status", "Pending Review")
    reviewer_note = request.form.get("reviewer_note", "")
    updated = update_finding_review(db, finding_id, review_status, reviewer_note)
    if updated:
        flash(f"Updated decision for {updated['finding_code']} to '{updated['review_status']}'.", "success")
        return redirect(url_for("audit.audit_results", audit_id=updated["audit_id"]))
    flash("Finding not found.", "danger")
    return redirect(url_for("audit.audit_results"))


@audit_bp.route("/audit/risk-analysis")
@audit_bp.route("/audit/<int:audit_id>/risk-analysis")
def risk_analysis(audit_id: int | None = None):
    """Display risk scoring breakdowns, least-privilege drift, and relationship graph."""
    db = get_db()
    audit, audits = resolve_audit(audit_id)
    if not audit:
        return render_template(
            "risk_analysis.html",
            audit=None,
            audits=audits,
            users=[],
            findings=[],
            policy=get_active_policy(db),
        )

    users = get_audit_users(db, audit["id"])
    findings = get_audit_findings(db, audit["id"])
    return render_template(
        "risk_analysis.html",
        audit=audit,
        audits=audits,
        users=users,
        findings=findings,
        policy=audit.get("policy") or get_active_policy(db),
    )


@audit_bp.route("/audit/departments")
@audit_bp.route("/audit/<int:audit_id>/departments")
def department_comparison(audit_id: int | None = None):
    """Display cross-department privilege benchmarking and peer outliers."""
    db = get_db()
    audit, audits = resolve_audit(audit_id)
    if not audit:
        return render_template(
            "department_comparison.html",
            audit=None,
            audits=audits,
            departments=[],
            outlier_findings=[],
        )

    departments = audit.get("summary", {}).get("departments", [])
    outlier_findings = get_audit_findings(db, audit["id"], category="department_outlier")
    return render_template(
        "department_comparison.html",
        audit=audit,
        audits=audits,
        departments=departments,
        outlier_findings=outlier_findings,
    )


@audit_bp.route("/audit/api/graph/<int:audit_id>")
def api_graph_data(audit_id: int):
    """Return filtered User -> Role -> Permission graph JSON for interactive visualization."""
    db = get_db()
    audit, _ = resolve_audit(audit_id)
    if not audit or audit["id"] != audit_id:
        return jsonify({"error": "Audit not found"}), 404

    graph = audit.get("summary", {}).get("graph", {"nodes": [], "edges": []})
    department = request.args.get("department", "").strip()
    high_risk_only = request.args.get("high_risk_only", "").lower() in ("1", "true", "yes")
    user_query = request.args.get("user", "").strip().lower()

    if not department and not high_risk_only and not user_query:
        return jsonify(graph)

    nodes_by_id = {n["id"]: n for n in graph.get("nodes", [])}
    selected_users = set()
    for n in graph.get("nodes", []):
        if n["type"] != "user":
            continue
        if department and n.get("department") != department:
            continue
        if high_risk_only and n.get("risk_level") not in ("Critical", "High"):
            continue
        if user_query and user_query not in n.get("label", "").lower() and user_query not in n.get("raw_id", "").lower():
            continue
        selected_users.add(n["id"])

    selected_roles = set()
    selected_perms = set()
    filtered_edges = []

    for edge in graph.get("edges", []):
        if edge["kind"] == "user_role" and edge["source"] in selected_users:
            selected_roles.add(edge["target"])
            filtered_edges.append(edge)

    for edge in graph.get("edges", []):
        if edge["kind"] == "role_permission" and edge["source"] in selected_roles:
            selected_perms.add(edge["target"])
            filtered_edges.append(edge)

    keep_ids = selected_users | selected_roles | selected_perms
    filtered_nodes = [nodes_by_id[nid] for nid in nodes_by_id if nid in keep_ids]

    return jsonify(
        {
            "nodes": filtered_nodes,
            "edges": filtered_edges,
            "top_blast_permissions": graph.get("top_blast_permissions", []),
        }
    )
