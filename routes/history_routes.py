"""Scan history and Access Change Comparison routes."""

from __future__ import annotations

from flask import Blueprint, flash, redirect, render_template, request, url_for

from analyzer.audit_engine import compare_audits
from database.db import get_db
from models.audit_model import delete_audit, get_full_audit_bundle, list_audits

history_bp = Blueprint("history", __name__)


@history_bp.route("/history")
def audit_history():
    """Render saved audit runs and baseline comparison selector."""
    db = get_db()
    audits = list_audits(db, limit=50)
    baseline_id = request.args.get("baseline_id", type=int)
    current_id = request.args.get("current_id", type=int)

    comparison = None
    if baseline_id and current_id:
        if baseline_id == current_id:
            flash("Select two distinct audit snapshots to compare access changes.", "warning")
        else:
            base_bundle = get_full_audit_bundle(db, baseline_id)
            curr_bundle = get_full_audit_bundle(db, current_id)
            if base_bundle and curr_bundle:
                comparison = compare_audits(base_bundle, curr_bundle)
            else:
                flash("One or both selected audits could not be found.", "danger")
    elif len(audits) >= 2 and request.args.get("auto") == "1":
        base_bundle = get_full_audit_bundle(db, audits[1]["id"])
        curr_bundle = get_full_audit_bundle(db, audits[0]["id"])
        if base_bundle and curr_bundle:
            comparison = compare_audits(base_bundle, curr_bundle)
            baseline_id = audits[1]["id"]
            current_id = audits[0]["id"]

    return render_template(
        "history.html",
        audits=audits,
        comparison=comparison,
        baseline_id=baseline_id,
        current_id=current_id,
    )


@history_bp.route("/history/compare", methods=["POST"])
def compare_selected():
    """Redirect POST comparison form cleanly to GET history view."""
    baseline_id = request.form.get("baseline_id", type=int)
    current_id = request.form.get("current_id", type=int)
    return redirect(
        url_for("history.audit_history", baseline_id=baseline_id, current_id=current_id)
    )


@history_bp.route("/history/<int:audit_id>/delete", methods=["POST"])
def remove_audit(audit_id: int):
    """Delete an archived audit run."""
    db = get_db()
    if delete_audit(db, audit_id):
        flash("Audit snapshot removed from history.", "success")
    else:
        flash("Audit snapshot not found.", "danger")
    return redirect(url_for("history.audit_history"))
