"""IAM remediation tracking, SLA grading, and least-privilege readiness metrics."""

from __future__ import annotations

from typing import Any

RESOLVED_STATUSES = {"Revoke Recommended", "Confirmed Exception", "Mitigated"}


def compute_review_progress(findings: list[dict[str, Any]]) -> dict[str, Any]:
    """Compute share of findings carrying a completed reviewer governance decision."""
    total = len(findings)
    if total == 0:
        return {"total_findings": 0, "reviewed_count": 0, "pending_count": 0, "completion_pct": 100.0}

    reviewed = sum(1 for f in findings if str(f.get("review_status", "")) in RESOLVED_STATUSES)
    pct = round((reviewed / total) * 100.0, 1)
    return {
        "total_findings": total,
        "reviewed_count": reviewed,
        "pending_count": total - reviewed,
        "completion_pct": pct,
    }


def format_governance_badge(completion_pct: float) -> dict[str, str]:
    """Map review completion rate into status badge label and CSS tone."""
    pct = max(0.0, min(100.0, float(completion_pct)))
    if pct >= 90.0:
        return {"label": "Governed", "tone": "pine"}
    if pct >= 50.0:
        return {"label": "In Progress", "tone": "amber"}
    return {"label": "Backlog", "tone": "crimson"}


def build_identity_remediation_queue(users: list[dict[str, Any]], limit: int = 10) -> list[dict[str, Any]]:
    """Order flagged user accounts by risk_score descending for fast IAM triage."""
    flagged = [u for u in users if float(u.get("risk_score", 0.0)) > 0 or int(u.get("finding_count", 0)) > 0]
    ordered = sorted(
        flagged,
        key=lambda u: (-float(u.get("risk_score", 0.0)), -int(u.get("finding_count", 0)), str(u.get("user_id", ""))),
    )
    return [
        {
            "user_id": str(u.get("user_id", "")),
            "name": str(u.get("name", "")),
            "department": str(u.get("department", "")),
            "risk_score": round(float(u.get("risk_score", 0.0)), 1),
            "risk_level": str(u.get("risk_level", "Low")),
        }
        for u in ordered[: max(1, int(limit))]
    ]


def evaluate_sla_grade(completion_pct: float, critical_pending: int) -> str:
    """Assign governance SLA grade factoring in unresolved Critical findings."""
    pct = float(completion_pct)
    if critical_pending == 0 and pct >= 90.0:
        return "A"
    if pct >= 55.0:
        return "B"
    return "C"


def audit_remediation_posture(
    audit: dict[str, Any],
    findings: list[dict[str, Any]],
    users: list[dict[str, Any]],
) -> dict[str, Any]:
    """Assemble full remediation progress, badge, grade, and priority queue for an audit."""
    progress = compute_review_progress(findings)
    critical_pending = sum(
        1
        for f in findings
        if f.get("severity") == "Critical" and str(f.get("review_status", "")) not in RESOLVED_STATUSES
    )
    return {
        "audit_code": audit.get("audit_code", ""),
        "progress": progress,
        "badge": format_governance_badge(progress["completion_pct"]),
        "critical_pending": critical_pending,
        "sla_grade": evaluate_sla_grade(progress["completion_pct"], critical_pending),
        "priority_queue": build_identity_remediation_queue(users, limit=5),
    }


def summarize_workspace_remediation(audits: list[dict[str, Any]]) -> dict[str, Any]:
    """Summarize organizational least-privilege risk posture across stored audits."""
    if not audits:
        return {"evaluated_audits": 0, "low_risk_share_pct": 100.0, "grade": "A"}
    total_users = sum(int(a.get("total_users", 0)) for a in audits)
    high_users = sum(int(a.get("high_risk_users", 0)) for a in audits)
    low_share = round(((total_users - high_users) / max(1, total_users)) * 100.0, 1)
    grade = "A" if low_share >= 85.0 else ("B" if low_share >= 65.0 else "C")
    return {"evaluated_audits": len(audits), "low_risk_share_pct": max(0.0, low_share), "grade": grade}


def format_queue_headline(queue: list[dict[str, Any]]) -> str:
    """Render concise summary text for top prioritized accounts."""
    if not queue:
        return "All audited accounts satisfy least-privilege baseline."
    names = ", ".join(f"{item['user_id']} ({item['risk_level']})" for item in queue[:3])
    return f"Priority triage: {names}"
