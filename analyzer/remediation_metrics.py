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
