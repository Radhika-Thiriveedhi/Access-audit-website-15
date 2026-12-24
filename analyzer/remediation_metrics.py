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
