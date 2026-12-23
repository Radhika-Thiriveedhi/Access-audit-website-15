"""IAM control distribution, SoD density, and department exposure analytics."""

from __future__ import annotations

from typing import Any

CONTROL_COLUMNS = (
    ("excessive_access", "excessive_count"),
    ("inactive_account", "inactive_risk_count"),
    ("sod_conflict", "conflict_count"),
    ("duplicate_role", "duplicate_count"),
    ("department_outlier", "outlier_count"),
)


def compute_control_share_breakdown(audit: dict[str, Any]) -> list[dict[str, Any]]:
    """Compute share percentage and volume per IAM control finding category."""
    counts = {name: max(0, int(audit.get(col, 0))) for name, col in CONTROL_COLUMNS}
    total = sum(counts.values())
    rows: list[dict[str, Any]] = []
    for name, _col in CONTROL_COLUMNS:
        val = counts[name]
        pct = round((val / total) * 100.0, 1) if total > 0 else 0.0
        rows.append({"control": name, "count": val, "share_pct": pct})
    return sorted(rows, key=lambda item: (-int(item["count"]), str(item["control"])))


def compute_privilege_risk_density(audit: dict[str, Any]) -> dict[str, Any]:
    """Calculate total control findings per user and classify organizational band."""
    users = max(1, int(audit.get("total_users", 0)))
    findings = sum(max(0, int(audit.get(col, 0))) for _name, col in CONTROL_COLUMNS)
    density = round(findings / users, 3)
    band = "None" if findings == 0 else ("Critical" if density >= 1.2 else ("Elevated" if density >= 0.4 else "Low"))
    return {"findings": findings, "user_count": users, "findings_per_user": density, "band": band}


def rank_department_hotspots(department_summaries: list[dict[str, Any]], limit: int = 5) -> list[dict[str, Any]]:
    """Order department summaries by descending avg_risk_score and user_count."""
    ordered = sorted(
        department_summaries,
        key=lambda d: (-float(d.get("avg_risk_score", 0.0)), -int(d.get("user_count", 0)), str(d.get("department", ""))),
    )
    return [
        {
            "department": str(d.get("department", "")),
            "user_count": int(d.get("user_count", 0)),
            "avg_risk_score": round(float(d.get("avg_risk_score", 0.0)), 1),
        }
        for d in ordered[: max(1, int(limit))]
    ]


def summarize_dormant_risk_ratio(audit: dict[str, Any]) -> dict[str, Any]:
    """Compare inactive risk findings against total user population."""
    total_users = max(1, int(audit.get("total_users", 0)))
    inactive_risk = max(0, int(audit.get("inactive_risk_count", 0)))
    pct = min(100.0, round((inactive_risk / total_users) * 100.0, 1))
    return {"inactive_risk_count": inactive_risk, "exposed_user_pct": pct}
