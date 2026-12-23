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


def classify_org_control_band(high_risk_pct: float) -> str:
    """Classify organizational IAM risk band from high-risk identity ratio."""
    val = float(high_risk_pct)
    if val >= 40.0:
        return "Action-Required"
    if val >= 15.0:
        return "Watch"
    return "Clear"


def summarize_audit_controls(audit: dict[str, Any]) -> dict[str, Any]:
    """Build full IAM control distribution and hotspot snapshot for one audit."""
    depts = audit.get("summary", {}).get("departments", audit.get("summary", {}).get("department_summaries", []))
    total_users = max(1, int(audit.get("total_users", 0)))
    high_users = max(0, int(audit.get("high_risk_users", 0)))
    high_pct = round((high_users / total_users) * 100.0, 1)
    return {
        "audit_code": audit.get("audit_code", ""),
        "high_risk_pct": high_pct,
        "org_band": classify_org_control_band(high_pct),
        "density": compute_privilege_risk_density(audit),
        "control_breakdown": compute_control_share_breakdown(audit),
        "department_hotspots": rank_department_hotspots(depts, limit=5),
        "dormant_exposure": summarize_dormant_risk_ratio(audit),
    }


def summarize_workspace_controls(audits: list[dict[str, Any]]) -> dict[str, Any]:
    """Aggregate IAM risk telemetry across stored workspace audit snapshots."""
    if not audits:
        return {"total_audits": 0, "avg_risk_score": 0.0, "total_conflicts": 0, "latest_band": "Clear"}
    avg_score = round(sum(float(a.get("overall_risk_score", 0.0)) for a in audits) / len(audits), 1)
    total_conflicts = sum(int(a.get("conflict_count", 0)) for a in audits)
    latest = summarize_audit_controls(audits[0])
    return {
        "total_audits": len(audits),
        "avg_risk_score": avg_score,
        "total_conflicts": total_conflicts,
        "latest_band": latest["org_band"],
    }


def calculate_sod_concentration(audit: dict[str, Any]) -> dict[str, Any]:
    """Measure Segregation-of-Duties conflict density relative to active accounts."""
    active = max(1, int(audit.get("active_users", 0)))
    conflicts = max(0, int(audit.get("conflict_count", 0)))
    return {"conflict_count": conflicts, "conflicts_per_active_user": round(conflicts / active, 3)}
