"""Explainable user risk scoring and finding prioritization engine."""

from __future__ import annotations

from typing import Any


_SEVERITY_WEIGHT = {
    "Critical": 4,
    "High": 3,
    "Medium": 2,
    "Low": 1,
}

_CATEGORY_IMPACT = {
    "sod_conflict": 25,
    "excessive_access": 24,
    "inactive_account": 22,
    "least_privilege_bloat": 16,
    "department_outlier": 15,
    "duplicate_role": 10,
}


def classify_risk_level(score: float, thresholds: dict[str, int]) -> str:
    """Map numeric 0-100 risk score to Critical, High, Medium, or Low."""
    if score >= thresholds.get("Critical", 75):
        return "Critical"
    if score >= thresholds.get("High", 50):
        return "High"
    if score >= thresholds.get("Medium", 25):
        return "Medium"
    return "Low"


def score_users_and_findings(
    users_by_id: dict[str, dict[str, Any]],
    all_findings: list[dict[str, Any]],
    department_summaries: list[dict[str, Any]],
    policy: dict[str, Any],
) -> dict[str, Any]:
    """Calculate user risk scores, score breakdowns, finding priorities, and org summary."""
    weights = policy.get("risk_weights", {})
    thresholds = policy.get("risk_thresholds", {"Critical": 75, "High": 50, "Medium": 25, "Low": 0})
    priv_perms = set(policy.get("privileged_permissions", []))

    risk_distribution = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    high_risk_users_count = 0
    total_score = 0.0

    for user in users_by_id.values():
        breakdown: list[dict[str, Any]] = []
        raw_score = 0.0

        for finding in user.get("findings", []):
            cat = finding["category"]
            sev = finding["severity"]
            if cat == "inactive_account":
                base_pts = float(
                    weights.get("inactive_with_access", 42)
                    if user["is_inactive"]
                    else weights.get("dormant_with_privileged_access", 38)
                )
                pts = base_pts + (12.0 if sev == "Critical" else 8.0 if sev == "High" else 0.0)
            elif cat == "excessive_access":
                pts = float(
                    weights.get("excessive_admin_role", 46)
                    if sev == "Critical"
                    else weights.get("restricted_permission", 22) * 1.5
                )
            elif cat == "sod_conflict":
                base_sod = float(weights.get("sod_conflict", 40))
                pts = base_sod + (12.0 if sev == "Critical" else 4.0)
            elif cat == "duplicate_role":
                dup_type = finding.get("evidence", {}).get("duplicate_type")
                pts = float(
                    weights.get("duplicate_role_exact", 15)
                    if dup_type == "exact_duplicate"
                    else weights.get("duplicate_role_redundant", 10)
                )
            elif cat == "department_outlier":
                pts = float(weights.get("department_outlier", 18))
            elif cat == "least_privilege_bloat":
                pts = float(weights.get("least_privilege_bloat", 16))
            else:
                pts = 10.0

            raw_score += pts
            breakdown.append(
                {
                    "finding_code": finding["finding_code"],
                    "label": finding["title"],
                    "category": cat,
                    "points": round(pts, 1),
                }
            )

        # Baseline privilege footprint exposure bonus for flagged privileged users
        priv_held = sorted(set(user.get("effective_permissions", [])) & priv_perms)
        if priv_held and user.get("findings"):
            footprint_pts = min(20.0, len(priv_held) * 5.0)
            raw_score += footprint_pts
            breakdown.append(
                {
                    "finding_code": "EXP",
                    "label": f"Privileged permission exposure ({len(priv_held)} critical permissions)",
                    "category": "privilege_exposure",
                    "points": round(footprint_pts, 1),
                }
            )

        final_score = round(min(100.0, raw_score), 1)
        level = classify_risk_level(final_score, thresholds)
        user["risk_score"] = final_score
        user["risk_level"] = level
        user["score_breakdown"] = breakdown

        risk_distribution[level] += 1
        if level in ("Critical", "High"):
            high_risk_users_count += 1
        total_score += final_score

    user_scores = {u["user_id"]: u["risk_score"] for u in users_by_id.values()}

    for finding in all_findings:
        sev_weight = _SEVERITY_WEIGHT.get(finding["severity"], 1)
        cat_impact = _CATEGORY_IMPACT.get(finding["category"], 12)
        user_risk = user_scores.get(finding["user_id"], 0.0)
        finding["priority_score"] = int(round(sev_weight * 15 + cat_impact + user_risk * 0.35))

    all_findings.sort(
        key=lambda f: (-f["priority_score"], -_SEVERITY_WEIGHT.get(f["severity"], 1), f["user_id"])
    )

    # Backfill department risk averages and high-risk user counts
    dept_users: dict[str, list[dict[str, Any]]] = {}
    for user in users_by_id.values():
        dept_users.setdefault(user["department"], []).append(user)

    for summary in department_summaries:
        members = dept_users.get(summary["department"], [])
        if members:
            summary["avg_risk_score"] = round(
                sum(m["risk_score"] for m in members) / len(members), 1
            )
            summary["high_risk_count"] = sum(
                1 for m in members if m["risk_level"] in ("Critical", "High")
            )

    overall_score = round(total_score / len(users_by_id), 1) if users_by_id else 0.0
    overall_level = classify_risk_level(overall_score, thresholds)

    return {
        "overall_risk_score": overall_score,
        "overall_risk_level": overall_level,
        "high_risk_users": high_risk_users_count,
        "risk_distribution": risk_distribution,
    }
