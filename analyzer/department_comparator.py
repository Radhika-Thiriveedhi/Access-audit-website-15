"""Department permission benchmarking and intra-department outlier detector."""

from __future__ import annotations

import statistics
from collections import Counter
from typing import Any


def compare_departments(
    users_by_id: dict[str, dict[str, Any]],
    policy: dict[str, Any],
) -> dict[str, Any]:
    """Compare access levels across departments and detect peer outliers."""
    priv_perms = set(policy.get("privileged_permissions", []))
    by_dept: dict[str, list[dict[str, Any]]] = {}

    for user in users_by_id.values():
        by_dept.setdefault(user["department"], []).append(user)

    department_summaries: list[dict[str, Any]] = []
    outlier_findings: list[dict[str, Any]] = []
    counter = 1

    for dept, members in sorted(by_dept.items()):
        perm_counts = [len(m.get("effective_permissions", [])) for m in members]
        avg_perms = round(sum(perm_counts) / len(members), 2) if members else 0.0
        median_perms = round(statistics.median(perm_counts), 2) if members else 0.0
        max_perms = max(perm_counts) if perm_counts else 0
        stdev_perms = statistics.pstdev(perm_counts) if len(perm_counts) > 1 else 0.0

        perm_freq: Counter[str] = Counter()
        privileged_members = 0
        active_members = 0
        inactive_members = 0

        for m in members:
            if m["is_inactive"]:
                inactive_members += 1
            else:
                active_members += 1
            eff = m.get("effective_permissions", [])
            for p in eff:
                perm_freq[p] += 1
            if any(r["is_privileged"] for r in m.get("assigned_roles", [])) or (
                set(eff) & priv_perms
            ):
                privileged_members += 1

        dept_outliers: list[dict[str, Any]] = []

        for m in members:
            eff = m.get("effective_permissions", [])
            eff_count = len(eff)
            rare_priv_perms = [
                p
                for p in eff
                if p in priv_perms and (perm_freq[p] / len(members)) <= 0.35
            ]
            stat_outlier = len(members) >= 3 and stdev_perms > 0 and eff_count > (avg_perms + 1.35 * stdev_perms)
            priv_outlier = len(members) >= 2 and bool(rare_priv_perms) and (privileged_members < len(members))

            if stat_outlier or priv_outlier:
                m["is_dept_outlier"] = True
                reason_parts = []
                if stat_outlier:
                    reason_parts.append(
                        f"holds {eff_count} permissions vs {dept} avg {avg_perms}"
                    )
                if rare_priv_perms:
                    reason_parts.append(
                        f"holds uncommon privileged access ({', '.join(rare_priv_perms)})"
                    )
                reason_text = " and ".join(reason_parts)

                dept_outliers.append(
                    {
                        "user_id": m["user_id"],
                        "name": m["name"],
                        "permission_count": eff_count,
                        "rare_privileged_permissions": rare_priv_perms,
                        "reason": reason_text,
                    }
                )

                # Only emit separate outlier finding if not already flagged for excessive_access
                if not m.get("is_excessive_risk"):
                    finding = {
                        "finding_code": f"OUT-{counter:03d}",
                        "user_id": m["user_id"],
                        "user_name": m["name"],
                        "department": dept,
                        "category": "department_outlier",
                        "severity": "High" if rare_priv_perms else "Medium",
                        "title": f"Access deviates sharply from {dept} peer group",
                        "description": (
                            f"{m['name']} ({m['user_id']}) {reason_text} "
                            f"compared with {len(members)} peers in {dept}."
                        ),
                        "evidence": {
                            "rule": f"Department benchmarking peer-deviation threshold in {dept}",
                            "user_permission_count": eff_count,
                            "department_avg_permissions": avg_perms,
                            "department_median_permissions": median_perms,
                            "rare_privileged_permissions": rare_priv_perms,
                        },
                        "recommended_action": (
                            f"Benchmark {m['name']}'s roles against {dept} peers "
                            "and confirm manager approval for extra permissions."
                        ),
                    }
                    outlier_findings.append(finding)
                    m["findings"].append(finding)
                    counter += 1

        top_permissions = [
            {"permission": p, "user_count": c}
            for p, c in perm_freq.most_common(6)
        ]

        department_summaries.append(
            {
                "department": dept,
                "user_count": len(members),
                "active_count": active_members,
                "inactive_count": inactive_members,
                "avg_permissions": avg_perms,
                "median_permissions": median_perms,
                "max_permissions": max_perms,
                "privileged_user_count": privileged_members,
                "privileged_pct": round((privileged_members / len(members)) * 100, 1)
                if members
                else 0.0,
                "outlier_count": len(dept_outliers),
                "outliers": dept_outliers,
                "top_permissions": top_permissions,
                "avg_risk_score": 0.0,  # Populated after risk_scorer runs
                "high_risk_count": 0,
            }
        )

    return {
        "departments": department_summaries,
        "outlier_findings": outlier_findings,
    }
