"""Segregation of Duties (SoD) conflicting permission combination detector."""

from __future__ import annotations

from typing import Any


def detect_sod_conflicts(
    users_by_id: dict[str, dict[str, Any]],
    policy: dict[str, Any],
) -> list[dict[str, Any]]:
    """Detect incompatible permission combinations held by the same user."""
    findings: list[dict[str, Any]] = []
    sod_rules = policy.get("sod_conflict_rules", [])
    counter = 1

    for uid, user in users_by_id.items():
        effective_lower = {p.lower(): p for p in user.get("effective_permissions", [])}
        perm_sources = user.get("permission_sources", {})

        for rule in sod_rules:
            required = rule.get("permissions", [])
            if len(required) < 2:
                continue
            matched_actual = [
                effective_lower[p.lower()]
                for p in required
                if p.lower() in effective_lower
            ]
            if len(matched_actual) == len(required):
                user["has_conflicts"] = True
                role_breakdown = {
                    perm: perm_sources.get(perm, []) for perm in matched_actual
                }
                involved_roles = sorted(
                    {r for roles in role_breakdown.values() for r in roles}
                )
                severity = rule.get("severity", "High")
                finding = {
                    "finding_code": f"SOD-{counter:03d}",
                    "user_id": uid,
                    "user_name": user["name"],
                    "department": user["department"],
                    "category": "sod_conflict",
                    "severity": severity,
                    "title": rule.get("title", "Segregation of Duties Conflict"),
                    "description": (
                        f"{user['name']} ({uid}) combines conflicting permissions "
                        f"({' + '.join(matched_actual)}) across role(s) {', '.join(involved_roles)}. "
                        f"{rule.get('rationale', '')}"
                    ).strip(),
                    "evidence": {
                        "rule_id": rule.get("rule_id", f"SOD-{counter:03d}"),
                        "conflicting_permissions": matched_actual,
                        "role_sources": role_breakdown,
                        "rationale": rule.get("rationale", ""),
                    },
                    "recommended_action": (
                        f"Separate {' and '.join(matched_actual)} between distinct personnel "
                        f"or apply compensating dual-approval controls for {uid}."
                    ),
                }
                findings.append(finding)
                user["findings"].append(finding)
                counter += 1

    return findings
