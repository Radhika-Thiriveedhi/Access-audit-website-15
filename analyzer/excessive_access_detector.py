"""Policy-driven detector for excessive access and least-privilege violations."""

from __future__ import annotations

from typing import Any


def _match_department_policy(department: str, policy: dict[str, Any]) -> dict[str, Any]:
    dept_policies = policy.get("department_policies", {})
    if department in dept_policies:
        return dept_policies[department]
    for key, cfg in dept_policies.items():
        if key.lower() == department.lower():
            return cfg
    return {
        "expected_roles": ["Employee"],
        "expected_permissions": ["Read"],
        "restricted_permissions": list(policy.get("privileged_permissions", [])),
        "allow_admin": False,
    }


def detect_excessive_access(
    users_by_id: dict[str, dict[str, Any]],
    policy: dict[str, Any],
) -> list[dict[str, Any]]:
    """Flag users holding admin roles or permissions disallowed by company department policy."""
    findings: list[dict[str, Any]] = []
    admin_keywords = [kw.lower() for kw in policy.get("admin_role_keywords", [])]
    priv_perms = set(policy.get("privileged_permissions", []))
    counter = 1

    for uid, user in users_by_id.items():
        dept = user["department"]
        dept_policy = _match_department_policy(dept, policy)
        allow_admin = bool(dept_policy.get("allow_admin", False))
        restricted_perms = set(dept_policy.get("restricted_permissions", []))
        expected_perms = set(dept_policy.get("expected_permissions", ["Read"]))
        assigned_roles = user.get("assigned_roles", [])
        effective_perms = user.get("effective_permissions", [])
        perm_sources = user.get("permission_sources", {})

        flagged_admin_roles: list[str] = []
        if not allow_admin:
            for role in assigned_roles:
                role_name_lower = role["role_name"].lower()
                if any(kw in role_name_lower for kw in admin_keywords) or role["privilege_level"] == "Critical":
                    flagged_admin_roles.append(role["role_name"])

        violating_restricted = [p for p in effective_perms if p in restricted_perms]
        unexpected_priv = [
            p for p in effective_perms if p in priv_perms and p not in expected_perms
        ]
        all_excess_perms = sorted(set(violating_restricted) | set(unexpected_priv))

        if flagged_admin_roles:
            user["is_excessive_risk"] = True
            source_map = {
                p: perm_sources.get(p, []) for p in all_excess_perms
            }
            finding = {
                "finding_code": f"EXC-{counter:03d}",
                "user_id": uid,
                "user_name": user["name"],
                "department": dept,
                "category": "excessive_access",
                "severity": "Critical",
                "title": f"Unjustified privileged/admin role in {dept} department",
                "description": (
                    f"{user['name']} ({uid}) in {dept} holds {', '.join(flagged_admin_roles)} "
                    f"granting high-impact permissions ({', '.join(all_excess_perms or effective_perms)})."
                ),
                "evidence": {
                    "rule": f"Department policy for {dept} prohibits administrative roles (allow_admin=False)",
                    "flagged_roles": flagged_admin_roles,
                    "restricted_permissions_held": all_excess_perms,
                    "permission_sources": source_map,
                    "expected_roles": dept_policy.get("expected_roles", []),
                },
                "recommended_action": (
                    f"Revoke {', '.join(flagged_admin_roles)} and reassign an approved {dept} role "
                    f"such as {', '.join(dept_policy.get('expected_roles', ['Employee'])[:2])}."
                ),
            }
            findings.append(finding)
            user["findings"].append(finding)
            counter += 1
            continue

        if violating_restricted:
            user["is_excessive_risk"] = True
            severity = "Critical" if len(violating_restricted) >= 2 else "High"
            source_map = {
                p: perm_sources.get(p, []) for p in violating_restricted
            }
            roles_providing = sorted(
                {r for perms in source_map.values() for r in perms}
            )
            finding = {
                "finding_code": f"EXC-{counter:03d}",
                "user_id": uid,
                "user_name": user["name"],
                "department": dept,
                "category": "excessive_access",
                "severity": severity,
                "title": f"Policy-restricted permission(s) assigned to {dept} user",
                "description": (
                    f"{user['name']} ({uid}) in {dept} holds restricted permission(s): "
                    f"{', '.join(violating_restricted)} via {', '.join(roles_providing)}."
                ),
                "evidence": {
                    "rule": f"{dept} policy restricts: {', '.join(sorted(restricted_perms))}",
                    "restricted_permissions_held": violating_restricted,
                    "permission_sources": source_map,
                    "expected_permissions": sorted(expected_perms),
                },
                "recommended_action": (
                    f"Remove {', '.join(roles_providing)} or strip "
                    f"{', '.join(violating_restricted)} to restore {dept} least-privilege baseline."
                ),
            }
            findings.append(finding)
            user["findings"].append(finding)
            counter += 1
            continue

        # Least-privilege drift check for non-restricted unexpected privileges
        gap_perms = user.get("least_privilege_gap", [])
        if unexpected_priv or len(gap_perms) >= 3:
            user["is_excessive_risk"] = True
            severity = "High" if unexpected_priv else "Medium"
            flagged_list = unexpected_priv or gap_perms
            finding = {
                "finding_code": f"LPA-{counter:03d}",
                "user_id": uid,
                "user_name": user["name"],
                "department": dept,
                "category": "least_privilege_bloat",
                "severity": severity,
                "title": f"Least-privilege drift beyond {dept} job baseline",
                "description": (
                    f"{user['name']} ({uid}) holds {len(gap_perms)} permission(s) beyond "
                    f"standard {dept} requirements: {', '.join(flagged_list)}."
                ),
                "evidence": {
                    "rule": f"Least Privilege Analyzer: excess beyond {dept} baseline",
                    "expected_permissions": sorted(expected_perms),
                    "excess_permissions": gap_perms,
                    "permission_sources": {p: perm_sources.get(p, []) for p in gap_perms},
                },
                "recommended_action": (
                    f"Review whether {user['job_title'] or dept} duties require "
                    f"{', '.join(flagged_list)} and trim unused privileges."
                ),
            }
            findings.append(finding)
            user["findings"].append(finding)
            counter += 1

    return findings
