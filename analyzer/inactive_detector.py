"""Detector for inactive, terminated, or dormant accounts holding active permissions."""

from __future__ import annotations

from typing import Any


def detect_inactive_accounts(
    users_by_id: dict[str, dict[str, Any]],
    policy: dict[str, Any],
) -> list[dict[str, Any]]:
    """Identify inactive/disabled/suspended accounts or dormant identities with access."""
    findings: list[dict[str, Any]] = []
    threshold_days = int(policy.get("inactivity_days_threshold", 90))
    priv_perms = set(policy.get("privileged_permissions", []))
    counter = 1

    for uid, user in users_by_id.items():
        assigned_roles = user.get("assigned_roles", [])
        if not assigned_roles:
            continue

        role_names = [r["role_name"] for r in assigned_roles]
        effective_perms = user.get("effective_permissions", [])
        has_privileged = any(r["is_privileged"] for r in assigned_roles) or bool(
            set(effective_perms) & priv_perms
        )

        if user["is_inactive"]:
            severity = "Critical" if has_privileged else "High"
            user["is_inactive_risk"] = True
            finding = {
                "finding_code": f"INACT-{counter:03d}",
                "user_id": uid,
                "user_name": user["name"],
                "department": user["department"],
                "category": "inactive_account",
                "severity": severity,
                "title": f"Inactive account ({user['status']}) retains active role access",
                "description": (
                    f"{user['name']} ({uid}) has account status '{user['status']}' "
                    f"but still holds {len(assigned_roles)} active role assignment(s): "
                    f"{', '.join(role_names)}."
                ),
                "evidence": {
                    "rule": f"Account status '{user['status']}' in inactive policy list",
                    "account_status": user["status"],
                    "last_login": user.get("last_login") or "Not recorded",
                    "assigned_roles": role_names,
                    "effective_permissions": effective_perms,
                },
                "recommended_action": (
                    f"Immediately revoke {', '.join(role_names)} from {uid} "
                    "and verify identity deprovisioning."
                ),
            }
            findings.append(finding)
            user["findings"].append(finding)
            counter += 1
            continue

        if user.get("is_dormant"):
            days = user.get("days_since_login")
            severity = "High" if has_privileged else "Medium"
            user["is_inactive_risk"] = True
            finding = {
                "finding_code": f"INACT-{counter:03d}",
                "user_id": uid,
                "user_name": user["name"],
                "department": user["department"],
                "category": "inactive_account",
                "severity": severity,
                "title": f"Dormant account ({days} days inactive) holds active roles",
                "description": (
                    f"{user['name']} ({uid}) has not logged in for {days} days "
                    f"(threshold: {threshold_days} days) while retaining {', '.join(role_names)}."
                ),
                "evidence": {
                    "rule": f"Last login exceeds {threshold_days}-day dormancy threshold",
                    "account_status": user["status"],
                    "last_login": user.get("last_login") or "Not recorded",
                    "days_since_login": days,
                    "assigned_roles": role_names,
                    "effective_permissions": effective_perms,
                },
                "recommended_action": (
                    f"Confirm continued business need with {user['department']} manager "
                    f"or suspend {', '.join(role_names)}."
                ),
            }
            findings.append(finding)
            user["findings"].append(finding)
            counter += 1

    return findings
