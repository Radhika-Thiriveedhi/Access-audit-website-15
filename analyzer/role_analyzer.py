"""Role catalog and user-to-role assignment analyzer."""

from __future__ import annotations

from typing import Any


def _is_privileged_role(
    role_name: str, permissions: list[str], policy: dict[str, Any]
) -> tuple[bool, str]:
    admin_keywords = [
        kw.lower() for kw in policy.get("admin_role_keywords", []) if kw.strip()
    ]
    priv_perms = {
        p.lower() for p in policy.get("privileged_permissions", []) if p.strip()
    }
    sens_perms = {
        p.lower() for p in policy.get("sensitive_permissions", []) if p.strip()
    }

    role_lower = role_name.lower()
    perm_lowers = {p.lower() for p in permissions}

    has_admin_kw = any(kw in role_lower for kw in admin_keywords)
    priv_hits = perm_lowers & priv_perms
    sens_hits = perm_lowers & sens_perms

    if has_admin_kw or len(priv_hits) >= 2:
        return True, "Critical"
    if priv_hits:
        return True, "High"
    if sens_hits:
        return False, "Medium"
    return False, "Low"


def analyze_roles(
    roles_records: list[dict[str, Any]],
    assignments_records: list[dict[str, str]],
    users_by_id: dict[str, dict[str, Any]],
    policy: dict[str, Any],
) -> dict[str, Any]:
    """Analyze role definitions, privilege tiers, and map assignments to users."""
    roles_by_id: dict[str, dict[str, Any]] = {}

    for raw in roles_records:
        rid = raw["role_id"].strip()
        if not rid or rid in roles_by_id:
            continue
        perms = list(dict.fromkeys(p.strip() for p in raw.get("permissions", []) if p.strip()))
        inferred_priv, inferred_level = _is_privileged_role(
            raw.get("role_name", rid), perms, policy
        )
        explicit_level = (raw.get("privilege_level") or "").strip()
        privilege_level = explicit_level if explicit_level in {"Critical", "High", "Medium", "Low"} else inferred_level
        is_privileged = inferred_priv or privilege_level in {"Critical", "High"}

        roles_by_id[rid] = {
            "role_id": rid,
            "role_name": (raw.get("role_name") or rid).strip(),
            "description": (raw.get("description") or "").strip(),
            "privilege_level": privilege_level,
            "permissions": perms,
            "is_privileged": is_privileged,
            "assigned_user_ids": set(),
            "assigned_user_count": 0,
        }

    orphan_assignments: list[dict[str, str]] = []

    for row in assignments_records:
        uid = row["user_id"].strip()
        rid = row["role_id"].strip()
        user = users_by_id.get(uid)
        role = roles_by_id.get(rid)
        if user is None or role is None:
            orphan_assignments.append(row)
            continue

        user["raw_role_assignments"].append(
            {
                "role_id": rid,
                "role_name": role["role_name"],
                "assigned_date": row.get("assigned_date", ""),
                "assigned_by": row.get("assigned_by", ""),
            }
        )
        if rid not in user["assigned_role_ids"]:
            user["assigned_role_ids"].append(rid)
            user["assigned_roles"].append(
                {
                    "role_id": rid,
                    "role_name": role["role_name"],
                    "privilege_level": role["privilege_level"],
                    "is_privileged": role["is_privileged"],
                    "permissions": list(role["permissions"]),
                }
            )
        role["assigned_user_ids"].add(uid)

    for role in roles_by_id.values():
        role["assigned_user_count"] = len(role["assigned_user_ids"])

    return {
        "roles_by_id": roles_by_id,
        "total_roles": len(roles_by_id),
        "orphan_assignments": orphan_assignments,
    }
