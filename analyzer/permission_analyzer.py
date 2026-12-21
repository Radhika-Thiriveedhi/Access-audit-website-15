"""Permission expansion, sensitivity tagging, and least-privilege baseline analyzer."""

from __future__ import annotations

from typing import Any


def _infer_permission_sensitivity(perm: str, policy: dict[str, Any]) -> str:
    perm_lower = perm.lower()
    priv = {p.lower() for p in policy.get("privileged_permissions", [])}
    sens = {p.lower() for p in policy.get("sensitive_permissions", [])}
    if perm_lower in priv:
        if any(
            kw in perm_lower
            for kw in ("delete", "manage users", "manage roles", "approve payments", "approve transaction", "payroll", "export", "audit override", "system config")
        ):
            return "Critical"
        return "High"
    if perm_lower in sens:
        return "Medium"
    return "Low"


def analyze_permissions(
    users_by_id: dict[str, dict[str, Any]],
    roles_by_id: dict[str, dict[str, Any]],
    permissions_catalog_input: dict[str, dict[str, str]],
    policy: dict[str, Any],
) -> dict[str, Any]:
    """Compute effective permissions per user, catalog coverage, and least-privilege gaps."""
    catalog: dict[str, dict[str, Any]] = {}

    def ensure_perm_entry(perm_name: str) -> dict[str, Any]:
        if perm_name not in catalog:
            meta = permissions_catalog_input.get(perm_name, {})
            sensitivity = meta.get("sensitivity") or _infer_permission_sensitivity(
                perm_name, policy
            )
            catalog[perm_name] = {
                "permission_name": perm_name,
                "category": meta.get("category") or "General",
                "sensitivity": sensitivity,
                "description": meta.get("description") or "",
                "role_ids": set(),
                "user_ids": set(),
                "role_count": 0,
                "user_count": 0,
            }
        return catalog[perm_name]

    for perm_name in permissions_catalog_input:
        ensure_perm_entry(perm_name)

    for rid, role in roles_by_id.items():
        for perm_name in role["permissions"]:
            entry = ensure_perm_entry(perm_name)
            entry["role_ids"].add(rid)

    dept_policies = policy.get("department_policies", {})

    for uid, user in users_by_id.items():
        perm_sources: dict[str, list[str]] = {}
        for role in user["assigned_roles"]:
            for perm_name in role["permissions"]:
                perm_sources.setdefault(perm_name, [])
                if role["role_name"] not in perm_sources[perm_name]:
                    perm_sources[perm_name].append(role["role_name"])
                entry = ensure_perm_entry(perm_name)
                entry["user_ids"].add(uid)

        effective_perms = sorted(perm_sources.keys())
        user["effective_permissions"] = effective_perms
        user["permission_sources"] = perm_sources

        dept_rule = dept_policies.get(user["department"], {})
        expected_perms = set(dept_rule.get("expected_permissions", ["Read"]))
        gap = [p for p in effective_perms if p not in expected_perms]
        user["least_privilege_gap"] = gap

    for entry in catalog.values():
        entry["role_count"] = len(entry["role_ids"])
        entry["user_count"] = len(entry["user_ids"])

    return {
        "permissions_catalog": catalog,
        "total_permissions": len(catalog),
    }
