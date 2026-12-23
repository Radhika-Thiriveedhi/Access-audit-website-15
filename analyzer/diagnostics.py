"""IAM rule coverage inventory and finding severity diagnostics."""

from __future__ import annotations

from typing import Any


def summarize_policy_controls(policy: dict[str, Any]) -> dict[str, Any]:
    """Summarize active IAM control dimensions from a company policy dict."""
    depts = policy.get("department_policies", {})
    sod_rules = policy.get("sod_conflict_rules", policy.get("sod_rules", []))
    return {
        "policy_name": str(policy.get("policy_name", "")),
        "inactivity_days_threshold": int(policy.get("inactivity_days_threshold", 90)),
        "departments_covered": sorted(depts.keys()),
        "department_count": len(depts),
        "sod_rules_count": len(sod_rules),
        "privileged_permissions_count": len(policy.get("privileged_permissions", [])),
    }
