"""Consistency checks for AccessAudit IAM policy definitions and SoD rules."""

from __future__ import annotations

from typing import Any


def validate_policy_consistency(policy: dict[str, Any]) -> list[str]:
    """Check policy thresholds, risk weights, and SoD rules for configuration gaps."""
    warnings: list[str] = []
    if int(policy.get("inactivity_days_threshold", 0)) < 1:
        warnings.append("inactivity_days_threshold must be >= 1 day.")
    thresholds = policy.get("risk_thresholds", {})
    if not (thresholds.get("Critical", 0) > thresholds.get("High", 0) > thresholds.get("Medium", 0)):
        warnings.append("Risk thresholds must descend strictly: Critical > High > Medium.")
    for idx, rule in enumerate(policy.get("sod_conflict_rules", policy.get("sod_rules", [])), start=1):
        pair = rule.get("permissions") or rule.get("pair") or []
        if len(pair) != 2 or pair[0] == pair[1]:
            warnings.append(f"SoD rule #{idx} must specify two distinct permissions.")
    return warnings


def check_department_policy_shape(policy: dict[str, Any]) -> dict[str, bool]:
    """Return completeness map verifying each department defines expected permissions."""
    depts = policy.get("department_policies", {})
    return {
        dept: bool(cfg.get("expected_roles") and cfg.get("expected_permissions") is not None)
        for dept, cfg in depts.items()
    }
