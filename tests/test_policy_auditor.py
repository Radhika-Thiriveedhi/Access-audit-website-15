"""Unit tests for IAM policy configuration consistency checks."""

from analyzer.policy_auditor import validate_policy_consistency
from config import get_default_policy


def test_default_policy_passes_consistency_checks():
    assert validate_policy_consistency(get_default_policy()) == []


def test_invalid_thresholds_and_duplicate_sod_trigger_warnings():
    bad = {"inactivity_days_threshold": 0, "risk_thresholds": {"Critical": 40, "High": 50, "Medium": 25}, "sod_conflict_rules": [{"permissions": ["Read", "Read"]}]}
    warnings = validate_policy_consistency(bad)
    assert len(warnings) == 3


def test_check_department_policy_shape_default():
    from analyzer.policy_auditor import check_department_policy_shape

    shape = check_department_policy_shape(get_default_policy())
    assert shape and all(shape.values())
