"""Unit tests for IAM diagnostics inventory and severity tallying."""

from analyzer.diagnostics import summarize_policy_controls, tally_findings_by_severity
from config import get_default_policy


def test_summarize_policy_controls_captures_departments_and_sod():
    summary = summarize_policy_controls(get_default_policy())
    assert summary["department_count"] >= 4
    assert summary["sod_rules_count"] >= 3
    assert summary["inactivity_days_threshold"] == 90


def test_tally_findings_by_severity_counts_tiers():
    counts = tally_findings_by_severity([{"severity": "Critical"}, {"severity": "High"}, {"severity": "High"}])
    assert counts["Critical"] == 1 and counts["High"] == 2 and counts["Low"] == 0
