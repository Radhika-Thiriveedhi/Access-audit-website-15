"""Unit and API tests for IAM control distribution and density analytics."""

from analyzer.control_analytics import (
    classify_org_control_band,
    compute_control_share_breakdown,
    compute_privilege_risk_density,
    rank_department_hotspots,
    summarize_workspace_controls,
)


def test_control_share_breakdown_orders_by_count():
    rows = compute_control_share_breakdown({"conflict_count": 3, "excessive_count": 1})
    assert rows[0]["control"] == "sod_conflict"
    assert rows[0]["share_pct"] == 75.0
    assert rows[1]["share_pct"] == 25.0


def test_density_bands_and_org_classification():
    assert compute_privilege_risk_density({"total_users": 10})["band"] == "None"
    assert compute_privilege_risk_density({"total_users": 5, "conflict_count": 6})["band"] == "Critical"
    assert classify_org_control_band(45.0) == "Action-Required"
    assert classify_org_control_band(20.0) == "Watch"
    assert classify_org_control_band(5.0) == "Clear"
