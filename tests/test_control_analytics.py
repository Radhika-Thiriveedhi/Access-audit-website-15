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


def test_hotspots_and_empty_workspace():
    top = rank_department_hotspots(
        [
            {"department": "Sales", "user_count": 8, "avg_risk_score": 25.0},
            {"department": "Finance", "user_count": 5, "avg_risk_score": 68.5},
        ],
        limit=1,
    )
    assert len(top) == 1 and top[0]["department"] == "Finance"
    assert summarize_workspace_controls([])["total_audits"] == 0


def test_controls_api_integration(app_factory):
    client = app_factory("ctrlapi").test_client()
    client.post("/audit/run-sample")
    ws = client.get("/api/analytics/controls").get_json()
    assert ws["ok"] is True and ws["controls"]["total_audits"] == 1
    aid = client.get("/api/audits").get_json()["audits"][0]["id"]
    single = client.get(f"/api/audits/{aid}/controls").get_json()
    assert single["ok"] is True and len(single["controls"]["department_hotspots"]) >= 2


def test_missing_audit_controls_returns_404(app_factory):
    resp = app_factory("ctrl404").test_client().get("/api/audits/4040/controls")
    assert resp.status_code == 404


def test_calculate_sod_concentration_handles_zero_active():
    from analyzer.control_analytics import calculate_sod_concentration

    assert calculate_sod_concentration({"active_users": 0, "conflict_count": 2})["conflicts_per_active_user"] == 2.0
    assert calculate_sod_concentration({"active_users": 4, "conflict_count": 2})["conflicts_per_active_user"] == 0.5


def test_dormant_ratio_capped_at_hundred():
    from analyzer.control_analytics import summarize_dormant_risk_ratio

    res = summarize_dormant_risk_ratio({"total_users": 2, "inactive_risk_count": 5})
    assert res["exposed_user_pct"] == 100.0


def test_zero_control_counts_zero_shares():
    rows = compute_control_share_breakdown({})
    assert all(r["share_pct"] == 0.0 for r in rows)


def test_controls_api_security_headers(app_factory):
    resp = app_factory("ctrlhdr").test_client().get("/api/analytics/controls")
    assert resp.headers.get("X-Content-Type-Options") == "nosniff"
    assert resp.headers.get("Cross-Origin-Opener-Policy") == "same-origin"


def test_clean_audit_controls_summary():
    from analyzer.control_analytics import summarize_audit_controls

    res = summarize_audit_controls({"audit_code": "AUD-CLEAN", "total_users": 4, "high_risk_users": 0})
    assert res["org_band"] == "Clear"
    assert res["density"]["band"] == "None"
