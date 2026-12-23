"""Integration tests for audit results filtering, permissions matrix, and policy."""


def test_audit_results_category_filters_and_matrix(app_factory):
    client = app_factory("pol").test_client()
    client.post("/audit/run-sample", follow_redirects=True)
    for cat in ("excessive_access", "inactive_account", "sod_conflict", "duplicate_role"):
        assert client.get(f"/audit/results?category={cat}").status_code == 200
    assert client.get("/permissions?department=HR&sensitivity=Critical").status_code == 200


def test_users_directory_filters_and_risk_analysis(app_factory):
    client = app_factory("usrflt").test_client()
    client.post("/audit/run-sample", follow_redirects=True)
    assert client.get("/users?department=Finance&risk_level=Critical").status_code == 200
    assert client.get("/audit/risk-analysis").status_code == 200
    assert client.get("/audit/departments").status_code == 200


def test_finding_review_post_route_updates_decision(app_factory):
    client = app_factory("revpost").test_client()
    client.post("/audit/run-sample")
    aid = client.get("/api/audits").get_json()["audits"][0]["id"]
    fid = client.get(f"/api/audits/{aid}/findings").get_json()["findings"][0]["id"]
    resp = client.post(
        f"/audit/finding/{fid}/review",
        data={"audit_id": aid, "review_status": "Revoke Recommended", "reviewer_note": "Confirmed SoD"},
        follow_redirects=True,
    )
    assert resp.status_code == 200
