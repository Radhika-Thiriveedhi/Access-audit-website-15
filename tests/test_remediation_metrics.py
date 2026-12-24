"""Unit and API tests for IAM remediation progress and SLA metrics."""

from analyzer.remediation_metrics import (
    build_identity_remediation_queue,
    compute_review_progress,
    evaluate_sla_grade,
    format_governance_badge,
    format_queue_headline,
    summarize_workspace_remediation,
)


def test_review_progress_and_badges():
    assert compute_review_progress([])["completion_pct"] == 100.0
    prog = compute_review_progress([{"review_status": "Mitigated"}, {"review_status": "Pending Review"}])
    assert prog["completion_pct"] == 50.0
    assert format_governance_badge(95.0)["label"] == "Governed"
    assert format_governance_badge(60.0)["label"] == "In Progress"
    assert format_governance_badge(20.0)["label"] == "Backlog"


def test_sla_grade_and_queue_order():
    assert evaluate_sla_grade(95.0, 0) == "A"
    assert evaluate_sla_grade(95.0, 1) == "B"
    assert evaluate_sla_grade(30.0, 2) == "C"
    q = build_identity_remediation_queue(
        [
            {"user_id": "U2", "name": "B", "department": "IT", "risk_score": 30.0, "risk_level": "Medium"},
            {"user_id": "U1", "name": "A", "department": "HR", "risk_score": 88.0, "risk_level": "Critical"},
        ]
    )
    assert [row["user_id"] for row in q] == ["U1", "U2"]
    assert "U1 (Critical)" in format_queue_headline(q)


def test_remediation_api_endpoints(app_factory):
    client = app_factory("remapi").test_client()
    client.post("/audit/run-sample")
    ws = client.get("/api/analytics/remediation").get_json()
    assert ws["ok"] is True and ws["remediation"]["evaluated_audits"] == 1
    aid = client.get("/api/audits").get_json()["audits"][0]["id"]
    det = client.get(f"/api/audits/{aid}/remediation-audit").get_json()
    assert det["ok"] is True and len(det["remediation"]["priority_queue"]) >= 1


def test_missing_audit_remediation_returns_404(app_factory):
    assert app_factory("rem404").test_client().get("/api/audits/5555/remediation-audit").status_code == 404


def test_review_updates_increase_completion_pct(app_factory):
    client = app_factory("remrev").test_client()
    client.post("/audit/run-sample")
    aid = client.get("/api/audits").get_json()["audits"][0]["id"]
    before = client.get(f"/api/audits/{aid}/remediation-audit").get_json()["remediation"]["progress"]["completion_pct"]
    fid = client.get(f"/api/audits/{aid}/findings").get_json()["findings"][0]["id"]
    client.post(f"/audit/finding/{fid}/review", data={"audit_id": aid, "review_status": "Mitigated"})
    after = client.get(f"/api/audits/{aid}/remediation-audit").get_json()["remediation"]["progress"]["completion_pct"]
    assert after > before


def test_empty_workspace_remediation_grade_a():
    res = summarize_workspace_remediation([])
    assert res["grade"] == "A" and res["low_risk_share_pct"] == 100.0


def test_remediation_endpoint_headers(app_factory):
    resp = app_factory("remhdr").test_client().get("/api/analytics/remediation")
    assert resp.headers.get("X-Content-Type-Options") == "nosniff"
    assert resp.headers.get("Cross-Origin-Opener-Policy") == "same-origin"


def test_badge_clamp_and_clean_headline():
    assert format_governance_badge(-5.0)["label"] == "Backlog"
    assert format_governance_badge(150.0)["label"] == "Governed"
    assert "least-privilege" in format_queue_headline([])


def test_workspace_grade_tiers():
    b_grade = summarize_workspace_remediation([{"total_users": 10, "high_risk_users": 3}])
    c_grade = summarize_workspace_remediation([{"total_users": 10, "high_risk_users": 5}])
    assert b_grade["grade"] == "B" and c_grade["grade"] == "C"


def test_zero_user_audit_safe():
    res = summarize_workspace_remediation([{"total_users": 0, "high_risk_users": 0}])
    assert res["evaluated_audits"] == 1
    assert res["low_risk_share_pct"] == 0.0
