"""Integration tests for AccessAudit read-only JSON REST API endpoints."""


def test_empty_and_sample_populated_api_endpoints(app_factory):
    client = app_factory("api").test_client()
    for route in ("/api/health", "/api/audits", "/api/policy", "/api/diagnostics"):
        resp = client.get(route)
        assert resp.status_code == 200
        assert resp.get_json()["ok"] is True

    client.post("/audit/run-sample", follow_redirects=True)
    audits = client.get("/api/audits").get_json()["audits"]
    assert len(audits) == 1
    aid = audits[0]["id"]
    for sub in ("", "/findings", "/users", "/departments"):
        sub_resp = client.get(f"/api/audits/{aid}{sub}")
        assert sub_resp.status_code == 200
        assert sub_resp.get_json()["ok"] is True


def test_missing_audit_returns_404_json(app_factory):
    client = app_factory("api404").test_client()
    for route in ("/api/audits/999", "/api/audits/999/findings", "/api/audits/999/users", "/api/audits/999/departments"):
        resp = client.get(route)
        assert resp.status_code == 404
        assert resp.get_json()["ok"] is False
