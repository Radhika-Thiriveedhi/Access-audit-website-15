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


def test_graph_api_department_and_missing_dossier(app_factory):
    client = app_factory("graph").test_client()
    client.post("/audit/run-sample")
    aid = client.get("/api/audits").get_json()["audits"][0]["id"]
    g = client.get(f"/audit/api/graph/{aid}?department=Finance")
    assert g.status_code == 200
    assert isinstance(g.get_json().get("nodes"), list)
    assert client.get(f"/api/audit/{aid}/users/NO_SUCH_USER").status_code == 404


def test_findings_api_category_filter(app_factory):
    client = app_factory("findflt").test_client()
    client.post("/audit/run-sample")
    aid = client.get("/api/audits").get_json()["audits"][0]["id"]
    res = client.get(f"/api/audits/{aid}/findings?category=sod_conflict").get_json()
    assert res["ok"] is True
    assert all(f["category"] == "sod_conflict" for f in res["findings"])


def test_summarize_graph_topology_helper(app_factory):
    from analyzer.access_graph import summarize_graph_topology

    client = app_factory("gsum").test_client()
    client.post("/audit/run-sample")
    aid = client.get("/api/audits").get_json()["audits"][0]["id"]
    g = client.get(f"/audit/api/graph/{aid}").get_json()
    stats = summarize_graph_topology(g)
    assert stats["total_nodes"] > 0 and stats["user_nodes"] >= 1


def test_api_endpoints_carry_security_headers(app_factory):
    client = app_factory("apihdr").test_client()
    for ep in ("/api/health", "/api/policy", "/api/diagnostics"):
        resp = client.get(ep)
        assert resp.headers.get("X-Content-Type-Options") == "nosniff"
        assert resp.headers.get("Cross-Origin-Opener-Policy") == "same-origin"


def test_audit_detail_api_payload_keys(app_factory):
    client = app_factory("keys").test_client()
    client.post("/audit/run-sample")
    aid = client.get("/api/audits").get_json()["audits"][0]["id"]
    detail = client.get(f"/api/audits/{aid}").get_json()["audit"]
    for key in ("audit_code", "total_users", "high_risk_users", "overall_risk_score", "overall_risk_level"):
        assert key in detail


def test_departments_endpoint_returns_list(app_factory):
    client = app_factory("depts").test_client()
    client.post("/audit/run-sample")
    aid = client.get("/api/audits").get_json()["audits"][0]["id"]
    depts = client.get(f"/api/audits/{aid}/departments").get_json()["departments"]
    assert len(depts) >= 2


def test_sequential_audit_codes_are_unique(app_factory):
    client = app_factory("codes").test_client()
    for i in range(3):
        client.post("/audit/run-sample", data={"audit_title": f"Seq {i}"})
    codes = [a["audit_code"] for a in client.get("/api/audits").get_json()["audits"]]
    assert len(codes) == 3 and len(set(codes)) == 3
