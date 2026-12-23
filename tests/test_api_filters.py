"""Parametrized REST API query filter verification tests."""


def test_findings_and_users_api_filters(app_factory):
    client = app_factory("apiflt").test_client()
    client.post("/audit/run-sample")
    aid = client.get("/api/audits").get_json()["audits"][0]["id"]
    crit = client.get(f"/api/audits/{aid}/findings?severity=Critical").get_json()
    assert crit["ok"] is True
    assert all(f["severity"] == "Critical" for f in crit["findings"])
    it_users = client.get(f"/api/audits/{aid}/users?department=IT").get_json()
    assert it_users["ok"] is True
    assert all(u["department"] == "IT" for u in it_users["users"])


def test_users_api_risk_tier_filter(app_factory):
    client = app_factory("usrrisk").test_client()
    client.post("/audit/run-sample")
    aid = client.get("/api/audits").get_json()["audits"][0]["id"]
    res = client.get(f"/api/audits/{aid}/users?risk_level=Critical").get_json()
    assert res["ok"] is True
    assert all(u["risk_level"] == "Critical" for u in res["users"])
