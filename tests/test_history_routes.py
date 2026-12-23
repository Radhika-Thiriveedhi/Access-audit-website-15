"""Integration tests for audit history listing, comparison, and deletion."""


def test_history_compare_two_audits_and_delete(app_factory):
    client = app_factory("hist").test_client()
    client.post("/audit/run-sample", data={"audit_title": "Run One"})
    client.post("/audit/run-sample", data={"audit_title": "Run Two"})
    audits = client.get("/api/audits").get_json()["audits"]
    assert len(audits) == 2
    resp = client.get(f"/history?compare_a={audits[0]['id']}&compare_b={audits[1]['id']}")
    assert resp.status_code == 200


def test_delete_audit_removes_record(app_factory):
    client = app_factory("histdel").test_client()
    client.post("/audit/run-sample")
    aid = client.get("/api/audits").get_json()["audits"][0]["id"]
    resp = client.post(f"/history/{aid}/delete", follow_redirects=True)
    assert resp.status_code == 200
    assert client.get("/api/audits").get_json()["count"] == 0
