"""End-to-end report generation tests for PDF and evidence CSV downloads."""

from analyzer.csv_export_verifier import inspect_exported_csv_safety


def test_generate_pdf_and_evidence_csv_reports(app_factory):
    client = app_factory("repexp").test_client()
    client.post("/audit/run-sample", follow_redirects=True)
    aid = client.get("/api/audits").get_json()["audits"][0]["id"]
    for rtype in ("pdf", "evidence_csv"):
        resp = client.post("/reports/generate", data={"audit_id": aid, "report_type": rtype}, follow_redirects=True)
        assert resp.status_code == 200


def test_csv_evidence_export_passes_formula_guard(app_factory):
    app = app_factory("csvsafe")
    client = app.test_client()
    client.post("/audit/run-sample", follow_redirects=True)
    aid = client.get("/api/audits").get_json()["audits"][0]["id"]
    client.post("/reports/generate", data={"audit_id": aid, "report_type": "evidence_csv"})
    csv_files = list(app.config["REPORTS_FOLDER"].glob("*.csv"))
    assert len(csv_files) == 1
    check = inspect_exported_csv_safety(csv_files[0].read_text(encoding="utf-8"))
    assert check["valid"] is True


def test_reports_hub_lists_generated_files(app_factory):
    client = app_factory("rephub").test_client()
    client.post("/audit/run-sample")
    aid = client.get("/api/audits").get_json()["audits"][0]["id"]
    client.post("/reports/generate", data={"audit_id": aid, "report_type": "pdf"})
    hub = client.get("/reports")
    assert hub.status_code == 200
    assert b".pdf" in hub.data
