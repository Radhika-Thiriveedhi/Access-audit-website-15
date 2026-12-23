"""End-to-end report generation tests for PDF and evidence CSV downloads."""

from analyzer.csv_export_verifier import inspect_exported_csv_safety


def test_generate_pdf_and_evidence_csv_reports(app_factory):
    client = app_factory("repexp").test_client()
    client.post("/audit/run-sample", follow_redirects=True)
    aid = client.get("/api/audits").get_json()["audits"][0]["id"]
    for rtype in ("pdf", "evidence_csv"):
        resp = client.post("/reports/generate", data={"audit_id": aid, "report_type": rtype}, follow_redirects=True)
        assert resp.status_code == 200
