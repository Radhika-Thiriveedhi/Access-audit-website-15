"""Rendered HTML sanity checks across populated AccessAudit pages."""


def test_populated_pages_render_macro_forms_and_filters(app_factory):
    client = app_factory("tpl").test_client()
    client.post("/audit/run-sample")
    for route in ("/", "/dashboard", "/audit/results", "/users", "/permissions", "/reports", "/history"):
        resp = client.get(route)
        assert resp.status_code == 200


def test_pdf_export_macro_renders_buttons(app_factory):
    client = app_factory("tplpdf").test_client()
    client.post("/audit/run-sample")
    for route in ("/dashboard", "/audit/results"):
        assert b"Download PDF Report" in client.get(route).data


def test_multiple_audits_selector_renders(app_factory):
    client = app_factory("multi").test_client()
    client.post("/audit/run-sample", data={"audit_title": "Alpha"})
    client.post("/audit/run-sample", data={"audit_title": "Beta"})
    html = client.get("/dashboard").data
    assert b"Beta" in html
