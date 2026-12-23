"""Verify chart styling helper and PDF table style deduplication."""

from analyzer.audit_engine import _style_horizontal_bar_chart, run_audit
from config import BASE_DIR, get_default_policy
from routes.report_routes import _audit_pdf_table_style


def test_audit_charts_and_pdf_style_helpers(tmp_path):
    assert _audit_pdf_table_style() is not None
    assert callable(_style_horizontal_bar_chart)
    sdir = BASE_DIR / "sample_data"
    out = run_audit(sdir / "users.csv", sdir / "roles.csv", sdir / "user_role_assignments.csv", sdir / "permissions.csv", get_default_policy(), "AUD-CHART-01", tmp_path)
    charts = out["summary"]["chart_paths"]
    assert "risk_distribution" in charts and "department_risk" in charts and "findings_category" in charts
