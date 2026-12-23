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


def test_safe_resolve_under_blocks_traversal(tmp_path):
    from utils.security import safe_resolve_under

    f = tmp_path / "audit.pdf"
    f.write_bytes(b"%PDF-1.4")
    assert safe_resolve_under(tmp_path, "audit.pdf") == f.resolve()
    assert safe_resolve_under(tmp_path, "../missing.pdf") is None


def test_saved_charts_start_with_png_signature(tmp_path):
    from pathlib import Path

    sdir = BASE_DIR / "sample_data"
    result = run_audit(sdir / "users.csv", sdir / "roles.csv", sdir / "user_role_assignments.csv", audit_code="PNG-01", charts_output_dir=tmp_path)
    for chart_file in result["summary"]["chart_paths"].values():
        assert Path(chart_file).read_bytes().startswith(b"\x89PNG")


def test_generate_audit_charts_empty_depts(tmp_path):
    from analyzer.audit_engine import generate_audit_charts

    paths = generate_audit_charts(
        audit_code="EMPTY-01",
        risk_distribution={"Critical": 0, "High": 1, "Medium": 0, "Low": 0},
        department_summaries=[],
        category_counts={"sod_conflict": 1},
        output_dir=tmp_path,
    )
    assert "risk_distribution" in paths
    assert "department_risk" not in paths
