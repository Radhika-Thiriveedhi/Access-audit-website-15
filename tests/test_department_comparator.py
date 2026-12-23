"""Unit tests for department peer benchmarking and outlier detection."""

from analyzer.audit_engine import run_audit
from config import BASE_DIR, get_default_policy


def test_department_summaries_capture_all_sample_departments(tmp_path):
    sample = BASE_DIR / "sample_data"
    res = run_audit(
        users_path=sample / "users.csv",
        roles_path=sample / "roles.csv",
        assignments_path=sample / "user_role_assignments.csv",
        permissions_path=sample / "permissions.csv",
        policy=get_default_policy(),
        audit_code="AUD-DEPT-01",
        charts_output_dir=tmp_path,
    )
    depts = {d["department"]: d for d in res["summary"]["departments"]}
    assert "IT" in depts and "Finance" in depts
    assert all(d["user_count"] >= 1 for d in depts.values())


def test_summary_counters_consistent(tmp_path):
    sample = BASE_DIR / "sample_data"
    res = run_audit(
        users_path=sample / "users.csv",
        roles_path=sample / "roles.csv",
        assignments_path=sample / "user_role_assignments.csv",
        policy=get_default_policy(),
        audit_code="AUD-DEPT-02",
        charts_output_dir=tmp_path,
    )
    s = res["summary"]
    assert s["total_users"] == s["active_users"] + s["inactive_users"]
    assert 0.0 <= s["overall_risk_score"] <= 100.0


def test_least_privilege_gap_in_non_it(tmp_path):
    sample = BASE_DIR / "sample_data"
    res = run_audit(sample / "users.csv", sample / "roles.csv", sample / "user_role_assignments.csv", audit_code="LP-01", charts_output_dir=tmp_path)
    hr = [u for u in res["users"] if u["user_id"] == "U101"][0]
    assert len(hr["least_privilege_gap"]) >= 1
