"""Unit tests for risk scoring, prioritization, and bounded 0-100 calculation."""

from analyzer.audit_engine import run_audit
from config import BASE_DIR, get_default_policy


def test_sample_dataset_risk_scoring_and_prioritization(tmp_path):
    sample = BASE_DIR / "sample_data"
    result = run_audit(
        users_path=sample / "users.csv",
        roles_path=sample / "roles.csv",
        assignments_path=sample / "user_role_assignments.csv",
        permissions_path=sample / "permissions.csv",
        policy=get_default_policy(),
        audit_code="AUD-TEST-001",
        charts_output_dir=tmp_path,
    )

    users = {u["user_id"]: u for u in result["users"]}
    assert users["U101"]["risk_level"] in ("High", "Critical")
    assert users["U101"]["is_excessive_risk"] is True
    assert users["U102"]["risk_score"] == 0.0
    assert users["U102"]["risk_level"] == "Low"
    assert users["U103"]["is_inactive_risk"] is True
    assert users["U105"]["has_conflicts"] is True
    assert users["U104"]["has_duplicate_roles"] is True

    for u in result["users"]:
        assert 0.0 <= u["risk_score"] <= 100.0

    priorities = [f["priority_score"] for f in result["findings"]]
    assert priorities == sorted(priorities, reverse=True)
    assert (tmp_path / "AUD-TEST-001_risk_distribution.png").exists()


def test_classify_risk_level_boundaries():
    from analyzer.risk_scorer import classify_risk_level

    th = {"Critical": 75, "High": 50, "Medium": 25, "Low": 0}
    assert classify_risk_level(75, th) == "Critical"
    assert classify_risk_level(74.9, th) == "High"
    assert classify_risk_level(50, th) == "High"
    assert classify_risk_level(25, th) == "Medium"
    assert classify_risk_level(24, th) == "Low"


def test_risk_score_zero_clean_user():
    from analyzer.risk_scorer import classify_risk_level

    assert classify_risk_level(0.0, {"Critical": 75, "High": 50, "Medium": 25}) == "Low"


def test_custom_weight_scales_score(tmp_path):
    sample = BASE_DIR / "sample_data"
    low_pol = get_default_policy()
    low_pol["risk_weights"]["excessive_admin_role"] = 10
    high_pol = get_default_policy()
    high_pol["risk_weights"]["excessive_admin_role"] = 60
    r_low = run_audit(sample / "users.csv", sample / "roles.csv", sample / "user_role_assignments.csv", policy=low_pol, audit_code="W-LOW", charts_output_dir=tmp_path)
    r_high = run_audit(sample / "users.csv", sample / "roles.csv", sample / "user_role_assignments.csv", policy=high_pol, audit_code="W-HIGH", charts_output_dir=tmp_path)
    u_low = {u["user_id"]: u["risk_score"] for u in r_low["users"]}
    u_high = {u["user_id"]: u["risk_score"] for u in r_high["users"]}
    assert u_high["U101"] >= u_low["U101"]


def test_score_breakdown_present_for_flagged_users(tmp_path):
    sample = BASE_DIR / "sample_data"
    res = run_audit(sample / "users.csv", sample / "roles.csv", sample / "user_role_assignments.csv", audit_code="BRK-01", charts_output_dir=tmp_path)
    u101 = [u for u in res["users"] if u["user_id"] == "U101"][0]
    assert len(u101["score_breakdown"]) >= 1
