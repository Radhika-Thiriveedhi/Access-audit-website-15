"""Unit tests for policy-driven excessive access detection."""

from analyzer.excessive_access_detector import detect_excessive_access
from analyzer.permission_analyzer import analyze_permissions
from analyzer.role_analyzer import analyze_roles
from analyzer.user_analyzer import analyze_users
from config import get_default_policy


def test_excessive_access_follows_company_policy():
    policy = get_default_policy()
    users_stage = analyze_users(
        [
            {"user_id": "U101", "name": "Ravi", "department": "HR", "status": "Active"},
            {"user_id": "U106", "name": "Neha", "department": "IT", "status": "Active"},
        ],
        policy,
    )
    roles_stage = analyze_roles(
        [{"role_id": "R01", "role_name": "Admin", "permissions": ["Read", "Write", "Delete", "Manage Users"]}],
        [
            {"user_id": "U101", "role_id": "R01"},
            {"user_id": "U106", "role_id": "R01"},
        ],
        users_stage["users_by_id"],
        policy,
    )
    analyze_permissions(users_stage["users_by_id"], roles_stage["roles_by_id"], {}, policy)

    # Under default policy, HR cannot hold Admin while IT is allowed
    findings = detect_excessive_access(users_stage["users_by_id"], policy)
    assert any(f["user_id"] == "U101" and f["severity"] == "Critical" for f in findings)
    assert not any(f["user_id"] == "U106" for f in findings)

    # If company policy explicitly permits HR Admin, U101 is no longer flagged for admin role
    policy["department_policies"]["HR"]["allow_admin"] = True
    policy["department_policies"]["HR"]["restricted_permissions"] = []
    policy["department_policies"]["HR"]["expected_permissions"] = ["Read", "Write", "Delete", "Manage Users"]
    users_stage_2 = analyze_users(
        [{"user_id": "U101", "name": "Ravi", "department": "HR", "status": "Active"}],
        policy,
    )
    roles_stage_2 = analyze_roles(
        [{"role_id": "R01", "role_name": "Admin", "permissions": ["Read", "Write", "Delete", "Manage Users"]}],
        [{"user_id": "U101", "role_id": "R01"}],
        users_stage_2["users_by_id"],
        policy,
    )
    analyze_permissions(users_stage_2["users_by_id"], roles_stage_2["roles_by_id"], {}, policy)
    assert detect_excessive_access(users_stage_2["users_by_id"], policy) == []


def test_restricted_permission_in_finance_flagged():
    policy = get_default_policy()
    users_stage = analyze_users([{"user_id": "U77", "name": "Devika", "department": "Finance", "status": "Active"}], policy)
    roles_stage = analyze_roles(
        [{"role_id": "R77", "role_name": "Ops Analyst", "permissions": ["Read", "Deploy Production"]}],
        [{"user_id": "U77", "role_id": "R77"}],
        users_stage["users_by_id"],
        policy,
    )
    analyze_permissions(users_stage["users_by_id"], roles_stage["roles_by_id"], {}, policy)
    assert len(detect_excessive_access(users_stage["users_by_id"], policy)) >= 1
