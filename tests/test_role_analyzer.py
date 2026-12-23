"""Unit tests for analyzer/role_analyzer.py aggregation behavior."""

from analyzer.role_analyzer import analyze_roles
from analyzer.user_analyzer import analyze_users
from config import get_default_policy


def test_role_analyzer_maps_users_and_permissions():
    policy = get_default_policy()
    users_stage = analyze_users([{"user_id": "U1", "name": "Ava", "department": "IT", "status": "Active"}], policy)
    roles_stage = analyze_roles(
        [{"role_id": "R1", "role_name": "SecOps", "permissions": ["Read", "View Logs", "Audit Override"]}],
        [{"user_id": "U1", "role_id": "R1"}],
        users_stage["users_by_id"],
        policy,
    )
    assert roles_stage["total_roles"] == 1
    assert any(r["role_name"] == "SecOps" for r in users_stage["users_by_id"]["U1"]["assigned_roles"])


def test_ignores_missing_user_assignment():
    policy = get_default_policy()
    users_stage = analyze_users([{"user_id": "U1", "name": "Ava", "department": "IT", "status": "Active"}], policy)
    roles_stage = analyze_roles(
        [{"role_id": "R1", "role_name": "Reader", "permissions": ["Read"]}],
        [{"user_id": "UNKNOWN", "role_id": "R1"}],
        users_stage["users_by_id"],
        policy,
    )
    assert roles_stage["total_roles"] == 1
