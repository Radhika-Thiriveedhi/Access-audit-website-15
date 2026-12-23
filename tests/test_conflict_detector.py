"""Unit tests for Segregation of Duties (SoD) conflict detection."""

from analyzer.conflict_detector import detect_sod_conflicts
from analyzer.permission_analyzer import analyze_permissions
from analyzer.role_analyzer import analyze_roles
from analyzer.user_analyzer import analyze_users
from config import get_default_policy


def test_detects_cross_role_sod_conflict():
    policy = get_default_policy()
    users_stage = analyze_users(
        [
            {"user_id": "U105", "name": "Arjun", "department": "Finance", "status": "Active"},
            {"user_id": "U102", "name": "Priya", "department": "Finance", "status": "Active"},
        ],
        policy,
    )
    roles_stage = analyze_roles(
        [
            {"role_id": "R04", "role_name": "Vendor Manager", "permissions": ["Read", "Create Vendor"]},
            {"role_id": "R05", "role_name": "Payment Approver", "permissions": ["Read", "Approve Payments"]},
            {"role_id": "R02", "role_name": "Employee", "permissions": ["Read"]},
        ],
        [
            {"user_id": "U105", "role_id": "R04"},
            {"user_id": "U105", "role_id": "R05"},
            {"user_id": "U102", "role_id": "R02"},
        ],
        users_stage["users_by_id"],
        policy,
    )
    analyze_permissions(users_stage["users_by_id"], roles_stage["roles_by_id"], {}, policy)

    conflicts = detect_sod_conflicts(users_stage["users_by_id"], policy)
    assert len(conflicts) == 1
    c = conflicts[0]
    assert c["user_id"] == "U105"
    assert c["severity"] == "Critical"
    assert set(c["evidence"]["conflicting_permissions"]) == {"Create Vendor", "Approve Payments"}
    assert "Vendor Manager" in c["evidence"]["role_sources"]["Create Vendor"]
    assert "Payment Approver" in c["evidence"]["role_sources"]["Approve Payments"]


def test_no_conflict_when_incompatible_perms_absent():
    policy = get_default_policy()
    users_stage = analyze_users([{"user_id": "U201", "name": "Dev", "department": "IT", "status": "Active"}], policy)
    roles_stage = analyze_roles(
        [{"role_id": "R10", "role_name": "Viewer", "permissions": ["Read", "View Logs"]}],
        [{"user_id": "U201", "role_id": "R10"}],
        users_stage["users_by_id"],
        policy,
    )
    analyze_permissions(users_stage["users_by_id"], roles_stage["roles_by_id"], {}, policy)
    assert detect_sod_conflicts(users_stage["users_by_id"], policy) == []


def test_detects_deploy_and_approve_change_conflict():
    policy = get_default_policy()
    users_stage = analyze_users([{"user_id": "U202", "name": "Meera", "department": "Engineering", "status": "Active"}], policy)
    roles_stage = analyze_roles(
        [
            {"role_id": "R11", "role_name": "Deployer", "permissions": ["Deploy Production"]},
            {"role_id": "R12", "role_name": "CAB Approver", "permissions": ["Approve Change"]},
        ],
        [{"user_id": "U202", "role_id": "R11"}, {"user_id": "U202", "role_id": "R12"}],
        users_stage["users_by_id"],
        policy,
    )
    analyze_permissions(users_stage["users_by_id"], roles_stage["roles_by_id"], {}, policy)
    assert len(detect_sod_conflicts(users_stage["users_by_id"], policy)) == 1
