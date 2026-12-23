"""Unit tests for analyzer/inactive_detector.py."""

from datetime import date

from analyzer.inactive_detector import detect_inactive_accounts
from analyzer.permission_analyzer import analyze_permissions
from analyzer.role_analyzer import analyze_roles
from analyzer.user_analyzer import analyze_users
from config import get_default_policy


def test_detects_inactive_and_dormant_users_with_roles():
    policy = get_default_policy()
    users_stage = analyze_users(
        [
            {"user_id": "U103", "name": "Kiran", "department": "IT", "status": "Inactive", "last_login": "2026-07-14"},
            {"user_id": "U115", "name": "Nikhil", "department": "Engineering", "status": "Active", "last_login": "2026-03-01"},
            {"user_id": "U200", "name": "CleanInactive", "department": "Sales", "status": "Inactive", "last_login": "2026-01-01"},
        ],
        policy,
        reference_date=date(2026, 12, 20),
    )
    roles_stage = analyze_roles(
        [
            {"role_id": "R03", "role_name": "Manager", "permissions": ["Read", "Write"]},
            {"role_id": "R06", "role_name": "Production Deployer", "permissions": ["Read", "Deploy Production"]},
        ],
        [
            {"user_id": "U103", "role_id": "R03"},
            {"user_id": "U115", "role_id": "R06"},
        ],
        users_stage["users_by_id"],
        policy,
    )
    analyze_permissions(users_stage["users_by_id"], roles_stage["roles_by_id"], {}, policy)

    findings = detect_inactive_accounts(users_stage["users_by_id"], policy)
    flagged_ids = {f["user_id"] for f in findings}
    assert flagged_ids == {"U103", "U115"}
    # U200 has no roles so should not be flagged
    assert "U200" not in flagged_ids


def test_recent_login_within_threshold_is_clean():
    policy = get_default_policy()
    policy["inactivity_days_threshold"] = 30
    users_stage = analyze_users(
        [{"user_id": "U301", "name": "Lata", "department": "IT", "status": "Active", "last_login": "2026-12-10"}],
        policy,
        reference_date=date(2026, 12, 20),
    )
    roles_stage = analyze_roles(
        [{"role_id": "R01", "role_name": "Admin", "permissions": ["Manage Users"]}],
        [{"user_id": "U301", "role_id": "R01"}],
        users_stage["users_by_id"],
        policy,
    )
    analyze_permissions(users_stage["users_by_id"], roles_stage["roles_by_id"], {}, policy)
    assert detect_inactive_accounts(users_stage["users_by_id"], policy) == []


def test_suspended_account_with_role_flagged():
    policy = get_default_policy()
    users_stage = analyze_users(
        [{"user_id": "U302", "name": "Rohan", "department": "Sales", "status": "Suspended", "last_login": "2026-12-15"}],
        policy,
        reference_date=date(2026, 12, 20),
    )
    roles_stage = analyze_roles(
        [{"role_id": "R02", "role_name": "Employee", "permissions": ["Read"]}],
        [{"user_id": "U302", "role_id": "R02"}],
        users_stage["users_by_id"],
        policy,
    )
    analyze_permissions(users_stage["users_by_id"], roles_stage["roles_by_id"], {}, policy)
    assert len(detect_inactive_accounts(users_stage["users_by_id"], policy)) == 1


def test_roleless_inactive_user_clean():
    policy = get_default_policy()
    users_stage = analyze_users([{"user_id": "U400", "name": "ExStaff", "department": "HR", "status": "Offboarded", "last_login": "2025-01-01"}], policy)
    roles_stage = analyze_roles([{"role_id": "R1", "role_name": "Emp", "permissions": ["Read"]}], [], users_stage["users_by_id"], policy)
    analyze_permissions(users_stage["users_by_id"], roles_stage["roles_by_id"], {}, policy)
    assert detect_inactive_accounts(users_stage["users_by_id"], policy) == []
