"""Unit tests for analyzer/permission_analyzer.py and duplicate_role_detector.py."""

from analyzer.duplicate_role_detector import detect_duplicate_roles
from analyzer.permission_analyzer import analyze_permissions
from analyzer.role_analyzer import analyze_roles
from analyzer.user_analyzer import analyze_users
from config import get_default_policy


def test_permission_expansion_and_least_privilege_gap():
    policy = get_default_policy()
    users_stage = analyze_users(
        [
            {
                "user_id": "U101",
                "name": "Ravi",
                "department": "HR",
                "status": "Active",
                "last_login": "2026-12-18",
            },
            {
                "user_id": "U102",
                "name": "Priya",
                "department": "Finance",
                "status": "Active",
                "last_login": "2026-12-18",
            },
        ],
        policy,
    )
    roles_stage = analyze_roles(
        [
            {"role_id": "R01", "role_name": "Admin", "permissions": ["Read", "Write", "Delete", "Manage Users"]},
            {"role_id": "R02", "role_name": "Employee", "permissions": ["Read"]},
        ],
        [
            {"user_id": "U101", "role_id": "R01"},
            {"user_id": "U102", "role_id": "R02"},
        ],
        users_stage["users_by_id"],
        policy,
    )
    perm_stage = analyze_permissions(
        users_stage["users_by_id"],
        roles_stage["roles_by_id"],
        {},
        policy,
    )

    u101 = users_stage["users_by_id"]["U101"]
    u102 = users_stage["users_by_id"]["U102"]
    assert set(u101["effective_permissions"]) == {"Delete", "Manage Users", "Read", "Write"}
    assert "Manage Users" in u101["least_privilege_gap"]
    assert u102["least_privilege_gap"] == []
    assert perm_stage["total_permissions"] == 4


def test_duplicate_and_redundant_role_detection():
    policy = get_default_policy()
    users_stage = analyze_users(
        [
            {"user_id": "U104", "name": "Meera", "department": "Operations", "status": "Active"},
            {"user_id": "U106", "name": "Neha", "department": "IT", "status": "Active"},
        ],
        policy,
    )
    analyze_roles(
        [
            {"role_id": "R01", "role_name": "Admin", "permissions": ["Read", "Write", "Delete"]},
            {"role_id": "R02", "role_name": "Employee", "permissions": ["Read"]},
            {"role_id": "R03", "role_name": "Manager", "permissions": ["Read", "Write"]},
        ],
        [
            {"user_id": "U104", "role_id": "R03"},
            {"user_id": "U104", "role_id": "R03"},
            {"user_id": "U106", "role_id": "R01"},
            {"user_id": "U106", "role_id": "R02"},
        ],
        users_stage["users_by_id"],
        policy,
    )

    findings = detect_duplicate_roles(users_stage["users_by_id"])
    assert len(findings) == 2
    assert any(f["user_id"] == "U104" and f["evidence"]["duplicate_type"] == "exact_duplicate" for f in findings)
    assert any(f["user_id"] == "U106" and f["evidence"]["duplicate_type"] == "redundant_subset" for f in findings)


def test_exact_duplicate_role_detected():
    policy = get_default_policy()
    users_stage = analyze_users([{"user_id": "U88", "name": "Tanu", "department": "IT", "status": "Active"}], policy)
    roles_stage = analyze_roles(
        [{"role_id": "R02", "role_name": "Employee", "permissions": ["Read"]}],
        [{"user_id": "U88", "role_id": "R02"}, {"user_id": "U88", "role_id": "R02"}],
        users_stage["users_by_id"],
        policy,
    )
    analyze_permissions(users_stage["users_by_id"], roles_stage["roles_by_id"], {}, policy)
    dups = detect_duplicate_roles(users_stage["users_by_id"])
    assert len(dups) >= 1


def test_subset_role_flagged_as_redundant():
    policy = get_default_policy()
    users_stage = analyze_users([{"user_id": "U99", "name": "Priya", "department": "IT", "status": "Active"}], policy)
    roles_stage = analyze_roles(
        [
            {"role_id": "R20", "role_name": "FullIT", "permissions": ["Read", "Write", "View Logs"]},
            {"role_id": "R21", "role_name": "SubIT", "permissions": ["Read"]},
        ],
        [{"user_id": "U99", "role_id": "R20"}, {"user_id": "U99", "role_id": "R21"}],
        users_stage["users_by_id"],
        policy,
    )
    analyze_permissions(users_stage["users_by_id"], roles_stage["roles_by_id"], {}, policy)
    assert len(detect_duplicate_roles(users_stage["users_by_id"])) >= 1


def test_disjoint_roles_clean():
    policy = get_default_policy()
    users_stage = analyze_users([{"user_id": "U98", "name": "Kiran", "department": "IT", "status": "Active"}], policy)
    roles_stage = analyze_roles(
        [
            {"role_id": "R30", "role_name": "Reader", "permissions": ["Read"]},
            {"role_id": "R31", "role_name": "Logger", "permissions": ["View Logs"]},
        ],
        [{"user_id": "U98", "role_id": "R30"}, {"user_id": "U98", "role_id": "R31"}],
        users_stage["users_by_id"],
        policy,
    )
    analyze_permissions(users_stage["users_by_id"], roles_stage["roles_by_id"], {}, policy)
    assert detect_duplicate_roles(users_stage["users_by_id"]) == []


def test_effective_permissions_union_deduplicates():
    policy = get_default_policy()
    users_stage = analyze_users([{"user_id": "U55", "name": "Dev", "department": "IT", "status": "Active"}], policy)
    roles_stage = analyze_roles(
        [
            {"role_id": "R1", "role_name": "A", "permissions": ["Read", "Write"]},
            {"role_id": "R2", "role_name": "B", "permissions": ["Write", "View Logs"]},
        ],
        [{"user_id": "U55", "role_id": "R1"}, {"user_id": "U55", "role_id": "R2"}],
        users_stage["users_by_id"],
        policy,
    )
    analyze_permissions(users_stage["users_by_id"], roles_stage["roles_by_id"], {}, policy)
    assert set(users_stage["users_by_id"]["U55"]["effective_permissions"]) == {"Read", "Write", "View Logs"}
