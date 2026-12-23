"""Unit tests for analyzer/user_analyzer.py."""

from datetime import date

from analyzer.user_analyzer import analyze_users, parse_login_date
from config import get_default_policy


def test_parse_login_date_formats():
    assert parse_login_date("2026-12-18") == date(2026, 12, 18)
    assert parse_login_date("2026/07/14") == date(2026, 7, 14)
    assert parse_login_date("") is None
    assert parse_login_date("not-a-date") is None


def test_analyze_users_status_and_dormancy():
    policy = get_default_policy()
    policy["inactivity_days_threshold"] = 90
    records = [
        {
            "user_id": "U101",
            "name": "Ravi",
            "email": "ravi@local",
            "department": "HR",
            "job_title": "Coordinator",
            "status": "Active",
            "last_login": "2026-12-15",
        },
        {
            "user_id": "U103",
            "name": "Kiran",
            "email": "kiran@local",
            "department": "IT",
            "job_title": "Spec",
            "status": "Inactive",
            "last_login": "2026-06-01",
        },
        {
            "user_id": "U115",
            "name": "Nikhil",
            "email": "nikhil@local",
            "department": "Engineering",
            "job_title": "DevOps",
            "status": "Active",
            "last_login": "2026-04-01",
        },
    ]

    result = analyze_users(records, policy, reference_date=date(2026, 12, 20))
    assert result["total_users"] == 3
    assert result["active_users"] == 2
    assert result["inactive_users"] == 1
    assert result["dormant_users"] == 1
    assert result["users_by_id"]["U103"]["is_inactive"] is True
    assert result["users_by_id"]["U115"]["is_dormant"] is True
    assert result["users_by_id"]["U101"]["is_dormant"] is False


def test_terminated_and_disabled_marked_inactive():
    policy = get_default_policy()
    out = analyze_users(
        [
            {"user_id": "U9", "name": "A", "department": "HR", "status": " disabled ", "last_login": ""},
            {"user_id": "U10", "name": "B", "department": "IT", "status": "Terminated", "last_login": "2026-11-01"},
        ],
        policy,
        reference_date=date(2026, 12, 20),
    )
    assert out["inactive_users"] == 2


def test_parse_iso_datetime_prefix():
    assert parse_login_date("2026-12-18T10:30:00Z") == date(2026, 12, 18)
