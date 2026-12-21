"""User account metadata and activity status analyzer."""

from __future__ import annotations

from datetime import date, datetime
from typing import Any


_DATE_FORMATS = (
    "%Y-%m-%d",
    "%Y/%m/%d",
    "%d-%m-%Y",
    "%m/%d/%Y",
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%dT%H:%M:%S",
)


def parse_login_date(raw_value: str) -> date | None:
    """Parse common date strings into a date object, returning None if blank/invalid."""
    text = (raw_value or "").strip()
    if not text:
        return None
    for fmt in _DATE_FORMATS:
        try:
            return datetime.strptime(text[:19], fmt).date()
        except ValueError:
            continue
    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00")).date()
    except ValueError:
        return None


def analyze_users(
    users_records: list[dict[str, str]],
    policy: dict[str, Any],
    reference_date: date | None = None,
) -> dict[str, Any]:
    """Normalize user records, classify account activity, and summarize demographics."""
    ref_day = reference_date or date.today()
    inactive_statuses = {
        s.strip().lower() for s in policy.get("inactive_statuses", []) if s.strip()
    }
    inactivity_threshold = int(policy.get("inactivity_days_threshold", 90))

    users_by_id: dict[str, dict[str, Any]] = {}
    department_counts: dict[str, int] = {}
    active_count = 0
    inactive_count = 0
    dormant_count = 0

    for raw in users_records:
        uid = raw["user_id"].strip()
        if not uid or uid in users_by_id:
            continue

        status_raw = (raw.get("status") or "Active").strip()
        status_lower = status_raw.lower()
        is_inactive = status_lower in inactive_statuses

        last_login_str = (raw.get("last_login") or "").strip()
        parsed_login = parse_login_date(last_login_str)
        days_since_login: int | None = None
        is_dormant = False
        if parsed_login is not None:
            days_since_login = max(0, (ref_day - parsed_login).days)
            if not is_inactive and days_since_login > inactivity_threshold:
                is_dormant = True

        if is_inactive:
            inactive_count += 1
        else:
            active_count += 1
        if is_dormant:
            dormant_count += 1

        dept = (raw.get("department") or "Unassigned").strip()
        department_counts[dept] = department_counts.get(dept, 0) + 1

        users_by_id[uid] = {
            "user_id": uid,
            "name": (raw.get("name") or uid).strip(),
            "email": (raw.get("email") or "").strip(),
            "department": dept,
            "job_title": (raw.get("job_title") or "").strip(),
            "status": status_raw,
            "is_inactive": is_inactive,
            "last_login": last_login_str,
            "days_since_login": days_since_login,
            "is_dormant": is_dormant,
            "assigned_role_ids": [],
            "assigned_roles": [],
            "raw_role_assignments": [],
            "effective_permissions": [],
            "permission_sources": {},
            "least_privilege_gap": [],
            "findings": [],
            "score_breakdown": [],
            "risk_score": 0.0,
            "risk_level": "Low",
            "is_inactive_risk": False,
            "is_excessive_risk": False,
            "has_duplicate_roles": False,
            "has_conflicts": False,
            "is_dept_outlier": False,
        }

    return {
        "users_by_id": users_by_id,
        "total_users": len(users_by_id),
        "active_users": active_count,
        "inactive_users": inactive_count,
        "dormant_users": dormant_count,
        "department_counts": department_counts,
    }
