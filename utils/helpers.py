"""Formatting and Jinja display helpers for AccessAudit."""

from __future__ import annotations

from datetime import datetime


def format_bytes(size_bytes: int | float | None) -> str:
    """Format byte size into human-readable string."""
    size = float(size_bytes or 0)
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024 or unit == "GB":
            return f"{int(size)} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} GB"


def format_timestamp(iso_str: str | None) -> str:
    """Convert ISO-8601 timestamp string into clean human display format."""
    if not iso_str:
        return "—"
    try:
        dt = datetime.fromisoformat(str(iso_str).replace("Z", "+00:00"))
        return dt.strftime("%d %b %Y, %H:%M UTC")
    except ValueError:
        return str(iso_str)


def risk_badge_class(level: str | None) -> str:
    """Return custom non-blue badge CSS class for a severity or risk level."""
    mapping = {
        "Critical": "badge-risk-critical",
        "High": "badge-risk-high",
        "Medium": "badge-risk-medium",
        "Low": "badge-risk-low",
    }
    return mapping.get(str(level or "Low"), "badge-risk-low")


def review_badge_class(status: str | None) -> str:
    """Return CSS class for finding reviewer workflow status."""
    mapping = {
        "Pending Review": "badge-review-pending",
        "Revoke Recommended": "badge-review-revoke",
        "Confirmed Exception": "badge-review-exception",
        "Mitigated": "badge-review-mitigated",
    }
    return mapping.get(str(status or "Pending Review"), "badge-review-pending")


def category_label(category: str | None) -> str:
    """Convert internal finding category slug to readable label."""
    mapping = {
        "excessive_access": "Excessive Access",
        "inactive_account": "Inactive Account",
        "duplicate_role": "Duplicate / Redundant Role",
        "sod_conflict": "SoD Conflict",
        "department_outlier": "Department Outlier",
        "least_privilege_bloat": "Least-Privilege Drift",
    }
    return mapping.get(str(category or ""), str(category or "").replace("_", " ").title())
