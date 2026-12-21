"""CSV file saving and sample dataset resolution helpers."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from werkzeug.datastructures import FileStorage
from werkzeug.utils import secure_filename


def ensure_directory(path: str | Path) -> Path:
    """Create directory if missing and return resolved Path."""
    target = Path(path)
    target.mkdir(parents=True, exist_ok=True)
    return target


def get_sample_dataset_paths(sample_dir: str | Path) -> dict[str, Path]:
    """Return paths to the bundled sample CSV datasets."""
    base = Path(sample_dir)
    return {
        "users": base / "users.csv",
        "roles": base / "roles.csv",
        "permissions": base / "permissions.csv",
        "assignments": base / "user_role_assignments.csv",
    }


def save_uploaded_dataset(
    files: dict[str, FileStorage | None],
    upload_root: str | Path,
    audit_code: str,
) -> dict[str, str]:
    """Persist uploaded CSV files into an isolated timestamped subfolder."""
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
    batch_dir = ensure_directory(Path(upload_root) / f"{audit_code}_{stamp}")
    saved: dict[str, str] = {}

    for key, storage in files.items():
        if storage and storage.filename:
            safe_name = secure_filename(storage.filename) or f"{key}.csv"
            dest = batch_dir / f"{key}_{safe_name}"
            storage.stream.seek(0)
            storage.save(str(dest))
            saved[key] = str(dest)

    return saved


def build_csv_template(dataset_type: str) -> tuple[str, str]:
    """Return (filename, csv_content) for downloadable starter CSV templates."""
    templates: dict[str, tuple[str, str]] = {
        "users": (
            "users_template.csv",
            "User ID,Name,Email,Department,Job Title,Status,Last Login\n"
            "U101,Ravi,ravi@company.local,HR,HR Coordinator,Active,2026-12-18\n"
            "U102,Priya,priya@company.local,Finance,Accountant,Active,2026-12-19\n"
            "U103,Kiran,kiran@company.local,IT,Systems Specialist,Inactive,2026-07-14\n",
        ),
        "roles": (
            "roles_template.csv",
            "Role ID,Role Name,Description,Privilege Level,Permissions\n"
            'R01,Admin,Full administrative rights,Critical,"Read, Write, Delete, Manage Users"\n'
            'R02,Employee,Standard baseline access,Low,"Read"\n'
            'R03,Manager,Department manager access,Medium,"Read, Write"\n',
        ),
        "permissions": (
            "permissions_template.csv",
            "Permission,Category,Sensitivity,Description\n"
            "Read,Core Access,Low,View records\n"
            "Write,Data Modification,Medium,Edit records\n"
            "Delete,Destructive,Critical,Delete records permanently\n"
            "Manage Users,Identity Admin,Critical,Create or update accounts\n",
        ),
        "assignments": (
            "user_role_assignments_template.csv",
            "User ID,Role ID,Assigned Date,Assigned By\n"
            "U101,R01,2026-03-11,IT-Helpdesk\n"
            "U102,R02,2026-01-15,Auto-Provision\n"
            "U103,R03,2025-11-04,IT-Helpdesk\n",
        ),
    }
    return templates.get(dataset_type, templates["users"])
