"""CSV upload validation and schema verification."""

from __future__ import annotations

import io
import re
from typing import Any

import pandas as pd
from werkzeug.datastructures import FileStorage


_REQUIRED_COLUMNS: dict[str, set[str]] = {
    "users": {"user_id", "name", "department", "status"},
    "roles": {"role_id", "role_name", "permissions"},
    "assignments": {"user_id", "role_id"},
}

_HEADER_ALIASES: dict[str, set[str]] = {
    "user_id": {"user_id", "userid", "id", "employee_id"},
    "name": {"name", "full_name", "user_name", "username"},
    "department": {"department", "dept", "team"},
    "status": {"status", "account_status", "state"},
    "role_id": {"role_id", "roleid", "id"},
    "role_name": {"role_name", "rolename", "name"},
    "permissions": {"permissions", "permission", "perms"},
    "permission": {"permission", "permission_name", "name"},
}


def _norm_header(header: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", str(header).strip().lower()).strip("_")


def is_allowed_csv(filename: str) -> bool:
    """Check whether filename ends with .csv."""
    return "." in filename and filename.rsplit(".", 1)[1].lower() == "csv"


def validate_single_csv(
    storage: FileStorage | None,
    dataset_type: str,
    required: bool = True,
) -> list[str]:
    """Validate an uploaded CSV file's extension, readability, row count, and headers."""
    errors: list[str] = []
    if storage is None or not storage.filename:
        if required:
            errors.append(f"Missing required {dataset_type} CSV file.")
        return errors

    if not is_allowed_csv(storage.filename):
        errors.append(f"{dataset_type} file '{storage.filename}' must be a .csv file.")
        return errors

    try:
        storage.stream.seek(0)
        raw_bytes = storage.stream.read()
        storage.stream.seek(0)
        if not raw_bytes.strip():
            errors.append(f"{dataset_type} CSV file '{storage.filename}' is empty.")
            return errors
        text = raw_bytes.decode("utf-8-sig")
        df = pd.read_csv(io.StringIO(text), dtype=str, keep_default_na=False)
    except Exception as exc:  # noqa: BLE001
        errors.append(f"Unable to parse {dataset_type} CSV '{storage.filename}': {exc}")
        return errors

    if df.empty:
        errors.append(f"{dataset_type} CSV '{storage.filename}' contains headers but no rows.")
        return errors

    normalized_headers = {_norm_header(c) for c in df.columns}

    if dataset_type == "permissions":
        if not (normalized_headers & _HEADER_ALIASES["permission"]):
            errors.append(
                f"permissions CSV '{storage.filename}' must include a 'Permission' column."
            )
        return errors

    for req_col in sorted(_REQUIRED_COLUMNS[dataset_type]):
        aliases = _HEADER_ALIASES.get(req_col, {req_col})
        if not (normalized_headers & aliases):
            pretty = req_col.replace("_", " ").title()
            errors.append(
                f"{dataset_type} CSV '{storage.filename}' is missing required column '{pretty}'."
            )

    return errors


def validate_uploaded_csv_set(files: dict[str, FileStorage | None]) -> list[str]:
    """Validate the complete uploaded CSV set (users, roles, assignments, optional permissions)."""
    errors: list[str] = []
    errors.extend(validate_single_csv(files.get("users"), "users", required=True))
    errors.extend(validate_single_csv(files.get("roles"), "roles", required=True))
    errors.extend(validate_single_csv(files.get("assignments"), "assignments", required=True))
    if files.get("permissions") and files["permissions"].filename:
        errors.extend(validate_single_csv(files.get("permissions"), "permissions", required=False))
    return errors
