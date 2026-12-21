"""CSV dataset reader and column normalizer for AccessAudit."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import pandas as pd


_COLUMN_ALIASES: dict[str, dict[str, str]] = {
    "users": {
        "user_id": "user_id",
        "userid": "user_id",
        "id": "user_id",
        "employee_id": "user_id",
        "name": "name",
        "full_name": "name",
        "user_name": "name",
        "username": "name",
        "email": "email",
        "mail": "email",
        "department": "department",
        "dept": "department",
        "team": "department",
        "job_title": "job_title",
        "title": "job_title",
        "role_title": "job_title",
        "status": "status",
        "account_status": "status",
        "state": "status",
        "last_login": "last_login",
        "last_seen": "last_login",
        "last_active": "last_login",
    },
    "roles": {
        "role_id": "role_id",
        "roleid": "role_id",
        "id": "role_id",
        "role_name": "role_name",
        "rolename": "role_name",
        "name": "role_name",
        "description": "description",
        "desc": "description",
        "privilege_level": "privilege_level",
        "tier": "privilege_level",
        "level": "privilege_level",
        "permissions": "permissions",
        "permission": "permissions",
        "perms": "permissions",
    },
    "assignments": {
        "user_id": "user_id",
        "userid": "user_id",
        "employee_id": "user_id",
        "role_id": "role_id",
        "roleid": "role_id",
        "assigned_date": "assigned_date",
        "date_assigned": "assigned_date",
        "created_at": "assigned_date",
        "assigned_by": "assigned_by",
        "granted_by": "assigned_by",
    },
    "permissions": {
        "permission": "permission",
        "permission_name": "permission",
        "name": "permission",
        "category": "category",
        "domain": "category",
        "sensitivity": "sensitivity",
        "risk_level": "sensitivity",
        "severity": "sensitivity",
        "description": "description",
        "desc": "description",
        "role_id": "role_id",
        "role_name": "role_name",
    },
}


def _normalize_col_name(col: str) -> str:
    cleaned = re.sub(r"[^a-z0-9]+", "_", str(col).strip().lower())
    return cleaned.strip("_")


def _read_normalized_df(path: str | Path, dataset_type: str) -> pd.DataFrame:
    df = pd.read_csv(path, dtype=str, keep_default_na=False)
    aliases = _COLUMN_ALIASES[dataset_type]
    rename_map: dict[str, str] = {}
    for col in df.columns:
        norm = _normalize_col_name(col)
        rename_map[col] = aliases.get(norm, norm)
    df = df.rename(columns=rename_map)
    for col in df.columns:
        df[col] = df[col].astype(str).str.strip()
    return df


def split_permissions_string(raw: str) -> list[str]:
    """Split a comma- or semicolon-delimited permission string into clean tokens."""
    if not raw:
        return []
    tokens = re.split(r"[,;|]+", str(raw))
    seen: set[str] = set()
    cleaned: list[str] = []
    for token in tokens:
        perm = token.strip()
        if perm and perm.lower() not in seen:
            seen.add(perm.lower())
            cleaned.append(perm)
    return cleaned


def read_csv_datasets(
    users_path: str | Path,
    roles_path: str | Path,
    assignments_path: str | Path,
    permissions_path: str | Path | None = None,
) -> dict[str, Any]:
    """Read and normalize CSV input files into clean Python record lists."""
    users_df = _read_normalized_df(users_path, "users")
    roles_df = _read_normalized_df(roles_path, "roles")
    assignments_df = _read_normalized_df(assignments_path, "assignments")

    users_records: list[dict[str, str]] = []
    for _, row in users_df.iterrows():
        uid = row.get("user_id", "").strip()
        if not uid:
            continue
        users_records.append(
            {
                "user_id": uid,
                "name": row.get("name", "") or uid,
                "email": row.get("email", ""),
                "department": row.get("department", "") or "Unassigned",
                "job_title": row.get("job_title", ""),
                "status": row.get("status", "") or "Active",
                "last_login": row.get("last_login", ""),
            }
        )

    roles_records: list[dict[str, Any]] = []
    role_perm_map_from_perm_csv: dict[str, list[str]] = {}
    permissions_catalog: dict[str, dict[str, str]] = {}

    if permissions_path and Path(permissions_path).exists():
        perms_df = _read_normalized_df(permissions_path, "permissions")
        for _, row in perms_df.iterrows():
            perm_name = row.get("permission", "").strip()
            if not perm_name:
                continue
            role_ref = row.get("role_id", "").strip()
            if role_ref:
                role_perm_map_from_perm_csv.setdefault(role_ref, [])
                if perm_name not in role_perm_map_from_perm_csv[role_ref]:
                    role_perm_map_from_perm_csv[role_ref].append(perm_name)

            permissions_catalog[perm_name] = {
                "permission_name": perm_name,
                "category": row.get("category", "") or "General",
                "sensitivity": row.get("sensitivity", "") or "Low",
                "description": row.get("description", ""),
            }

    for _, row in roles_df.iterrows():
        rid = row.get("role_id", "").strip()
        if not rid:
            continue
        perms = split_permissions_string(row.get("permissions", ""))
        for extra_perm in role_perm_map_from_perm_csv.get(rid, []):
            if extra_perm not in perms:
                perms.append(extra_perm)
        roles_records.append(
            {
                "role_id": rid,
                "role_name": row.get("role_name", "") or rid,
                "description": row.get("description", ""),
                "privilege_level": row.get("privilege_level", ""),
                "permissions": perms,
            }
        )

    assignments_records: list[dict[str, str]] = []
    for _, row in assignments_df.iterrows():
        uid = row.get("user_id", "").strip()
        rid = row.get("role_id", "").strip()
        if not uid or not rid:
            continue
        assignments_records.append(
            {
                "user_id": uid,
                "role_id": rid,
                "assigned_date": row.get("assigned_date", ""),
                "assigned_by": row.get("assigned_by", ""),
            }
        )

    return {
        "users": users_records,
        "roles": roles_records,
        "assignments": assignments_records,
        "permissions_catalog": permissions_catalog,
    }
