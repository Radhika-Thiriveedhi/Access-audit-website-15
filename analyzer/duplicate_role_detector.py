"""Detector for exact duplicate and redundant subset role assignments."""

from __future__ import annotations

from collections import Counter
from typing import Any


def detect_duplicate_roles(users_by_id: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    """Detect repeated (user, role) records and redundant subset role assignments."""
    findings: list[dict[str, Any]] = []
    finding_num = 1

    for uid, user in users_by_id.items():
        raw_assignments = user.get("raw_role_assignments", [])
        role_counts = Counter(item["role_id"] for item in raw_assignments)

        exact_dupes = {rid: cnt for rid, cnt in role_counts.items() if cnt > 1}
        if exact_dupes:
            user["has_duplicate_roles"] = True
            dupe_details = []
            for rid, cnt in exact_dupes.items():
                r_name = next(
                    (r["role_name"] for r in raw_assignments if r["role_id"] == rid),
                    rid,
                )
                dupe_details.append(f"{r_name} ({rid}) x{cnt}")

            finding = {
                "finding_code": f"DUP-{finding_num:03d}",
                "user_id": uid,
                "user_name": user["name"],
                "department": user["department"],
                "category": "duplicate_role",
                "severity": "Medium",
                "title": "Duplicate role assignment rows detected",
                "description": (
                    f"{user['name']} ({uid}) has duplicate assignment entries in "
                    f"user_role_assignments: {', '.join(dupe_details)}."
                ),
                "evidence": {
                    "rule": "Unique constraint violation on (User ID, Role ID)",
                    "duplicate_type": "exact_duplicate",
                    "duplicate_roles": dupe_details,
                    "raw_assignments": raw_assignments,
                },
                "recommended_action": (
                    f"Deduplicate role assignment records for {uid} so each role appears once."
                ),
            }
            findings.append(finding)
            user["findings"].append(finding)
            finding_num += 1

        # Redundant subset role overlap check across distinct assigned roles
        assigned_roles = user.get("assigned_roles", [])
        redundant_pairs: list[dict[str, Any]] = []
        for idx, role_a in enumerate(assigned_roles):
            perms_a = set(role_a["permissions"])
            if not perms_a:
                continue
            for jdx, role_b in enumerate(assigned_roles):
                if idx == jdx:
                    continue
                perms_b = set(role_b["permissions"])
                if perms_a < perms_b or (perms_a == perms_b and idx > jdx):
                    redundant_pairs.append(
                        {
                            "redundant_role": f"{role_a['role_name']} ({role_a['role_id']})",
                            "superset_role": f"{role_b['role_name']} ({role_b['role_id']})",
                            "covered_permissions": sorted(perms_a),
                        }
                    )

        if redundant_pairs:
            user["has_duplicate_roles"] = True
            pair_summary = "; ".join(
                f"{p['redundant_role']} is fully covered by {p['superset_role']}"
                for p in redundant_pairs
            )
            finding = {
                "finding_code": f"DUP-{finding_num:03d}",
                "user_id": uid,
                "user_name": user["name"],
                "department": user["department"],
                "category": "duplicate_role",
                "severity": "Low",
                "title": "Redundant overlapping role assignment",
                "description": (
                    f"{user['name']} ({uid}) holds overlapping roles where permissions "
                    f"are completely subsumed: {pair_summary}."
                ),
                "evidence": {
                    "rule": "Role permission redundancy check (subset overlap)",
                    "duplicate_type": "redundant_subset",
                    "redundant_pairs": redundant_pairs,
                },
                "recommended_action": (
                    f"Remove redundant baseline role(s) ({', '.join(p['redundant_role'] for p in redundant_pairs)}) "
                    "to simplify access reviews."
                ),
            }
            findings.append(finding)
            user["findings"].append(finding)
            finding_num += 1

    return findings
