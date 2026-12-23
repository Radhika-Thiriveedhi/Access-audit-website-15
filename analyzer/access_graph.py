"""Permission relationship graph builder (User -> Role -> Permission)."""

from __future__ import annotations

from typing import Any


def build_access_graph(
    users_by_id: dict[str, dict[str, Any]],
    roles_by_id: dict[str, dict[str, Any]],
    permissions_catalog: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    """Construct graph nodes, edges, and blast-radius metrics for visualization."""
    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []

    for uid, user in sorted(users_by_id.items()):
        nodes.append(
            {
                "id": f"user:{uid}",
                "raw_id": uid,
                "type": "user",
                "label": user["name"],
                "department": user["department"],
                "status": user["status"],
                "risk_score": user["risk_score"],
                "risk_level": user["risk_level"],
                "finding_count": len(user.get("findings", [])),
            }
        )
        for role in user.get("assigned_roles", []):
            edges.append(
                {
                    "source": f"user:{uid}",
                    "target": f"role:{role['role_id']}",
                    "kind": "user_role",
                    "risky": user["is_excessive_risk"] or user["is_inactive_risk"] or user["has_conflicts"],
                }
            )

    for rid, role in sorted(roles_by_id.items()):
        nodes.append(
            {
                "id": f"role:{rid}",
                "raw_id": rid,
                "type": "role",
                "label": role["role_name"],
                "privilege_level": role["privilege_level"],
                "is_privileged": role["is_privileged"],
                "assigned_user_count": role["assigned_user_count"],
            }
        )
        for perm in role.get("permissions", []):
            edges.append(
                {
                    "source": f"role:{rid}",
                    "target": f"perm:{perm}",
                    "kind": "role_permission",
                    "risky": role["is_privileged"],
                }
            )

    for perm_name, perm in sorted(permissions_catalog.items()):
        nodes.append(
            {
                "id": f"perm:{perm_name}",
                "raw_id": perm_name,
                "type": "permission",
                "label": perm_name,
                "category": perm["category"],
                "sensitivity": perm["sensitivity"],
                "user_count": perm["user_count"],
                "role_count": perm["role_count"],
            }
        )

    # Identify top blast-radius permissions and roles
    top_blast_permissions = sorted(
        (
            {
                "permission": p["permission_name"],
                "sensitivity": p["sensitivity"],
                "user_count": p["user_count"],
                "role_count": p["role_count"],
            }
            for p in permissions_catalog.values()
        ),
        key=lambda x: (-x["user_count"], x["permission"]),
    )[:8]

    return {
        "nodes": nodes,
        "edges": edges,
        "top_blast_permissions": top_blast_permissions,
        "stats": {
            "user_nodes": len(users_by_id),
            "role_nodes": len(roles_by_id),
            "permission_nodes": len(permissions_catalog),
            "edge_count": len(edges),
        },
    }


def summarize_graph_topology(graph_payload: dict) -> dict[str, int]:
    """Summarize node counts by type and total relationship edges."""
    nodes = graph_payload.get("nodes", [])
    edges = graph_payload.get("links", graph_payload.get("edges", []))
    return {
        "total_nodes": len(nodes),
        "total_edges": len(edges),
        "user_nodes": sum(1 for n in nodes if n.get("type") == "user"),
        "role_nodes": sum(1 for n in nodes if n.get("type") == "role"),
        "permission_nodes": sum(1 for n in nodes if n.get("type") == "permission"),
    }
