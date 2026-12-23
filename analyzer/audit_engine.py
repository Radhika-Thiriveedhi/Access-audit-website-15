"""Main audit orchestration engine, chart generation, and audit comparison."""

from __future__ import annotations

from datetime import date
from pathlib import Path
from typing import Any

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

from analyzer.access_graph import build_access_graph
from analyzer.conflict_detector import detect_sod_conflicts
from analyzer.department_comparator import compare_departments
from analyzer.duplicate_role_detector import detect_duplicate_roles
from analyzer.excessive_access_detector import detect_excessive_access
from analyzer.file_reader import read_csv_datasets
from analyzer.inactive_detector import detect_inactive_accounts
from analyzer.permission_analyzer import analyze_permissions
from analyzer.risk_scorer import score_users_and_findings
from analyzer.role_analyzer import analyze_roles
from analyzer.user_analyzer import analyze_users
from config import get_default_policy

# Warm archival / pine / terracotta / burgundy palette (zero blue)
_RISK_COLORS = {
    "Critical": "#9E2A2B",
    "High": "#C2410C",
    "Medium": "#B45309",
    "Low": "#2D6A4F",
}


def _style_horizontal_bar_chart(
    ax,
    bars,
    title: str,
    xlabel: str,
    value_fmt: str = "{:.0f}",
    label_offset: float = 0.15,
) -> None:
    """Apply consistent editorial bar styling and inline numeric labels."""
    ax.set_title(title, fontsize=11, fontweight="bold", color="#1C1B18", pad=10)
    ax.set_xlabel(xlabel, fontsize=9, color="#4A463F")
    ax.grid(axis="x", linestyle="--", alpha=0.5, color="#D6D1C7")
    ax.set_axisbelow(True)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    for bar in bars:
        width = bar.get_width()
        ax.text(
            width + label_offset,
            bar.get_y() + bar.get_height() / 2,
            value_fmt.format(width),
            va="center",
            fontsize=8.5,
            color="#1C1B18",
            fontweight="bold",
        )


def generate_audit_charts(
    audit_code: str,
    risk_distribution: dict[str, int],
    department_summaries: list[dict[str, Any]],
    category_counts: dict[str, int],
    output_dir: str | Path,
) -> dict[str, str]:
    """Render clean non-blue Matplotlib charts for reports and return saved paths."""
    out_path = Path(output_dir)
    out_path.mkdir(parents=True, exist_ok=True)
    chart_paths: dict[str, str] = {}

    plt.rcParams.update(
        {
            "font.family": "DejaVu Sans",
            "axes.edgecolor": "#D6D1C7",
            "axes.linewidth": 0.9,
            "figure.facecolor": "#FAF8F4",
            "axes.facecolor": "#FFFFFF",
        }
    )

    # 1. Risk Severity Distribution Chart
    fig, ax = plt.subplots(figsize=(6.4, 3.4), dpi=150)
    levels = ["Critical", "High", "Medium", "Low"]
    counts = [risk_distribution.get(lvl, 0) for lvl in levels]
    colors = [_RISK_COLORS[lvl] for lvl in levels]
    bars = ax.barh(levels[::-1], counts[::-1], color=colors[::-1], height=0.55)
    ax.set_title("Identity Risk Tier Distribution", fontsize=11, fontweight="bold", color="#1C1B18", pad=10)
    ax.set_xlabel("User Accounts", fontsize=9, color="#4A463F")
    ax.grid(axis="x", linestyle="--", alpha=0.5, color="#D6D1C7")
    ax.set_axisbelow(True)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    for bar in bars:
        width = bar.get_width()
        ax.text(
            width + 0.15,
            bar.get_y() + bar.get_height() / 2,
            f"{int(width)}",
            va="center",
            fontsize=8.5,
            color="#1C1B18",
            fontweight="bold",
        )
    fig.tight_layout()
    risk_chart_path = out_path / f"{audit_code}_risk_distribution.png"
    fig.savefig(risk_chart_path, dpi=150)
    plt.close(fig)
    chart_paths["risk_distribution"] = str(risk_chart_path)

    # 2. Department Risk & Permission Exposure Chart
    if department_summaries:
        fig, ax = plt.subplots(figsize=(6.8, 3.8), dpi=150)
        sorted_depts = sorted(department_summaries, key=lambda d: d["avg_risk_score"])
        dept_names = [d["department"] for d in sorted_depts]
        avg_scores = [d["avg_risk_score"] for d in sorted_depts]
        bar_colors = [
            "#9E2A2B" if s >= 60 else "#C2410C" if s >= 40 else "#B45309" if s >= 20 else "#1B4D3E"
            for s in avg_scores
        ]
        bars = ax.barh(dept_names, avg_scores, color=bar_colors, height=0.56)
        ax.set_xlim(0, 105)
        ax.set_title("Average Risk Score by Department", fontsize=11, fontweight="bold", color="#1C1B18", pad=10)
        ax.set_xlabel("Average Risk Score (0-100)", fontsize=9, color="#4A463F")
        ax.grid(axis="x", linestyle="--", alpha=0.5, color="#D6D1C7")
        ax.set_axisbelow(True)
        ax.spines["top"].set_visible(False)
        ax.spines["right"].set_visible(False)
        for bar in bars:
            width = bar.get_width()
            ax.text(
                width + 1.2,
                bar.get_y() + bar.get_height() / 2,
                f"{width:.1f}",
                va="center",
                fontsize=8.5,
                color="#1C1B18",
                fontweight="bold",
            )
        fig.tight_layout()
        dept_chart_path = out_path / f"{audit_code}_department_risk.png"
        fig.savefig(dept_chart_path, dpi=150)
        plt.close(fig)
        chart_paths["department_risk"] = str(dept_chart_path)

    # 3. Findings by Category Chart
    if category_counts:
        fig, ax = plt.subplots(figsize=(6.4, 3.4), dpi=150)
        label_map = {
            "excessive_access": "Excessive Access",
            "inactive_account": "Inactive / Dormant",
            "sod_conflict": "SoD Conflicts",
            "duplicate_role": "Duplicate / Redundant",
            "least_privilege_bloat": "Least-Privilege Drift",
            "department_outlier": "Dept Outliers",
        }
        items = sorted(category_counts.items(), key=lambda kv: kv[1])
        labels = [label_map.get(k, k) for k, _ in items]
        values = [v for _, v in items]
        bars = ax.barh(labels, values, color="#1B4D3E", height=0.55)
        ax.set_title("Audit Findings by Control Category", fontsize=11, fontweight="bold", color="#1C1B18", pad=10)
        ax.set_xlabel("Finding Count", fontsize=9, color="#4A463F")
        ax.grid(axis="x", linestyle="--", alpha=0.5, color="#D6D1C7")
        ax.set_axisbelow(True)
        ax.spines["top"].set_visible(False)
        ax.spines["right"].set_visible(False)
        for bar in bars:
            width = bar.get_width()
            ax.text(
                width + 0.15,
                bar.get_y() + bar.get_height() / 2,
                f"{int(width)}",
                va="center",
                fontsize=8.5,
                color="#1C1B18",
                fontweight="bold",
            )
        fig.tight_layout()
        cat_chart_path = out_path / f"{audit_code}_findings_category.png"
        fig.savefig(cat_chart_path, dpi=150)
        plt.close(fig)
        chart_paths["findings_category"] = str(cat_chart_path)

    return chart_paths


def run_audit(
    users_path: str | Path,
    roles_path: str | Path,
    assignments_path: str | Path,
    permissions_path: str | Path | None = None,
    policy: dict[str, Any] | None = None,
    audit_code: str = "AUD-PREVIEW",
    charts_output_dir: str | Path | None = None,
    reference_date: date | None = None,
) -> dict[str, Any]:
    """Execute the full AccessAudit pipeline on CSV datasets and return structured results."""
    active_policy = policy if policy is not None else get_default_policy()

    raw_data = read_csv_datasets(
        users_path=users_path,
        roles_path=roles_path,
        assignments_path=assignments_path,
        permissions_path=permissions_path,
    )

    user_stage = analyze_users(
        raw_data["users"], policy=active_policy, reference_date=reference_date
    )
    users_by_id = user_stage["users_by_id"]

    role_stage = analyze_roles(
        raw_data["roles"],
        raw_data["assignments"],
        users_by_id=users_by_id,
        policy=active_policy,
    )
    roles_by_id = role_stage["roles_by_id"]

    perm_stage = analyze_permissions(
        users_by_id=users_by_id,
        roles_by_id=roles_by_id,
        permissions_catalog_input=raw_data["permissions_catalog"],
        policy=active_policy,
    )
    permissions_catalog = perm_stage["permissions_catalog"]

    inactive_findings = detect_inactive_accounts(users_by_id, active_policy)
    excessive_findings = detect_excessive_access(users_by_id, active_policy)
    duplicate_findings = detect_duplicate_roles(users_by_id)
    conflict_findings = detect_sod_conflicts(users_by_id, active_policy)
    dept_stage = compare_departments(users_by_id, active_policy)
    outlier_findings = dept_stage["outlier_findings"]

    all_findings = (
        excessive_findings
        + inactive_findings
        + conflict_findings
        + duplicate_findings
        + outlier_findings
    )

    score_stage = score_users_and_findings(
        users_by_id=users_by_id,
        all_findings=all_findings,
        department_summaries=dept_stage["departments"],
        policy=active_policy,
    )

    graph = build_access_graph(
        users_by_id=users_by_id,
        roles_by_id=roles_by_id,
        permissions_catalog=permissions_catalog,
    )

    category_counts: dict[str, int] = {}
    for finding in all_findings:
        cat = finding["category"]
        category_counts[cat] = category_counts.get(cat, 0) + 1

    chart_paths: dict[str, str] = {}
    if charts_output_dir:
        chart_paths = generate_audit_charts(
            audit_code=audit_code,
            risk_distribution=score_stage["risk_distribution"],
            department_summaries=dept_stage["departments"],
            category_counts=category_counts,
            output_dir=charts_output_dir,
        )

    excessive_total = category_counts.get("excessive_access", 0) + category_counts.get(
        "least_privilege_bloat", 0
    )

    summary_metrics = {
        "total_users": user_stage["total_users"],
        "active_users": user_stage["active_users"],
        "inactive_users": user_stage["inactive_users"],
        "dormant_users": user_stage["dormant_users"],
        "total_roles": role_stage["total_roles"],
        "total_permissions": perm_stage["total_permissions"],
        "excessive_count": excessive_total,
        "inactive_risk_count": category_counts.get("inactive_account", 0),
        "duplicate_count": category_counts.get("duplicate_role", 0),
        "conflict_count": category_counts.get("sod_conflict", 0),
        "outlier_count": category_counts.get("department_outlier", 0),
        "high_risk_users": score_stage["high_risk_users"],
        "overall_risk_score": score_stage["overall_risk_score"],
        "overall_risk_level": score_stage["overall_risk_level"],
        "risk_distribution": score_stage["risk_distribution"],
        "category_counts": category_counts,
        "orphan_assignments": role_stage["orphan_assignments"],
        "departments": dept_stage["departments"],
        "graph": graph,
        "chart_paths": chart_paths,
    }

    return {
        "audit_code": audit_code,
        "policy": active_policy,
        "summary": summary_metrics,
        "users": sorted(
            users_by_id.values(), key=lambda u: (-u["risk_score"], u["user_id"])
        ),
        "roles": sorted(
            roles_by_id.values(),
            key=lambda r: (-r["assigned_user_count"], r["role_id"]),
        ),
        "permissions": sorted(
            permissions_catalog.values(),
            key=lambda p: (-p["user_count"], p["permission_name"]),
        ),
        "findings": all_findings,
    }


def compare_audits(
    baseline: dict[str, Any], current: dict[str, Any]
) -> dict[str, Any]:
    """Compare two persisted audits and identify added/removed permissions and risk shifts."""
    base_users = {u["user_id"]: u for u in baseline.get("users", [])}
    curr_users = {u["user_id"]: u for u in current.get("users", [])}

    added_users = [
        curr_users[uid] for uid in sorted(set(curr_users) - set(base_users))
    ]
    removed_users = [
        base_users[uid] for uid in sorted(set(base_users) - set(curr_users))
    ]

    permission_changes: list[dict[str, Any]] = []
    role_changes: list[dict[str, Any]] = []

    for uid in sorted(set(base_users) & set(curr_users)):
        bu = base_users[uid]
        cu = curr_users[uid]

        base_perms = set(bu.get("effective_permissions", []))
        curr_perms = set(cu.get("effective_permissions", []))
        granted = sorted(curr_perms - base_perms)
        revoked = sorted(base_perms - curr_perms)

        if granted or revoked:
            permission_changes.append(
                {
                    "user_id": uid,
                    "name": cu["name"],
                    "department": cu["department"],
                    "granted": granted,
                    "revoked": revoked,
                    "risk_delta": round(cu["risk_score"] - bu["risk_score"], 1),
                }
            )

        base_roles = {r["role_id"] for r in bu.get("assigned_roles", [])}
        curr_roles = {r["role_id"] for r in cu.get("assigned_roles", [])}
        if base_roles != curr_roles:
            role_changes.append(
                {
                    "user_id": uid,
                    "name": cu["name"],
                    "added_roles": sorted(curr_roles - base_roles),
                    "removed_roles": sorted(base_roles - curr_roles),
                }
            )

    def _finding_key(f: dict[str, Any]) -> tuple[str, str, str]:
        return (f["user_id"], f["category"], f["title"])

    base_finding_map = {_finding_key(f): f for f in baseline.get("findings", [])}
    curr_finding_map = {_finding_key(f): f for f in current.get("findings", [])}

    new_findings = [
        curr_finding_map[k]
        for k in sorted(set(curr_finding_map) - set(base_finding_map))
    ]
    resolved_findings = [
        base_finding_map[k]
        for k in sorted(set(base_finding_map) - set(curr_finding_map))
    ]

    return {
        "baseline_audit": baseline["audit"],
        "current_audit": current["audit"],
        "added_users": added_users,
        "removed_users": removed_users,
        "permission_changes": permission_changes,
        "role_changes": role_changes,
        "new_findings": new_findings,
        "resolved_findings": resolved_findings,
        "risk_score_delta": round(
            current["audit"]["overall_risk_score"]
            - baseline["audit"]["overall_risk_score"],
            1,
        ),
        "high_risk_delta": (
            current["audit"]["high_risk_users"] - baseline["audit"]["high_risk_users"]
        ),
    }
