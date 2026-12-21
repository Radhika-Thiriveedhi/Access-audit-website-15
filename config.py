"""Application configuration and default IAM audit policies for AccessAudit."""

from __future__ import annotations

import copy
import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent


DEFAULT_POLICY_CONFIG: dict = {
    "policy_name": "Enterprise Least-Privilege & SoD Baseline v1.0",
    "inactivity_days_threshold": 90,
    "inactive_statuses": [
        "inactive",
        "disabled",
        "suspended",
        "terminated",
        "locked",
        "offboarded",
    ],
    "admin_role_keywords": [
        "admin",
        "administrator",
        "superadmin",
        "root",
        "owner",
        "privileged",
    ],
    "privileged_permissions": [
        "Delete",
        "Manage Users",
        "Manage Roles",
        "System Config",
        "Security Admin",
        "Approve Payments",
        "Approve Transaction",
        "Payroll Run",
        "Export PII",
        "Database Export",
        "Audit Override",
        "Deploy Production",
    ],
    "sensitive_permissions": [
        "Write",
        "Approve",
        "Approve Expense",
        "Create Vendor",
        "Create Transaction",
        "Refund",
        "View Logs",
        "Approve Change",
    ],
    "department_policies": {
        "HR": {
            "expected_roles": ["Employee", "HR Specialist", "HR Manager"],
            "expected_permissions": ["Read", "Write", "View HR Records"],
            "restricted_permissions": [
                "Manage Users",
                "Manage Roles",
                "System Config",
                "Deploy Production",
                "Approve Payments",
                "Database Export",
                "Audit Override",
            ],
            "allow_admin": False,
        },
        "Finance": {
            "expected_roles": [
                "Employee",
                "Finance Analyst",
                "Vendor Manager",
                "Payment Approver",
                "Finance Manager",
            ],
            "expected_permissions": [
                "Read",
                "Write",
                "Create Vendor",
                "Create Transaction",
                "Approve Expense",
            ],
            "restricted_permissions": [
                "Manage Users",
                "Manage Roles",
                "System Config",
                "Deploy Production",
                "Audit Override",
            ],
            "allow_admin": False,
        },
        "IT": {
            "expected_roles": [
                "Employee",
                "IT Support",
                "Manager",
                "System Admin",
                "Admin",
            ],
            "expected_permissions": [
                "Read",
                "Write",
                "Delete",
                "Manage Users",
                "System Config",
                "View Logs",
            ],
            "restricted_permissions": [
                "Approve Payments",
                "Payroll Run",
                "Approve Transaction",
            ],
            "allow_admin": True,
        },
        "Engineering": {
            "expected_roles": [
                "Employee",
                "Developer",
                "Senior Engineer",
                "Release Manager",
            ],
            "expected_permissions": [
                "Read",
                "Write",
                "View Logs",
                "Deploy Production",
            ],
            "restricted_permissions": [
                "Payroll Run",
                "Approve Payments",
                "Export PII",
                "Audit Override",
            ],
            "allow_admin": False,
        },
        "Sales": {
            "expected_roles": ["Employee", "Sales Rep", "Sales Manager"],
            "expected_permissions": ["Read", "Write", "Submit Expense"],
            "restricted_permissions": [
                "Delete",
                "Manage Users",
                "Manage Roles",
                "System Config",
                "Database Export",
                "Export PII",
                "Payroll Run",
                "Approve Payments",
                "Deploy Production",
            ],
            "allow_admin": False,
        },
        "Operations": {
            "expected_roles": ["Employee", "Ops Coordinator", "Manager"],
            "expected_permissions": ["Read", "Write", "Submit Expense"],
            "restricted_permissions": [
                "Manage Users",
                "System Config",
                "Payroll Run",
                "Approve Payments",
                "Audit Override",
            ],
            "allow_admin": False,
        },
        "Security": {
            "expected_roles": ["Employee", "Security Analyst", "Auditor"],
            "expected_permissions": ["Read", "View Logs", "Security Admin"],
            "restricted_permissions": [
                "Approve Payments",
                "Payroll Run",
                "Delete",
            ],
            "allow_admin": False,
        },
    },
    "sod_conflict_rules": [
        {
            "rule_id": "SOD-001",
            "permissions": ["Create Vendor", "Approve Payments"],
            "severity": "Critical",
            "title": "Vendor Creation & Payment Approval Conflict",
            "rationale": (
                "An identity that can both create vendors and approve payments "
                "can route fraudulent disbursements without independent review."
            ),
        },
        {
            "rule_id": "SOD-002",
            "permissions": ["Create Transaction", "Approve Transaction"],
            "severity": "Critical",
            "title": "Transaction Initiation & Self-Approval Conflict",
            "rationale": (
                "Combining transaction creation and approval defeats dual-control "
                "financial safeguards."
            ),
        },
        {
            "rule_id": "SOD-003",
            "permissions": ["Payroll Run", "Approve Payments"],
            "severity": "Critical",
            "title": "Payroll Execution & Disbursement Approval Conflict",
            "rationale": (
                "Allows generating payroll adjustments and releasing funds unilaterally."
            ),
        },
        {
            "rule_id": "SOD-004",
            "permissions": ["Manage Users", "Audit Override"],
            "severity": "Critical",
            "title": "User Provisioning & Audit Override Conflict",
            "rationale": (
                "Enables creating privileged accounts and suppressing or altering audit trails."
            ),
        },
        {
            "rule_id": "SOD-005",
            "permissions": ["Submit Expense", "Approve Expense"],
            "severity": "High",
            "title": "Expense Submission & Approval Conflict",
            "rationale": (
                "Permits self-approval of employee expense reimbursements."
            ),
        },
        {
            "rule_id": "SOD-006",
            "permissions": ["Deploy Production", "Approve Change"],
            "severity": "High",
            "title": "Production Deployment & Change Approval Conflict",
            "rationale": (
                "Permits pushing unreviewed code changes directly to production."
            ),
        },
        {
            "rule_id": "SOD-007",
            "permissions": ["Manage Roles", "Delete"],
            "severity": "High",
            "title": "Role Administration & Destructive Deletion Conflict",
            "rationale": (
                "Grants unrestricted permission escalation paired with permanent data removal."
            ),
        },
        {
            "rule_id": "SOD-008",
            "permissions": ["Write", "Audit Override"],
            "severity": "High",
            "title": "Data Modification & Audit Override Conflict",
            "rationale": (
                "Allows modifying business records while overriding audit controls."
            ),
        },
    ],
    "risk_weights": {
        "inactive_with_access": 42,
        "dormant_with_privileged_access": 38,
        "excessive_admin_role": 46,
        "restricted_permission": 22,
        "sod_conflict": 40,
        "duplicate_role_exact": 15,
        "duplicate_role_redundant": 10,
        "department_outlier": 18,
        "least_privilege_bloat": 16,
    },
    "risk_thresholds": {
        "Critical": 75,
        "High": 50,
        "Medium": 25,
        "Low": 0,
    },
}


def get_default_policy() -> dict:
    """Return a deep copy of the default company access policy configuration."""
    return copy.deepcopy(DEFAULT_POLICY_CONFIG)


class Config:
    """Base configuration for AccessAudit."""

    APP_NAME = "AccessAudit"
    APP_TAGLINE = "User Permission Risk & Least-Privilege Workbench"
    SECRET_KEY = os.environ.get("ACCESSAUDIT_SECRET_KEY", "accessaudit-local-dev-key-change-in-prod")
    BASE_DIR = BASE_DIR
    INSTANCE_DIR = BASE_DIR / "instance"
    DATABASE_PATH = INSTANCE_DIR / "accessaudit.db"
    UPLOAD_FOLDER = BASE_DIR / "uploads"
    REPORTS_FOLDER = BASE_DIR / "generated_reports"
    SAMPLE_DATA_FOLDER = BASE_DIR / "sample_data"
    MAX_CONTENT_LENGTH = 16 * 1024 * 1024  # 16 MB
    ALLOWED_EXTENSIONS = {"csv"}
    WTF_CSRF_ENABLED = True
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"


class TestingConfig(Config):
    """Testing configuration isolated to temporary directories."""

    TESTING = True
    WTF_CSRF_ENABLED = False
