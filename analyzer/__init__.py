"""Core permission analysis and risk detection engine for AccessAudit."""

from analyzer.audit_engine import compare_audits, run_audit

__all__ = ["run_audit", "compare_audits"]
