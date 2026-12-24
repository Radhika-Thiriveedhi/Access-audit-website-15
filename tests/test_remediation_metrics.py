"""Unit and API tests for IAM remediation progress and SLA metrics."""

from analyzer.remediation_metrics import (
    build_identity_remediation_queue,
    compute_review_progress,
    evaluate_sla_grade,
    format_governance_badge,
    format_queue_headline,
    summarize_workspace_remediation,
)


def test_review_progress_and_badges():
    assert compute_review_progress([])["completion_pct"] == 100.0
    prog = compute_review_progress([{"review_status": "Mitigated"}, {"review_status": "Pending Review"}])
    assert prog["completion_pct"] == 50.0
    assert format_governance_badge(95.0)["label"] == "Governed"
    assert format_governance_badge(60.0)["label"] == "In Progress"
    assert format_governance_badge(20.0)["label"] == "Backlog"
