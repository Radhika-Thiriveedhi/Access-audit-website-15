"""Pytest checks verifying offline QA and platform smoke scripts stay green."""

from scripts.check_quality import collect_quality_report


def test_quality_report_shows_zero_issues_and_dupes():
    rep = collect_quality_report()
    assert rep["issues"] == []
    assert rep["code_dupes"] == 0
    assert rep["html_dupes"] == 0
