"""Pytest checks verifying offline QA and platform smoke scripts stay green."""

from scripts.check_quality import collect_quality_report


def test_quality_report_shows_zero_issues_and_dupes():
    rep = collect_quality_report()
    assert rep["issues"] == []
    assert rep["code_dupes"] == 0
    assert rep["html_dupes"] == 0


def test_verify_platform_smoke_passes():
    from scripts.verify_platform import run_smoke_verification

    res = run_smoke_verification()
    assert res["ok"] is True
    assert res["total_users"] >= 5


def test_check_quality_cli_main_exits_zero():
    from scripts.check_quality import main

    assert main() == 0


def test_verify_platform_cli_main_exits_zero():
    from scripts.verify_platform import main

    assert main() == 0


def test_zero_code_dupes_confirmed():
    from scripts.check_quality import find_duplicate_windows

    assert find_duplicate_windows({".py", ".js", ".css"}, 20) == 0


def test_smoke_checks_analytics_endpoints():
    from scripts.verify_platform import run_smoke_verification

    assert run_smoke_verification().get("analytics_checked") is True
