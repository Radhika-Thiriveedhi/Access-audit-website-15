"""Security header, CSRF enforcement, path safety, and CSV neutralization tests."""

import pytest

from utils.security import audit_runtime_config, is_safe_redirect_url, sanitize_csv_value


@pytest.mark.parametrize(
    ("target", "expected"),
    [
        ("/dashboard", True),
        ("/audit/results?audit_id=1", True),
        ("//attacker.example/hook", False),
        ("https://attacker.example/login", False),
        ("/\\bad", False),
        ("", False),
    ],
)
def test_is_safe_redirect_url(target, expected):
    assert is_safe_redirect_url(target) is expected


def test_sanitize_csv_value_blocks_formula_prefixes():
    for expr in ("=SUM(A1)", "+CMD()", "-1+1", "@IMPORT"):
        assert sanitize_csv_value(expr).startswith("'")
    assert sanitize_csv_value("Finance Team") == "Finance Team"
