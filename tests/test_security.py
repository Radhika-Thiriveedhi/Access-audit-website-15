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


def test_security_headers_and_csrf_post_rejection(app_factory):
    client = app_factory("csrf", csrf_enabled=True).test_client()
    resp = client.get("/")
    assert resp.status_code == 200
    assert resp.headers.get("X-Content-Type-Options") == "nosniff"
    assert resp.headers.get("Cross-Origin-Opener-Policy") == "same-origin"
    blocked = client.post("/audit/run-sample")
    assert blocked.status_code == 403


def test_runtime_config_audit_flags_dev_secret(app_factory):
    app = app_factory("auditcfg", csrf_enabled=True)
    rep = audit_runtime_config(app.config)
    assert rep["csrf_enabled"] is True
    assert rep["httponly_cookie"] is True
    assert rep["weak_secret_warning"] is True


def test_sanitize_csv_control_characters():
    assert sanitize_csv_value("\tcmd").startswith("'")
    assert sanitize_csv_value("\rcmd").startswith("'")
    assert sanitize_csv_value(None) == ""


def test_csrf_token_generation_and_validation(app_factory):
    from utils.security import generate_csrf_token, validate_csrf_token

    app = app_factory("csrftok", csrf_enabled=True)
    with app.test_request_context("/"):
        tok = generate_csrf_token()
        assert validate_csrf_token(tok) is True
        assert validate_csrf_token("wrong-token") is False
