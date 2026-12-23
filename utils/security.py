"""Security utilities: CSRF protection, path safety, CSV injection prevention, headers."""

from __future__ import annotations

import secrets
from pathlib import Path

from flask import Response, session


_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def generate_csrf_token() -> str:
    """Return or create a per-session CSRF token."""
    token = session.get("_csrf_token")
    if not token:
        token = secrets.token_urlsafe(24)
        session["_csrf_token"] = token
    return token


def validate_csrf_token(submitted_token: str | None) -> bool:
    """Verify submitted CSRF token using constant-time comparison."""
    expected = session.get("_csrf_token")
    if not expected or not submitted_token:
        return False
    return secrets.compare_digest(str(expected), str(submitted_token))


def safe_resolve_under(base_dir: str | Path, filename: str) -> Path | None:
    """Safely resolve a filename strictly beneath base_dir, rejecting path traversal."""
    base = Path(base_dir).resolve()
    candidate = (base / Path(filename).name).resolve()
    if candidate.parent != base or not candidate.is_file():
        return None
    return candidate


def sanitize_csv_value(value: object) -> str:
    """Neutralize spreadsheet formula injection when exporting text fields to CSV."""
    text = "" if value is None else str(value)
    if text.startswith(_CSV_FORMULA_PREFIXES):
        return "'" + text
    return text


def apply_security_headers(response: Response) -> Response:
    """Attach baseline HTTP security headers without breaking local scripts/styles."""
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
    response.headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self' https://cdn.jsdelivr.net https://fonts.googleapis.com https://fonts.gstatic.com; "
        "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://fonts.googleapis.com; "
        "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
        "img-src 'self' data:;",
    )
    return response

from urllib.parse import urlparse


def is_safe_redirect_url(target: str) -> bool:
    """Ensure redirect targets stay local without scheme or external host."""
    cleaned = (target or "").strip()
    if not cleaned or cleaned.startswith("//") or "\\" in cleaned:
        return False
    parsed = urlparse(cleaned)
    return not parsed.scheme and not parsed.netloc and cleaned.startswith("/")


def audit_runtime_config(config_obj) -> dict:
    """Inspect Flask runtime security configuration readiness."""
    secret = str(config_obj.get("SECRET_KEY", ""))
    weak_secret = len(secret) < 20 or "change-in-prod" in secret or "dev" in secret.lower()
    return {
        "csrf_enabled": bool(config_obj.get("WTF_CSRF_ENABLED", False)),
        "httponly_cookie": bool(config_obj.get("SESSION_COOKIE_HTTPONLY", False)),
        "samesite": str(config_obj.get("SESSION_COOKIE_SAMESITE", "")),
        "testing": bool(config_obj.get("TESTING", False)),
        "max_content_mb": round(int(config_obj.get("MAX_CONTENT_LENGTH", 0)) / (1024 * 1024), 2),
        "weak_secret_warning": weak_secret,
    }
