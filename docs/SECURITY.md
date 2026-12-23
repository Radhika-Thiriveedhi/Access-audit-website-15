# Security Posture

- HTTP headers include `X-Content-Type-Options: nosniff`, `X-Frame-Options: SAMEORIGIN`, `Cross-Origin-Opener-Policy: same-origin`, and strict CSP.
- Session CSRF tokens guard POST actions when `WTF_CSRF_ENABLED` is active.

## Export & Path Hygiene

- `sanitize_csv_value` neutralizes leading `=`, `+`, `-`, `@` formulas in exported CSVs.
- `safe_resolve_under` restricts report downloads strictly inside the configured report directory.
