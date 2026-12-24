# AccessAudit v1.0.0 Release Notes

- Consolidated Matplotlib chart styling and ReportLab table formatting helpers (`0` Python code duplicates).
- Unified dashboard/results/filter templates via `templates/_macros.html` (`0` HTML duplicates).
- Hardened HTTP headers (`COOP`, `XFO`, `nosniff`, CSP), CSRF enforcement, and formula sanitization.

## Analytics & QA

- Integrated `control_analytics.py` and `remediation_metrics.py` with JSON telemetry endpoints.
- Automated pytest suite, AST/duplication scans, and offline smoke checks in CI.

## Release Status: Verified

All tests, static quality checks, and smoke verifications pass.
