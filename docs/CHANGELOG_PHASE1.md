# Phase 1 Changelog

- Extracted `_style_horizontal_bar_chart` and `_audit_pdf_table_style` eliminating all Python code duplication.
- Added `templates/_macros.html` consolidating report forms and department filter selects.
- Hardened headers (`Cross-Origin-Opener-Policy: same-origin`), redirect safety validation, and CSRF checks.

## API & Diagnostics

- Added `/api/health`, `/api/audits*`, `/api/policy`, and `/api/diagnostics` read-only JSON routes.
- Added `analyzer/diagnostics.py`, `analyzer/policy_auditor.py`, and `analyzer/csv_export_verifier.py`.

## Phase 1 Checkpoint Complete

All Phase 1 dedupe, security, diagnostics, API, and test targets verified.

Ready for Phase 2 QA automation, CI workflow, and accessibility polish.
