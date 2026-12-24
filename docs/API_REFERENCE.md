# AccessAudit API Reference

- `GET /api/health` — Database table readiness and runtime config audit.
- `GET /api/audits` — List recent audit runs.
- `GET /api/audits/<id>` — Single audit KPI snapshot.

## Sub-Resource Endpoints

- `GET /api/audits/<id>/findings` — Filterable IAM risk findings.
- `GET /api/audits/<id>/users` — Audited user directory.
- `GET /api/audits/<id>/departments` — Department summary metrics.
- `GET /api/policy` & `GET /api/diagnostics` — Baseline policy & control inventory.

## Control Analytics Endpoints

- `GET /api/analytics/controls` — Workspace IAM control & conflict summary.
- `GET /api/audits/<id>/controls` — Per-audit control breakdown & department hotspots.

## Remediation Analytics Endpoints

- `GET /api/analytics/remediation` — Organizational least-privilege readiness grade.
- `GET /api/audits/<id>/remediation-audit` — Per-audit SLA completion & identity triage queue.
