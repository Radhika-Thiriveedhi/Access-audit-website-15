# AccessAudit Architecture

Modular Flask blueprints (`main`, `upload`, `audit`, `users`, `permissions`, `history`, `reports`, `api`) orchestrate deterministic CSV parsing, IAM rule analysis, relationship graphs, and ReportLab PDF exports.

## SQLite Schema

- `audits`: snapshot metrics, policy snapshots, and summary JSON
- `audit_users`: per-identity role sets, effective permissions, and risk scores
- `audit_findings`: prioritized control violations and reviewer decisions
