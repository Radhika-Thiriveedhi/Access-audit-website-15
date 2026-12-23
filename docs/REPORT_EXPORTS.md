# Report & CSV Evidence Exports

AccessAudit builds two artifact types inside `generated_reports/`:
- **Executive PDF Report**: Embeds Matplotlib distribution charts alongside prioritized user risk and SoD finding tables.
- **Evidence CSV**: Flat sanitized ledger capturing `finding_code`, `category`, `severity`, `review_status`, and `reviewer_note`.

## Spreadsheet Hygiene

All string cells beginning with `=`, `+`, `-`, `@`, `\t`, or `\r` are single-quote prefixed before CSV serialization.
