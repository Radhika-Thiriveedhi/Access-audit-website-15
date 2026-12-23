# Operations Runbook

## Health Verification

Check `GET /api/health` after startup to confirm `table_count >= 4` and `httponly_cookie: true`.

## Artifact Cleanup

PDF exports and PNG charts under `generated_reports/` can be regenerated anytime from persisted audit snapshots.
