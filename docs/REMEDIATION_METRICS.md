# IAM Remediation & SLA Progress Metrics

`analyzer/remediation_metrics.py` tracks reviewer decision progress (`Revoke Recommended`, `Confirmed Exception`, `Mitigated`) and prioritizes flagged identities by descending risk score.

## SLA Grading

- Grade `A`: `0` pending Critical findings and `>= 90%` findings reviewed.
- Endpoints: `GET /api/analytics/remediation` and `GET /api/audits/<id>/remediation-audit`.

## Verification Coverage

Covered by unit, integration, and security header checks in `tests/test_remediation_metrics.py`.
