# IAM Control Distribution & Hotspot Analytics

`analyzer/control_analytics.py` measures finding shares across excessive access, inactive accounts, SoD conflicts, duplicate roles, and department outliers.

## Density Thresholds

- `Critical`: `>= 1.2` findings per identity
- `Elevated`: `>= 0.4` findings per identity
- Endpoints: `GET /api/analytics/controls` and `GET /api/audits/<id>/controls`.
