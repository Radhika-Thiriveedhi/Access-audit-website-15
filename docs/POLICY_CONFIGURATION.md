# IAM Policy Configuration Guide

AccessAudit evaluates accounts against configurable `inactivity_days_threshold`, `department_policies`, `sod_rules`, `risk_weights`, and `risk_thresholds` (`Critical >= 75`, `High >= 50`, `Medium >= 25`).

## Risk Weights

Combined findings accumulate bounded points up to `100.0` prioritizing dormant privileged access, excessive admin roles, and cross-role SoD violations.
