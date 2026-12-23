# Segregation of Duties (SoD) Rules Guide

AccessAudit checks combined user entitlements for incompatible control pairs including `Create Vendor + Approve Payments`, `Payroll Run + Approve Payments`, and `Deploy Production + Approve Change`.

## Review Workflow

Inspect each finding under `/audit/results` and record `Revoke Recommended`, `Confirmed Exception`, or `Mitigated` decisions with reviewer notes.
