# AccessAudit — User Permission Risk Analyzer

AccessAudit is a local Python + Flask + SQLite web application designed for Identity & Access Management (IAM) reviews and permission risk governance. It ingests CSV exports of user accounts, roles, permissions, and user-role assignments, evaluates them against configurable company access policies, and produces prioritized findings, peer benchmarks, interactive relationship graphs, and downloadable PDF/CSV audit evidence.

---

## Key Capabilities

- **Policy-Driven Excessive Access Detection**: Evaluates assignments against configurable department baselines (for example, flagging administrative roles or privileged permissions held by non-IT departments).
- **Inactive & Dormant Account Auditing**: Flags `Inactive`, `Disabled`, `Suspended`, or `Terminated` accounts that still retain role assignments, plus active accounts dormant beyond the configured login-age threshold.
- **Segregation of Duties (SoD) Conflict Analysis**: Detects incompatible permission pairs across combined roles (such as `Create Vendor + Approve Payments`, `Payroll Run + Approve Payments`, or `Deploy Production + Approve Change`).
- **Duplicate & Redundant Role Detection**: Flags exact duplicate `(User ID, Role ID)` records and redundant subset roles where one assigned role is fully subsumed by another.
- **Least Privilege & Department Benchmarking**: Compares users against department baselines and peers to highlight unusual entitlement breadth and rare privileged permissions.
- **Explainable 0–100 Risk Scoring & Finding Triage**: Computes deterministic score breakdowns per user, prioritizes findings, and lets reviewers record decisions (`Pending Review`, `Revoke Recommended`, `Confirmed Exception`, `Mitigated`) with notes.
- **Interactive Permission Relationship Graph**: Visualizes `User -> Role -> Permission` entitlement paths filterable by department, risk level, or identity.
- **Access Change Comparison**: Diffs any two saved audit snapshots to spotlight newly added/removed users, newly granted/revoked permissions, and resolved vs. new risks.
- **Executive PDF & CSV Evidence Exports**: Generates ReportLab PDF audit reports with embedded Matplotlib charts alongside formula-sanitized CSV exports.

---

## Technology Stack

- **Backend**: Python 3.11+, Flask 3.0
- **Data Processing & Charts**: Pandas, Matplotlib
- **Storage**: SQLite (`instance/accessaudit.db`)
- **Reporting**: ReportLab (PDF), CSV exports
- **Frontend**: HTML5, CSS3 + Bootstrap 5, Vanilla JavaScript + custom SVG charts/graphs
- **Testing**: Pytest

---

## Project Structure

```text
AccessAudit/
├── app.py
├── config.py
├── requirements.txt
├── pytest.ini
├── analyzer/
│   ├── file_reader.py
│   ├── user_analyzer.py
│   ├── role_analyzer.py
│   ├── permission_analyzer.py
│   ├── inactive_detector.py
│   ├── excessive_access_detector.py
│   ├── duplicate_role_detector.py
│   ├── conflict_detector.py
│   ├── department_comparator.py
│   ├── risk_scorer.py
│   ├── access_graph.py
│   └── audit_engine.py
├── database/
│   └── db.py
├── models/
│   ├── audit_model.py
│   ├── user_model.py
│   └── role_model.py
├── routes/
│   ├── main_routes.py
│   ├── upload_routes.py
│   ├── audit_routes.py
│   ├── user_routes.py
│   ├── permission_routes.py
│   ├── history_routes.py
│   └── report_routes.py
├── utils/
│   ├── file_handler.py
│   ├── validators.py
│   ├── helpers.py
│   └── security.py
├── templates/
├── static/
├── sample_data/
├── uploads/
├── generated_reports/
├── tests/
└── instance/
```

---

## Local Setup & Running

```bash
cd AccessAudit
pip install -r requirements.txt
python app.py
```

Open `http://127.0.0.1:5055` in your browser, click **Run Audit on Sample Dataset** to explore the preloaded 24-user corporate audit, or upload your own CSV exports on `/upload`.

---

## Running Tests

```bash
pytest
```

## JSON API Endpoints

- `GET /api/health` & `GET /api/diagnostics`
- `GET /api/audits`, `GET /api/audits/<id>/findings`, `GET /api/audits/<id>/users`
- Full schemas: [docs/API_REFERENCE.md](docs/API_REFERENCE.md)

## Engineering Documentation

- [Architecture](docs/ARCHITECTURE.md) · [Security](docs/SECURITY.md) · [Policy Guide](docs/POLICY_CONFIGURATION.md) · [Testing Guide](docs/TESTING_GUIDE.md)

## Quality & Continuous Integration

Pull requests run automated pytest verification, static AST/duplication checks (`scripts/check_quality.py`), and offline Flask smoke tests (`scripts/verify_platform.py`).

## Analytics & Governance APIs

- IAM Control Shares (`GET /api/analytics/controls`) — [docs/CONTROL_ANALYTICS.md](docs/CONTROL_ANALYTICS.md)
- Remediation Progress (`GET /api/analytics/remediation`) — [docs/REMEDIATION_METRICS.md](docs/REMEDIATION_METRICS.md)
- [Contributors Roster](docs/CONTRIBUTORS.md) & [Contribution Guide](docs/CONTRIBUTING_GUIDE.md)

## Release Baseline

Version `1.0.0` — Offline-verified IAM User Permission Risk & Least-Privilege Workbench.
