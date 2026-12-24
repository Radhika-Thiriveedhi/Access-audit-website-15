"""Offline smoke runner exercising AccessAudit routes, sample audit, and exports."""

from __future__ import annotations

import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app import create_app
from config import BASE_DIR, TestingConfig


def run_smoke_verification() -> dict:
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        root = Path(tmp)

        class SmokeCfg(TestingConfig):
            INSTANCE_DIR = root / "instance"
            DATABASE_PATH = INSTANCE_DIR / "smoke.db"
            UPLOAD_FOLDER = root / "uploads"
            REPORTS_FOLDER = root / "reports"
            SAMPLE_DATA_FOLDER = BASE_DIR / "sample_data"

        client = create_app(SmokeCfg).test_client()
        for path in ("/", "/dashboard", "/upload", "/history", "/reports", "/api/health"):
            resp = client.get(path)
            if resp.status_code != 200:
                raise RuntimeError(f"Smoke GET {path} failed: {resp.status_code}")
        r = client.post("/audit/run-sample", follow_redirects=True)
        if r.status_code != 200:
            raise RuntimeError(f"Sample audit failed: {r.status_code}")
        audits = client.get("/api/audits").get_json()["audits"]
        aid = audits[0]["id"]
        pdf = client.post("/reports/generate", data={"audit_id": aid, "report_type": "pdf"}, follow_redirects=True)
        if pdf.status_code != 200:
            raise RuntimeError("PDF report generation route failed")
        for extra in ("/api/analytics/controls", "/api/analytics/remediation", f"/api/audits/{aid}/controls", f"/api/audits/{aid}/remediation-audit"):
            if client.get(extra).status_code != 200:
                raise RuntimeError(f"Smoke GET {extra} failed")
        return {"ok": True, "audit_code": audits[0]["audit_code"], "total_users": audits[0]["total_users"], "analytics_checked": True}


def main() -> int:
    summary = run_smoke_verification()
    print(f"smoke_complete={summary['ok']} audit_code={summary['audit_code']} users={summary['total_users']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
