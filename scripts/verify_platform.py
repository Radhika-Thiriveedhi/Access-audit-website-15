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
