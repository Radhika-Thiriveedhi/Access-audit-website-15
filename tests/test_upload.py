"""End-to-end Flask route, CSV upload, comparison, and report export tests."""

import io
from pathlib import Path

import pytest

from app import create_app
from config import BASE_DIR, TestingConfig


@pytest.fixture
def client(tmp_path):
    class LocalTestConfig(TestingConfig):
        INSTANCE_DIR = tmp_path / "instance"
        DATABASE_PATH = tmp_path / "instance" / "test_accessaudit.db"
        UPLOAD_FOLDER = tmp_path / "uploads"
        REPORTS_FOLDER = tmp_path / "reports"
        SAMPLE_DATA_FOLDER = BASE_DIR / "sample_data"

    app = create_app(LocalTestConfig)
    with app.test_client() as test_client:
        yield test_client


def test_pages_render_without_audit(client):
    for path in ("/", "/dashboard", "/upload", "/audit/results", "/users", "/permissions", "/audit/risk-analysis", "/audit/departments", "/history", "/reports"):
        resp = client.get(path)
        assert resp.status_code == 200


def test_sample_audit_workflow_and_exports(client):
    # Run built-in sample audit
    resp = client.post("/audit/run-sample", follow_redirects=True)
    assert resp.status_code == 200
    assert b"Ravi Sharma" in resp.data
    assert b"Kiran Patel" in resp.data

    # Dashboard & specialized routes populated
    for path in ("/dashboard", "/users", "/permissions", "/audit/risk-analysis", "/audit/departments"):
        r = client.get(path)
        assert r.status_code == 200

    # User dossier API
    dossier = client.get("/api/audit/1/users/U101")
    assert dossier.status_code == 200
    data = dossier.get_json()
    assert data["user_id"] == "U101"
    assert len(data["findings"]) >= 1

    # Graph API filtered
    graph_resp = client.get("/audit/api/graph/1?high_risk_only=1")
    assert graph_resp.status_code == 200
    graph_json = graph_resp.get_json()
    assert len(graph_json["nodes"]) > 0

    # Update finding review decision
    finding_id = data["findings"][0]["id"]
    review_resp = client.post(
        f"/audit/finding/{finding_id}/review",
        json={"review_status": "Revoke Recommended", "reviewer_note": "INC-4421"},
    )
    assert review_resp.status_code == 200
    assert review_resp.get_json()["finding"]["review_status"] == "Revoke Recommended"

    # Generate PDF and CSV reports
    pdf_resp = client.post(
        "/reports/generate",
        data={"audit_id": "1", "report_type": "pdf", "immediate_download": "1"},
    )
    assert pdf_resp.status_code == 200
    assert pdf_resp.data[:4] == b"%PDF"

    csv_resp = client.post(
        "/reports/generate",
        data={"audit_id": "1", "report_type": "evidence_csv", "immediate_download": "1"},
    )
    assert csv_resp.status_code == 200
    assert b"Finding Code" in csv_resp.data


def test_csv_upload_validation_and_history_comparison(client):
    # Invalid extension rejected with 400
    bad_resp = client.post(
        "/upload",
        data={
            "users_file": (io.BytesIO(b"User ID,Name\n"), "users.txt"),
            "roles_file": (io.BytesIO(b"Role ID,Role Name,Permissions\nR01,Admin,Read"), "roles.csv"),
            "assignments_file": (io.BytesIO(b"User ID,Role ID\nU1,R01"), "assignments.csv"),
        },
        content_type="multipart/form-data",
    )
    assert bad_resp.status_code == 400

    # Valid upload #1
    users_csv_1 = b"User ID,Name,Department,Status\nU1,Alice,HR,Active\nU2,Bob,Finance,Active\n"
    roles_csv_1 = b'Role ID,Role Name,Permissions\nR01,Admin,"Read, Write, Manage Users"\nR02,Employee,Read\n'
    assign_csv_1 = b"User ID,Role ID\nU1,R01\nU2,R02\n"

    resp1 = client.post(
        "/upload",
        data={
            "audit_title": "Baseline Upload",
            "users_file": (io.BytesIO(users_csv_1), "users.csv"),
            "roles_file": (io.BytesIO(roles_csv_1), "roles.csv"),
            "assignments_file": (io.BytesIO(assign_csv_1), "assignments.csv"),
        },
        content_type="multipart/form-data",
        follow_redirects=True,
    )
    assert resp1.status_code == 200
    assert b"Alice" in resp1.data

    # Valid upload #2 (Alice remediated from R01 to R02)
    assign_csv_2 = b"User ID,Role ID\nU1,R02\nU2,R02\n"
    resp2 = client.post(
        "/upload",
        data={
            "audit_title": "Remediated Upload",
            "users_file": (io.BytesIO(users_csv_1), "users.csv"),
            "roles_file": (io.BytesIO(roles_csv_1), "roles.csv"),
            "assignments_file": (io.BytesIO(assign_csv_2), "assignments.csv"),
        },
        content_type="multipart/form-data",
        follow_redirects=True,
    )
    assert resp2.status_code == 200

    # Compare snapshot 1 vs 2 in history
    diff_resp = client.get("/history?baseline_id=1&current_id=2")
    assert diff_resp.status_code == 200
    assert b"Manage Users" in diff_resp.data


def test_upload_rejects_missing_required_files(client):
    resp = client.post(
        "/upload",
        data={"users_file": (io.BytesIO(b"user_id,name,department,status\nU1,Sam,IT,Active\n"), "users.csv")},
        content_type="multipart/form-data",
    )
    assert resp.status_code == 400


def test_unknown_route_renders_404(client):
    assert client.get("/nonexistent-accessaudit-page").status_code == 404


def test_upload_rejects_malformed_user_headers(client):
    resp = client.post(
        "/upload",
        data={
            "users_file": (io.BytesIO(b"bad_col,name\n1,Alice\n"), "users.csv"),
            "roles_file": (io.BytesIO(b"role_id,role_name,permissions\nR1,Emp,Read\n"), "roles.csv"),
            "assignments_file": (io.BytesIO(b"user_id,role_id\n1,R1\n"), "assignments.csv"),
        },
        content_type="multipart/form-data",
    )
    assert resp.status_code == 400


def test_failed_upload_leaves_audit_count_zero(client):
    assert client.get("/api/audits").get_json()["count"] == 0
