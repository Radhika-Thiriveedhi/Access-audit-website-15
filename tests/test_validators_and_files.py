"""Unit tests for file handlers and sample CSV path locators."""

from config import BASE_DIR
from utils.file_handler import get_sample_dataset_paths


def test_sample_dataset_paths_exist():
    paths = get_sample_dataset_paths(BASE_DIR / "sample_data")
    assert paths["users"].exists()
    assert paths["roles"].exists()
    assert paths["assignments"].exists()


def test_format_bytes_and_badges():
    from utils.helpers import category_label, format_bytes, risk_badge_class

    assert format_bytes(1536) == "1.5 KB"
    assert risk_badge_class("Critical")
    assert category_label("sod_conflict")


def test_upload_rejects_non_csv_extension(app_factory):
    import io

    client = app_factory("badext").test_client()
    resp = client.post(
        "/upload",
        data={
            "users_file": (io.BytesIO(b"not-a-csv"), "users.zip"),
            "roles_file": (io.BytesIO(b"role_id,role_name,permissions\n"), "roles.csv"),
            "assignments_file": (io.BytesIO(b"user_id,role_id\n"), "assign.csv"),
        },
        content_type="multipart/form-data",
    )
    assert resp.status_code == 400
    assert client.get("/api/audits").get_json()["count"] == 0


def test_review_badge_class_states():
    from utils.helpers import review_badge_class

    for status in ("Pending Review", "Revoke Recommended", "Confirmed Exception", "Mitigated"):
        assert review_badge_class(status).startswith("badge-review-")
