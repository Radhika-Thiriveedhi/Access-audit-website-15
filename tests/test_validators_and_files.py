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
