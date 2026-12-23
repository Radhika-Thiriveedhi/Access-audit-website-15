"""Unit tests for file handlers and sample CSV path locators."""

from config import BASE_DIR
from utils.file_handler import get_sample_dataset_paths


def test_sample_dataset_paths_exist():
    paths = get_sample_dataset_paths(BASE_DIR / "sample_data")
    assert paths["users"].exists()
    assert paths["roles"].exists()
    assert paths["assignments"].exists()
