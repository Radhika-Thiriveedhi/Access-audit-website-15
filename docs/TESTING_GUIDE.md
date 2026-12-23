# Testing & QA Guide

All tests execute against isolated temporary SQLite directories managed by `tests/conftest.py`.

```bash
python -m pytest -v
```

## Offline Verification

```bash
python scripts/check_quality.py
python scripts/verify_platform.py
```
