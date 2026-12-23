"""Exported CSV evidence verification for formula safety and required headers."""

from __future__ import annotations

import csv
import io

FORMULA_CHARS = ("=", "+", "-", "@")


def inspect_exported_csv_safety(csv_text: str) -> dict[str, object]:
    """Inspect parsed CSV cells for unescaped spreadsheet formula prefixes."""
    rows = list(csv.reader(io.StringIO(csv_text or "")))
    if not rows:
        return {"valid": False, "rows": 0, "unescaped_formulas": 0}
    unescaped = sum(
        1
        for row in rows[1:]
        for cell in row
        if cell and cell[0] in FORMULA_CHARS
    )
    return {"valid": unescaped == 0, "headers": rows[0], "rows": max(0, len(rows) - 1), "unescaped_formulas": unescaped}
