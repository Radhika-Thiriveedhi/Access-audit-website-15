"""Unit tests for exported CSV evidence safety verification."""

from analyzer.csv_export_verifier import inspect_exported_csv_safety


def test_inspect_exported_csv_flags_raw_formula_cells():
    unsafe = inspect_exported_csv_safety("Code,Title\nF1,=CMD()\n")
    assert unsafe["valid"] is False
    assert unsafe["unescaped_formulas"] == 1
    safe = inspect_exported_csv_safety("Code,Title\nF1,'=CMD()\n")
    assert safe["valid"] is True


def test_inspect_exported_csv_empty_text():
    res = inspect_exported_csv_safety("")
    assert res["valid"] is False and res["rows"] == 0
