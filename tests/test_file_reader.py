"""Unit tests for CSV ingestion and permission splitting in analyzer.file_reader."""

from analyzer.file_reader import read_csv_datasets


def test_read_csv_datasets_parses_semicolon_permissions(tmp_path):
    (tmp_path / "u.csv").write_text("user_id,name,department,status\nU1,Sam,IT,Active\n", encoding="utf-8")
    (tmp_path / "r.csv").write_text("role_id,role_name,permissions\nR1,Ops,Read;View Logs\n", encoding="utf-8")
    (tmp_path / "a.csv").write_text("user_id,role_id\nU1,R1\n", encoding="utf-8")
    data = read_csv_datasets(tmp_path / "u.csv", tmp_path / "r.csv", tmp_path / "a.csv")
    assert data["users"][0]["user_id"] == "U1"
    assert len(data["roles"][0]["permissions"]) == 2


def test_read_csv_datasets_with_permissions_catalog(tmp_path):
    (tmp_path / "u.csv").write_text("user_id,name,department,status\nU1,Sam,IT,Active\n", encoding="utf-8")
    (tmp_path / "r.csv").write_text("role_id,role_name,permissions\nR1,Ops,Read\n", encoding="utf-8")
    (tmp_path / "a.csv").write_text("user_id,role_id\nU1,R1\n", encoding="utf-8")
    (tmp_path / "p.csv").write_text("permission_name,sensitivity,category\nRead,Low,Data\n", encoding="utf-8")
    data = read_csv_datasets(tmp_path / "u.csv", tmp_path / "r.csv", tmp_path / "a.csv", tmp_path / "p.csv")
    assert "Read" in data["permissions_catalog"]
