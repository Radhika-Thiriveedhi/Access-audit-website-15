"""End-to-end custom CSV upload -> inspect -> review -> delete workflow test."""

import io


def test_custom_csv_upload_pipeline_and_review_flow(app_factory):
    client = app_factory("e2e").test_client()
    data = {
        "audit_title": "Q4 Finance IAM Check",
        "users_file": (io.BytesIO(b"user_id,name,email,department,job_title,status,last_login\nU50,Tara,tara@local,Finance,Analyst,Active,2026-12-10\n"), "users.csv"),
        "roles_file": (io.BytesIO(b"role_id,role_name,permissions\nR50,VendorCreate,Create Vendor\nR51,PayApprove,Approve Payments\n"), "roles.csv"),
        "assignments_file": (io.BytesIO(b"user_id,role_id\nU50,R50\nU50,R51\n"), "assignments.csv"),
    }
    resp = client.post("/upload", data=data, content_type="multipart/form-data", follow_redirects=True)
    assert resp.status_code == 200
    audits = client.get("/api/audits").get_json()["audits"]
    assert audits[0]["title"] == "Q4 Finance IAM Check"
    assert audits[0]["conflict_count"] >= 1


def test_review_then_delete_lifecycle(app_factory):
    client = app_factory("e2edel").test_client()
    client.post("/audit/run-sample")
    aid = client.get("/api/audits").get_json()["audits"][0]["id"]
    fid = client.get(f"/api/audits/{aid}/findings").get_json()["findings"][0]["id"]
    client.post(f"/audit/finding/{fid}/review", data={"audit_id": aid, "review_status": "Confirmed Exception"})
    f_match = [f for f in client.get(f"/api/audits/{aid}/findings").get_json()["findings"] if f["id"] == fid][0]
    assert f_match["review_status"] == "Confirmed Exception"
    client.post(f"/history/{aid}/delete")
    assert client.get("/api/audits").get_json()["count"] == 0
