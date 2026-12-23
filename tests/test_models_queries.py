"""SQLite model query tests after persisted sample audit."""

from database.db import get_db
from models.audit_model import list_audits
from models.role_model import get_audit_permissions, get_audit_roles
from models.user_model import get_audit_users


def test_models_filter_users_roles_and_permissions(app_factory):
    app = app_factory("models")
    client = app.test_client()
    client.post("/audit/run-sample", follow_redirects=True)
    with app.app_context():
        db = get_db()
        aid = list_audits(db)[0]["id"]
        assert len(get_audit_users(db, aid, department="HR")) >= 1
        assert len(get_audit_roles(db, aid)) >= 1
        assert len(get_audit_permissions(db, aid)) >= 1


def test_update_finding_review_persists(app_factory):
    from models.audit_model import get_audit_findings, update_finding_review

    app = app_factory("review")
    app.test_client().post("/audit/run-sample", follow_redirects=True)
    with app.app_context():
        db = get_db()
        aid = list_audits(db)[0]["id"]
        fid = get_audit_findings(db, aid)[0]["id"]
        res = update_finding_review(db, fid, "Mitigated", "Verified revoked")
        assert res is not None and res["review_status"] == "Mitigated"
        updated = [f for f in get_audit_findings(db, aid) if f["id"] == fid][0]
        assert updated["review_status"] == "Mitigated"


def test_get_latest_audit_ordering(app_factory):
    from models.audit_model import get_latest_audit

    app = app_factory("latest")
    c = app.test_client()
    c.post("/audit/run-sample", data={"audit_title": "First Audit"})
    c.post("/audit/run-sample", data={"audit_title": "Second Audit"})
    with app.app_context():
        latest = get_latest_audit(get_db())
        assert latest is not None and latest["title"] == "Second Audit"


def test_get_audit_by_id_missing_returns_none(app_factory):
    from models.audit_model import get_audit_by_id

    app = app_factory("noneid")
    with app.app_context():
        assert get_audit_by_id(get_db(), 12345) is None


def test_audit_delete_cascades_children(app_factory):
    from models.audit_model import delete_audit, get_audit_findings

    app = app_factory("cascade")
    app.test_client().post("/audit/run-sample")
    with app.app_context():
        db = get_db()
        aid = list_audits(db)[0]["id"]
        assert len(get_audit_findings(db, aid)) > 0
        delete_audit(db, aid)
        assert get_audit_findings(db, aid) == []


def test_default_policy_seeded_in_sqlite(app_factory):
    from models.audit_model import get_active_policy

    app = app_factory("seedpol")
    with app.app_context():
        pol = get_active_policy(get_db())
        assert "department_policies" in pol
