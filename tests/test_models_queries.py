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
