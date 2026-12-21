"""CSV upload, template download, and audit trigger routes."""

from __future__ import annotations

from flask import (
    Blueprint,
    Response,
    current_app,
    flash,
    redirect,
    render_template,
    request,
    url_for,
)

from analyzer.audit_engine import run_audit
from database.db import get_db
from models.audit_model import get_active_policy, save_audit_run
from routes import generate_audit_code
from utils.file_handler import (
    build_csv_template,
    get_sample_dataset_paths,
    save_uploaded_dataset,
)
from utils.validators import validate_uploaded_csv_set

upload_bp = Blueprint("upload", __name__)


@upload_bp.route("/upload", methods=["GET", "POST"])
def upload_data():
    """Display CSV upload form or process uploaded CSV files into a new audit."""
    db = get_db()
    policy = get_active_policy(db)
    sample_paths = get_sample_dataset_paths(current_app.config["SAMPLE_DATA_FOLDER"])

    if request.method == "GET":
        return render_template(
            "upload.html",
            policy=policy,
            sample_exists=all(p.exists() for p in sample_paths.values()),
        )

    files = {
        "users": request.files.get("users_file"),
        "roles": request.files.get("roles_file"),
        "assignments": request.files.get("assignments_file"),
        "permissions": request.files.get("permissions_file"),
    }

    errors = validate_uploaded_csv_set(files)
    if errors:
        for err in errors:
            flash(err, "danger")
        return (
            render_template(
                "upload.html",
                policy=policy,
                sample_exists=all(p.exists() for p in sample_paths.values()),
            ),
            400,
        )

    audit_code = generate_audit_code(db)
    saved_paths = save_uploaded_dataset(
        files=files,
        upload_root=current_app.config["UPLOAD_FOLDER"],
        audit_code=audit_code,
    )

    title = (request.form.get("audit_title") or "").strip() or f"CSV Permission Audit ({audit_code})"

    try:
        result = run_audit(
            users_path=saved_paths["users"],
            roles_path=saved_paths["roles"],
            assignments_path=saved_paths["assignments"],
            permissions_path=saved_paths.get("permissions"),
            policy=policy,
            audit_code=audit_code,
            charts_output_dir=current_app.config["REPORTS_FOLDER"],
        )
    except Exception as exc:  # noqa: BLE001
        flash(f"Audit processing failed: {exc}", "danger")
        return redirect(url_for("upload.upload_data"))

    audit_id = save_audit_run(
        db=db,
        title=title,
        source_type="upload",
        result=result,
        csv_paths=saved_paths,
    )
    flash(
        f"Audit {audit_code} completed: {result['summary']['total_users']} users evaluated, "
        f"{len(result['findings'])} findings flagged.",
        "success",
    )
    return redirect(url_for("audit.audit_results", audit_id=audit_id))


@upload_bp.route("/upload/template/<dataset_type>")
def download_template(dataset_type: str):
    """Download a formatted starter CSV template."""
    filename, content = build_csv_template(dataset_type)
    return Response(
        content,
        mimetype="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
