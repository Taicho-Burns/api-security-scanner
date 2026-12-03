"""Projects, their scan results, and the audit log (for logged-in users)."""
from __future__ import annotations

import json
import os

from flask import Blueprint, g, jsonify, request

from .. import audit
from ..models import AuditLog, Project, ScanRun, iso
from ..security import PROJECT_TOKEN_PREFIX, hash_token, login_required, new_token, owned_project

bp = Blueprint("projects", __name__, url_prefix="/api")

# Where the GitHub Action lives, used in the ready-to-copy workflow.
ACTION_REF = os.environ.get("ACTION_REF", "Taicho-Burns/api-security-scanner/action@main")


def run_summary(run: ScanRun) -> dict:
    """One scan run without its findings (used in lists and charts)."""
    return {"id": run.id, "mode": run.mode, "target": run.target, "commit": run.commit,
            "branch": run.branch, "high": run.high, "medium": run.medium, "low": run.low,
            "passed": run.passed, "info": run.info, "requests_sent": run.requests_sent,
            "job_id": run.job_id, "at": iso(run.created_at)}


def workflow_snippet(platform_url: str) -> str:
    """The GitHub Actions file a user copies into their own repository."""
    return f"""name: API security
on: [push, pull_request]
jobs:
  api-security:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      # Start your API on localhost (replace with your own command)
      - run: |
          pip install -r requirements.txt
          python app.py &
          sleep 5
      - uses: {ACTION_REF}
        with:
          config: apiscan.yml
          target: http://127.0.0.1:8000
          platform-url: {platform_url}
          token: ${{{{ secrets.API_SCANNER_TOKEN }}}}
"""


@bp.get("/projects")
@login_required
def list_projects():
    """The user's projects, each with its latest scan."""
    projects = g.db.query(Project).filter_by(owner_id=g.user.id).order_by(Project.id).all()
    out = []
    for p in projects:
        last = (g.db.query(ScanRun).filter_by(project_id=p.id)
                .order_by(ScanRun.created_at.desc(), ScanRun.id.desc()).first())
        out.append({"id": p.id, "name": p.name, "repo": p.repo, "token_prefix": p.token_prefix,
                    "created_at": iso(p.created_at), "last_run": run_summary(last) if last else None})
    return jsonify(out)


@bp.post("/projects")
@login_required
def create_project():
    """Create a project and return its token (once) plus a ready GitHub workflow."""
    data = request.get_json(silent=True) or {}
    name = str(data.get("name", "")).strip()[:120] or "My API"
    token = new_token(PROJECT_TOKEN_PREFIX)
    project = Project(owner_id=g.user.id, name=name, repo=str(data.get("repo", "")).strip()[:200],
                      token_hash=hash_token(token), token_prefix=token[:10])
    g.db.add(project)
    g.db.commit()
    audit.record("create_project", project_id=project.id, target=name)
    # The raw token is returned exactly once. Only its hash is stored, so it
    # cannot be shown again; rotate-token issues a new one if it is lost.
    return jsonify(id=project.id, name=project.name, token=token,
                   workflow=workflow_snippet(request.host_url.rstrip("/"))), 201


@bp.post("/projects/<int:project_id>/rotate-token")
@login_required
def rotate_token(project_id: int):
    """Replace the project token; the old one stops working at once."""
    project = owned_project(project_id)
    if project is None:
        return jsonify(error="not found"), 404
    token = new_token(PROJECT_TOKEN_PREFIX)
    project.token_hash, project.token_prefix = hash_token(token), token[:10]
    g.db.commit()
    audit.record("rotate_token", project_id=project.id)
    return jsonify(token=token)


@bp.get("/projects/<int:project_id>/runs")
@login_required
def list_runs(project_id: int):
    """The 50 most recent scan runs, newest first."""
    if owned_project(project_id) is None:
        return jsonify(error="not found"), 404
    runs = (g.db.query(ScanRun).filter_by(project_id=project_id)
            .order_by(ScanRun.created_at.desc(), ScanRun.id.desc()).limit(50).all())
    return jsonify([run_summary(r) for r in runs])


@bp.get("/runs/<int:run_id>")
@login_required
def get_run(run_id: int):
    """One scan run including all its findings."""
    run = g.db.get(ScanRun, run_id)
    if run is None or owned_project(run.project_id) is None:
        return jsonify(error="not found"), 404
    return jsonify(run_summary(run) | {"findings": json.loads(run.findings_json)})


@bp.get("/audit")
@login_required
def audit_log():
    """The newest 200 audit entries that concern this user."""
    project_ids = [p.id for p in g.db.query(Project.id).filter_by(owner_id=g.user.id)]
    # Entries about the user, or about any of the user's projects (machine
    # uploads have no user id, only a project id).
    rows = (g.db.query(AuditLog)
            .filter((AuditLog.user_id == g.user.id) | (AuditLog.project_id.in_(project_ids or [-1])))
            .order_by(AuditLog.created_at.desc(), AuditLog.id.desc()).limit(200).all())
    return jsonify([{"action": r.action, "status": r.status, "target": r.target, "ip": r.ip,
                     "detail": r.detail, "at": iso(r.created_at)} for r in rows])
