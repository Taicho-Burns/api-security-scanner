"""Endpoints called by the CI scanner and by agents (bearer-token auth, no cookies)."""
from __future__ import annotations

import json

from flask import Blueprint, g, jsonify, request
from sqlalchemy import update

from scanner.guard import TargetError, is_loopback_or_private, parse_target

from .. import audit
from ..models import DomainClaim, ScanJob, ScanRun, utcnow
from ..security import authenticate_machine
from .agent_mode import recheck_domain

bp = Blueprint("machine", __name__, url_prefix="/api")

MAX_FINDINGS = 500
SEVERITY_FIELDS = ("high", "medium", "low", "pass", "info")


@bp.get("/scanner/verify-target")
def verify_target():
    """Asked by the scanner before it touches a public host. The live TXT
    record is checked on every call (not just the stored flag)."""
    ident = authenticate_machine()
    if ident is None:
        return jsonify(allowed=False, error="invalid token"), 401
    host = request.args.get("host", "").strip().lower()
    if not host:
        return jsonify(allowed=False, error="host is required"), 400
    if is_loopback_or_private(host):
        return jsonify(allowed=True, reason="local target")
    claim = (g.db.query(DomainClaim)
             .filter_by(project_id=ident.project.id, host=host, verified=True).first())
    allowed = bool(claim) and recheck_domain(claim)
    audit.record("verify_target", status="ok" if allowed else "refused", target=host,
                 project_id=ident.project.id)
    return jsonify(allowed=allowed)


@bp.post("/scanner/results")
def upload_results():
    """Store one scan report (from a CI scanner or an agent)."""
    ident = authenticate_machine()
    if ident is None:
        return jsonify(error="invalid token"), 401
    project = ident.project
    data = request.get_json(silent=True) or {}

    target = str(data.get("target", ""))
    try:
        _scheme, host = parse_target(target)
    except TargetError as e:
        return jsonify(error=str(e)), 400
    # Results are only stored for targets the project may scan. This keeps the
    # dashboard from ever becoming a collection of scans of other people's APIs.
    if not is_loopback_or_private(host):
        claim = g.db.query(DomainClaim).filter_by(project_id=project.id, host=host, verified=True).first()
        if claim is None:
            audit.record("results_refused", status="refused", target=target,
                         project_id=project.id, detail="host not verified")
            return jsonify(error="target is not verified for this project"), 403

    findings = data.get("findings")
    summary = data.get("summary")
    if not isinstance(findings, list) or not isinstance(summary, dict) or len(findings) > MAX_FINDINGS:
        return jsonify(error="malformed report"), 400
    try:
        # max(0, ...): negative counts from a broken or hostile client become 0.
        counts = {k: max(0, int(summary.get(k, 0) or 0)) for k in SEVERITY_FIELDS}
        requests_sent = int(data.get("requests_sent", 0) or 0)
        job_id = int(data["job_id"]) if data.get("job_id") is not None else None
    except (TypeError, ValueError):
        return jsonify(error="malformed report"), 400

    # An agent reports the job it was working on; close that job. Only the
    # agent that claimed the job may close it, and only while it is running,
    # so a job cannot be closed twice or by a CI token.
    job = None
    if job_id is not None:
        job = g.db.get(ScanJob, job_id)
        if job is None or job.project_id != project.id or job.target != target:
            return jsonify(error="unknown job for this project/target"), 400
        if ident.agent_key is None or job.agent_key_id != ident.agent_key.id or job.status != "running":
            return jsonify(error="this job is not running for this agent"), 409
        job.status, job.finished_at = "done", utcnow()

    run = ScanRun(project_id=project.id, job_id=job.id if job else None, mode=ident.mode,
                  target=target, commit=str(data.get("commit", ""))[:40],
                  branch=str(data.get("branch", ""))[:120],
                  high=counts["high"], medium=counts["medium"], low=counts["low"],
                  passed=counts["pass"], info=counts["info"],
                  requests_sent=requests_sent,
                  findings_json=json.dumps(findings))   # stored as sent; shown escaped by React
    g.db.add(run)
    g.db.commit()
    audit.record("results_stored", target=target, project_id=project.id,
                 detail=f"{ident.mode}: {counts['high']} high / {counts['medium']} medium")
    return jsonify(status="stored", run_id=run.id), 201


@bp.get("/agent/next-job")
def next_job():
    """An agent polls here. Claims the oldest queued job of its project."""
    ident = authenticate_machine()
    if ident is None or ident.agent_key is None:
        return jsonify(error="agent key required"), 401

    candidate = (g.db.query(ScanJob).filter_by(project_id=ident.project.id, status="queued")
                 .order_by(ScanJob.id).first())
    if candidate is None:
        return jsonify(job=None)

    # Claim it with a conditional UPDATE (... WHERE status = 'queued'). If two
    # agents poll at the same moment, only one UPDATE changes a row; the other
    # sees rowcount 0 and gets no job, so a job is never run twice.
    claimed = g.db.execute(
        update(ScanJob)
        .where(ScanJob.id == candidate.id, ScanJob.status == "queued")
        .values(status="running", started_at=utcnow(), agent_key_id=ident.agent_key.id)
    ).rowcount
    g.db.commit()
    if not claimed:
        return jsonify(job=None)
    return jsonify(job={"id": candidate.id, "target": candidate.target})


@bp.post("/agent/jobs/<int:job_id>/fail")
def fail_job(job_id: int):
    """An agent reports that it could not finish a job (refused, crashed, API down)."""
    ident = authenticate_machine()
    if ident is None or ident.agent_key is None:
        return jsonify(error="agent key required"), 401
    job = g.db.get(ScanJob, job_id)
    if job is None or job.project_id != ident.project.id:
        return jsonify(error="not found"), 404
    if job.agent_key_id != ident.agent_key.id or job.status != "running":
        return jsonify(error="this job is not running for this agent"), 409
    reason = str((request.get_json(silent=True) or {}).get("reason", ""))[:500]
    job.status, job.finished_at, job.error = "failed", utcnow(), reason
    g.db.commit()
    audit.record("job_failed", status="failed", target=job.target,
                 project_id=job.project_id, detail=reason)
    return jsonify(status="failed")
