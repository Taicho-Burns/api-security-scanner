"""Phase 2 (agent mode), dashboard side: domains, agent keys, and scan jobs."""
from __future__ import annotations

import re
import secrets

from flask import Blueprint, current_app, g, jsonify, request

from scanner.guard import TargetError, is_loopback_or_private, parse_target

from .. import audit
from ..dns_verify import txt_record_matches
from ..models import AgentKey, DomainClaim, ScanJob, iso, utcnow
from ..security import AGENT_KEY_PREFIX, hash_token, login_required, new_token, owned_project

bp = Blueprint("agent_mode", __name__, url_prefix="/api")

# A hostname: dot-separated labels of letters, digits and hyphens.
HOST_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


def _simulated_dns() -> dict[str, str] | None:
    """The demo's simulated TXT records, or None outside demo mode."""
    return current_app.config.get("SIMULATED_DNS")


def check_txt(claim: DomainClaim) -> tuple[bool, str]:
    """Look up the claim's TXT record (real DNS, or the demo's simulated records)."""
    return txt_record_matches(claim.host, claim.txt_value, simulated=_simulated_dns())


def domain_json(d: DomainClaim) -> dict:
    """A domain claim as the dashboard sees it."""
    return {"id": d.id, "host": d.host, "txt_name": d.host, "txt_value": d.txt_value,
            "verified": d.verified, "verified_at": iso(d.verified_at),
            "last_checked_at": iso(d.last_checked_at),
            # Demo mode only: whether the simulated DNS currently holds this record.
            "simulated": d.host in (_simulated_dns() or {})}


def job_json(j: ScanJob) -> dict:
    """A scan job as the dashboard sees it (error explains a failed job)."""
    return {"id": j.id, "target": j.target, "status": j.status, "error": j.error or "",
            "created_at": iso(j.created_at), "started_at": iso(j.started_at),
            "finished_at": iso(j.finished_at)}


def recheck_domain(claim: DomainClaim) -> bool:
    """Look the TXT record up again and update the claim. Called before every
    job, so removing the record (domain sold, staff left) revokes access."""
    ok, why = check_txt(claim)
    claim.last_checked_at = utcnow()
    if claim.verified and not ok:
        claim.verified = False   # revoked: a new Verify is needed once the record is back
        audit.record("domain_revoked", status="revoked", target=claim.host,
                     project_id=claim.project_id, detail=why)
    g.db.commit()
    return ok


# ---------------------------------------------------------------- domains
@bp.get("/projects/<int:project_id>/domains")
@login_required
def list_domains(project_id: int):
    """All domains the project has claimed."""
    if owned_project(project_id) is None:
        return jsonify(error="not found"), 404
    claims = g.db.query(DomainClaim).filter_by(project_id=project_id).order_by(DomainClaim.id).all()
    return jsonify([domain_json(d) for d in claims])


@bp.post("/projects/<int:project_id>/domains")
@login_required
def add_domain(project_id: int):
    """Claim a domain: creates the random challenge the owner must publish."""
    if owned_project(project_id) is None:
        return jsonify(error="not found"), 404
    # Normalise: "API.Example.com." and "api.example.com" are the same host.
    host = str((request.get_json(silent=True) or {}).get("host", "")).strip().lower().rstrip(".")
    if not HOST_RE.match(host):
        return jsonify(error="Enter a domain name such as api.example.com (no http://, no path)."), 400
    existing = g.db.query(DomainClaim).filter_by(project_id=project_id, host=host).first()
    if existing:
        return jsonify(domain_json(existing)), 200   # adding twice is harmless: same challenge
    claim = DomainClaim(project_id=project_id, host=host, challenge=secrets.token_urlsafe(24))
    g.db.add(claim)
    g.db.commit()
    audit.record("domain_added", target=host, project_id=project_id)
    return jsonify(domain_json(claim)), 201


@bp.post("/domains/<int:domain_id>/verify")
@login_required
def verify_domain(domain_id: int):
    """Look up the TXT record now and store the result."""
    claim = g.db.get(DomainClaim, domain_id)
    if claim is None or owned_project(claim.project_id) is None:
        return jsonify(error="not found"), 404
    ok, why = check_txt(claim)
    claim.verified, claim.last_checked_at = ok, utcnow()
    claim.verified_at = utcnow() if ok else claim.verified_at
    g.db.commit()
    audit.record("domain_verify", status="ok" if ok else "failed", target=claim.host,
                 project_id=claim.project_id, detail=why)
    return jsonify(domain_json(claim) | {"detail": why})


# ---------------------------------------------------------------- agent keys
@bp.get("/projects/<int:project_id>/agent-keys")
@login_required
def list_agent_keys(project_id: int):
    """The project's agent keys (never the keys themselves, only their prefixes)."""
    if owned_project(project_id) is None:
        return jsonify(error="not found"), 404
    keys = g.db.query(AgentKey).filter_by(project_id=project_id).order_by(AgentKey.id).all()
    return jsonify([{"id": k.id, "name": k.name, "prefix": k.key_prefix, "revoked": k.revoked,
                     "last_seen_at": iso(k.last_seen_at), "created_at": iso(k.created_at)} for k in keys])


@bp.post("/projects/<int:project_id>/agent-keys")
@login_required
def create_agent_key(project_id: int):
    """Create a key and return it once; only its hash is stored."""
    if owned_project(project_id) is None:
        return jsonify(error="not found"), 404
    name = str((request.get_json(silent=True) or {}).get("name", "")).strip()[:80] or "agent"
    key = new_token(AGENT_KEY_PREFIX)
    g.db.add(AgentKey(project_id=project_id, name=name, key_hash=hash_token(key), key_prefix=key[:10]))
    g.db.commit()
    audit.record("agent_key_created", project_id=project_id, target=name)
    return jsonify(agent_key=key), 201   # shown once, like the project token


@bp.post("/agent-keys/<int:key_id>/revoke")
@login_required
def revoke_agent_key(key_id: int):
    """Switch a key off. Agents using it get 401 from then on."""
    key = g.db.get(AgentKey, key_id)
    if key is None or owned_project(key.project_id) is None:
        return jsonify(error="not found"), 404
    key.revoked = True
    g.db.commit()
    audit.record("agent_key_revoked", project_id=key.project_id, target=key.name)
    return jsonify(status="revoked")


# ---------------------------------------------------------------- jobs
@bp.get("/projects/<int:project_id>/jobs")
@login_required
def list_jobs(project_id: int):
    """The 20 most recent jobs, newest first (the dashboard polls this)."""
    if owned_project(project_id) is None:
        return jsonify(error="not found"), 404
    jobs = (g.db.query(ScanJob).filter_by(project_id=project_id)
            .order_by(ScanJob.id.desc()).limit(20).all())
    return jsonify([job_json(j) for j in jobs])


@bp.post("/projects/<int:project_id>/jobs")
@login_required
def queue_job(project_id: int):
    """Queue a scan for the project's agents, after checking the target is allowed."""
    if owned_project(project_id) is None:
        return jsonify(error="not found"), 404
    target = str((request.get_json(silent=True) or {}).get("target", "")).strip()
    try:
        _scheme, host = parse_target(target)
    except TargetError as e:
        return jsonify(error=str(e)), 400

    # A local target is the agent's own machine or network: always allowed.
    # A public host needs a verified domain AND a TXT record that is still there.
    if not is_loopback_or_private(host):
        claim = g.db.query(DomainClaim).filter_by(project_id=project_id, host=host, verified=True).first()
        if claim is None or not recheck_domain(claim):
            audit.record("job_refused", status="refused", target=target, project_id=project_id)
            return jsonify(error=f"{host} is not verified for this project. Verify the domain first."), 403

    job = ScanJob(project_id=project_id, target=target)
    g.db.add(job)
    g.db.commit()
    audit.record("job_queued", target=target, project_id=project_id)
    return jsonify(job_json(job)), 201
