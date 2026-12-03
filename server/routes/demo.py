"""Routes that exist ONLY in demo mode (python -m demo).

  GET  /demo/login?token=...           one-time link that opens the dashboard logged in
  POST /api/demo/domains/<id>/dns      add or remove a simulated DNS TXT record

server/app.py registers this blueprint only when the app is created with
DEMO_MODE=True, which only the demo launcher does, and the launcher listens on
127.0.0.1 only. A normal deployment therefore answers 404 for these paths
(tests/test_demo.py checks that).
"""
from __future__ import annotations

import hmac
import secrets
import threading

from flask import Blueprint, Flask, current_app, g, jsonify, redirect, request, session

from .. import audit
from ..models import DomainClaim, User
from ..security import hash_token, login_required, owned_project
from .agent_mode import domain_json

bp = Blueprint("demo", __name__)

# Makes "check the login token, then delete it" one atomic step, so two
# requests arriving at the same moment cannot both use the single-use link.
_login_lock = threading.Lock()


def demo_info() -> dict | None:
    """What the dashboard needs to know about demo mode (None outside it)."""
    if not current_app.config.get("DEMO_MODE"):
        return None
    return {
        "email": current_app.config.get("DEMO_EMAIL", ""),        # pre-filled on the login page
        "targets": current_app.config.get("DEMO_TARGETS", []),   # the quick "Scan" buttons
    }


def issue_login_link(app: Flask, email: str, project_id: int, base_url: str) -> str:
    """Create the one-time login link the launcher opens in the browser.

    Only the token's hash is kept (like every other secret in this project),
    and it is deleted the first time the link is used."""
    token = secrets.token_urlsafe(32)
    app.config["DEMO_LOGIN"] = {"token_hash": hash_token(token), "email": email, "project_id": project_id}
    return f"{base_url}/demo/login?token={token}"


@bp.get("/demo/login")
def demo_login():
    """Log the browser in as the demo user and open the demo project."""
    token = request.args.get("token", "")
    with _login_lock:
        pending = current_app.config.get("DEMO_LOGIN")
        # compare_digest takes the same time whether the first or the last
        # character differs, so the comparison leaks nothing through timing.
        valid = bool(pending and token and hmac.compare_digest(hash_token(token), pending["token_hash"]))
        if valid:
            current_app.config["DEMO_LOGIN"] = None   # single use
    if not valid:
        return redirect("/")   # used or wrong link: show the normal login page instead

    user = g.db.query(User).filter_by(email=pending["email"]).first()
    if user is None:
        return redirect("/")
    session.clear()
    session["uid"] = user.id
    audit.record("login", user_id=user.id, detail="one-time demo login link")
    return redirect(f"/#/project/{pending['project_id']}")


@bp.post("/api/demo/domains/<int:domain_id>/dns")
@login_required
def simulate_dns(domain_id: int):
    """Add ({"present": true}) or remove ({"present": false}) the domain's TXT
    record in the demo's simulated DNS. The dashboard then calls the normal
    Verify endpoint, so verification itself works exactly as in real use."""
    claim = g.db.get(DomainClaim, domain_id)
    if claim is None or owned_project(claim.project_id) is None:
        return jsonify(error="not found"), 404
    present = (request.get_json(silent=True) or {}).get("present", True) is not False
    records = current_app.config["SIMULATED_DNS"]
    if present:
        records[claim.host] = claim.txt_value     # as if the owner had published the record
    else:
        records.pop(claim.host, None)             # as if the record had been deleted
    audit.record("demo_dns_record_added" if present else "demo_dns_record_removed",
                 target=claim.host, project_id=claim.project_id, detail="simulated DNS (demo mode)")
    return jsonify(domain_json(claim))
