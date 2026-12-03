"""Check 3 — Object-level access control (OWASP API1:2023 BOLA / IDOR).

Idea: being logged in is not the same as being allowed to see everything.
Using test user A's token we request:

  * an object that belongs to A (own_id)   -> should succeed, proving the token works
  * an object that belongs to B (other_id) -> must be refused

If both succeed, the API checks *that* you are logged in but not *whose*
object you are asking for — the most common API vulnerability.
"""
from __future__ import annotations

import requests

from ..config import ScanConfig
from ..findings import Finding
from ..http_client import ScanClient
from .common import TOO_MANY_REQUESTS, rate_limited

CHECK = "access_control"
OWASP = "API1:2023 Broken Object Level Authorization"


def run(client: ScanClient, cfg: ScanConfig) -> list[Finding]:
    """Return exactly one finding describing what the two requests showed."""
    ac = cfg.access_control
    if not ac.configured:
        return [Finding(CHECK, "Skipped: access-control test not configured", "info", OWASP,
                        "Set checks.access_control.path, own_id, other_id and a test user's "
                        "token (token_env) in the config.")]

    # str.replace rather than str.format: a path may contain other braces
    # (for example "{orgId}"), which format() would treat as missing values.
    own_path = ac.path.replace("{id}", ac.own_id)
    other_path = ac.path.replace("{id}", ac.other_id)
    headers = {"Authorization": f"Bearer {ac.token}"}   # logged in as user A for both requests
    endpoint = f"GET {ac.path}"
    try:
        own = client.get(own_path, headers=headers)
        other = client.get(other_path, headers=headers)
    except requests.RequestException as e:
        return [Finding(CHECK, "Could not reach endpoint", "info", OWASP,
                        f"Request failed: {e}", endpoint=endpoint, confidence="low")]

    evidence = [f"user A -> own object {own_path}: HTTP {own.status_code}",
                f"user A -> other user's object {other_path}: HTTP {other.status_code}"]

    if TOO_MANY_REQUESTS in (own.status_code, other.status_code):
        return [rate_limited(CHECK, OWASP, endpoint, evidence)]

    if not own.ok:
        # If A cannot even read its own object, the token or ids are wrong, and
        # a refusal of B's object would prove nothing. Report it, don't guess.
        return [Finding(CHECK, "Could not confirm: test user cannot read its own object", "info",
                        OWASP, "Check the test token and object ids in the config.",
                        endpoint=endpoint, confidence="low", evidence=evidence)]

    if other.ok:
        # A's token worked for B's object: the classic BOLA / IDOR bug.
        return [Finding(CHECK, "One user can read another user's object", "high", OWASP,
                        "User A's token was accepted for user B's object. The API checks that "
                        "the caller is logged in, but not that the object belongs to them.",
                        fix="On every object lookup, compare the object's owner with the "
                            "authenticated user and return 403 or 404 when they differ.",
                        endpoint=endpoint, confidence="high", evidence=evidence)]

    if other.status_code in (401, 403, 404):
        # 404 counts as a refusal too: many APIs hide other users' objects entirely.
        return [Finding(CHECK, "Object-level access control is enforced", "pass", OWASP,
                        f"User A was refused user B's object (HTTP {other.status_code}).",
                        endpoint=endpoint, confidence="high", evidence=evidence)]

    return [Finding(CHECK, "Access-control behaviour unclear", "low", OWASP,
                    f"User B's object returned HTTP {other.status_code}; review manually.",
                    fix="Confirm users cannot read objects they do not own.",
                    endpoint=endpoint, confidence="low", evidence=evidence)]
