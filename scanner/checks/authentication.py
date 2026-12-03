"""Check 1 — Authentication (OWASP API2:2023 Broken Authentication).

Idea: an endpoint that should require login must refuse a request that carries
no credentials. We call each protected path with no Authorization header and
classify the response.
"""
from __future__ import annotations

import requests

from ..config import ScanConfig
from ..findings import Finding
from ..http_client import ScanClient
from .common import TOO_MANY_REQUESTS, rate_limited

CHECK = "authentication"                    # machine id used in reports
OWASP = "API2:2023 Broken Authentication"   # the OWASP category this check maps to


def run(client: ScanClient, cfg: ScanConfig) -> list[Finding]:
    """Return one finding per protected path (or one "skipped" finding)."""
    if not cfg.protected_paths:
        return [Finding(CHECK, "Skipped: no protected endpoints configured", "info", OWASP,
                        "Add checks.authentication.protected_paths to the config, or mark "
                        "operations with a security requirement in the OpenAPI document.")]
    return [_check_path(client, path) for path in cfg.protected_paths]


def _check_path(client: ScanClient, path: str) -> Finding:
    """Request one path without credentials and classify the answer."""
    endpoint = f"GET {path}"
    try:
        r = client.get(path)  # deliberately no credentials
    except requests.RequestException as e:
        # Connection refused, timeout, ...: we learned nothing about the API.
        return Finding(CHECK, "Could not reach endpoint", "info", OWASP,
                       f"Request failed: {e}", endpoint=endpoint, confidence="low")

    evidence = [f"{endpoint} without credentials -> HTTP {r.status_code}"]

    if r.status_code == TOO_MANY_REQUESTS:
        return rate_limited(CHECK, OWASP, endpoint, evidence)

    if r.status_code in (401, 403):
        # 401 = "who are you?", 403 = "not allowed": both refuse the anonymous caller.
        return Finding(CHECK, "Endpoint requires authentication", "pass", OWASP,
                       f"Returned {r.status_code} without credentials, as expected.",
                       endpoint=endpoint, confidence="high", evidence=evidence)

    if 300 <= r.status_code < 400:
        # Web apps often redirect anonymous users to a login page. That is a
        # form of protection, but an API should answer 401 instead, so we flag
        # it softly and let a human confirm.
        return Finding(CHECK, "Endpoint redirects unauthenticated callers", "low", OWASP,
                       f"Returned {r.status_code} (redirect to {r.headers.get('Location', '?')}).",
                       fix="APIs should return 401 for a missing token rather than redirecting.",
                       endpoint=endpoint, confidence="low", evidence=evidence)

    if 200 <= r.status_code < 300 and r.content.strip():
        # A success status AND a non-empty body is the strong signal: data was
        # handed to an anonymous caller. A 204/empty body alone is ambiguous.
        return Finding(CHECK, "Protected data returned without authentication", "high", OWASP,
                       "The endpoint answered with data even though no credentials were sent.",
                       fix="Require a valid token on this endpoint and return 401 when it is missing.",
                       endpoint=endpoint, confidence="high",
                       evidence=evidence + [f"body starts with: {r.text[:120]!r}"])

    # Anything else (404, 500, an empty 200 ...) cannot be judged automatically.
    return Finding(CHECK, "Authentication behaviour unclear", "low", OWASP,
                   f"Unexpected status {r.status_code}; review manually.",
                   fix="Confirm the endpoint rejects requests without a valid token.",
                   endpoint=endpoint, confidence="low", evidence=evidence)
