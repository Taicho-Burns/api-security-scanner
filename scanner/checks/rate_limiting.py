"""Check 4 — Rate limiting (OWASP API4:2023 Unrestricted Resource Consumption).

We send a short, capped burst of identical requests and watch for HTTP 429
(Too Many Requests). Rate-limit headers are recorded as extra evidence: an API
can announce a limit that is simply higher than our small burst.

This check runs LAST (see checks/__init__.py) because a working limiter will
start refusing us, which would distort any check that ran afterwards.
"""
from __future__ import annotations

import requests

from ..config import ScanConfig
from ..findings import Finding
from ..http_client import ScanClient
from .common import TOO_MANY_REQUESTS

CHECK = "rate_limiting"
OWASP = "API4:2023 Unrestricted Resource Consumption"

# Headers that standard and common libraries use to advertise a limit.
LIMIT_HEADERS = ("ratelimit-limit", "x-ratelimit-limit", "ratelimit-policy", "retry-after")


def run(client: ScanClient, cfg: ScanConfig) -> list[Finding]:
    """Send the burst and return exactly one finding."""
    path = cfg.rate_limit_path
    if not path:
        return [Finding(CHECK, "Skipped: no endpoint configured", "info", OWASP,
                        "Set checks.rate_limiting.path in the config.")]

    endpoint = f"GET {path}"
    burst = cfg.rate_limit_requests      # already capped at RATE_LIMIT_HARD_CAP by the config
    statuses: list[int] = []             # the status code of every request in the burst
    advertised: set[str] = set()         # rate-limit headers the API sent back
    try:
        for _ in range(burst):
            r = client.get(path)
            statuses.append(r.status_code)
            # requests' header dict is case-insensitive, so lower-case names match.
            advertised |= {h for h in LIMIT_HEADERS if h in r.headers}
            if r.status_code == TOO_MANY_REQUESTS:
                break  # the limiter works; no need to keep sending
    except requests.RequestException as e:
        return [Finding(CHECK, "Could not reach endpoint", "info", OWASP,
                        f"Request failed after {len(statuses)} requests: {e}",
                        endpoint=endpoint, confidence="low")]

    sent = len(statuses)
    limited = TOO_MANY_REQUESTS in statuses
    evidence = [f"sent {sent} requests in a burst; HTTP 429 seen: {limited}"]
    if advertised:
        evidence.append("rate-limit headers present: " + ", ".join(sorted(advertised)))

    if limited:
        return [Finding(CHECK, "Rate limiting is enforced", "pass", OWASP,
                        f"The API returned HTTP 429 after {sent} rapid requests.",
                        endpoint=endpoint, confidence="high", evidence=evidence)]

    if advertised:
        # A limit exists but is higher than our capped burst: worth a look,
        # not an alarm.
        return [Finding(CHECK, "Rate limit advertised but not reached", "low", OWASP,
                        f"No 429 within {sent} requests, but the API sends rate-limit headers.",
                        fix="Confirm the limit is low enough for sensitive endpoints such as login.",
                        endpoint=endpoint, confidence="low", evidence=evidence)]

    return [Finding(CHECK, "No rate limiting observed", "medium", OWASP,
                    f"{sent} rapid requests were all accepted. Unlimited requests allow "
                    "password guessing, scraping and cost abuse.",
                    fix="Add per-client rate limiting (for example at the API gateway) and "
                        "answer 429 with a Retry-After header.",
                    endpoint=endpoint, confidence="medium", evidence=evidence)]
