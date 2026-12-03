"""Helpers shared by the four checks."""
from __future__ import annotations

from ..findings import Finding

TOO_MANY_REQUESTS = 429   # the HTTP status an API returns when it is rate-limiting a client


def rate_limited(check: str, owasp: str, endpoint: str, evidence: list[str]) -> Finding:
    """The finding to report when the API answered 429 before the check could
    decide anything.

    Without this, a 429 would be misread (for example as "authentication
    behaviour unclear"). It usually means another scan ran a few seconds ago
    and the API's rate limiter, working correctly, is still blocking us."""
    return Finding(check, "Not tested: the API was rate-limiting the scanner", "info", owasp,
                   "The API answered 429 Too Many Requests, probably because of a scan a few "
                   "seconds ago. Wait a little and scan again.",
                   endpoint=endpoint, confidence="low", evidence=evidence)
