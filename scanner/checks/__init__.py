"""The four dynamic checks and the order they run in.

Every check module exposes the same small interface:
    CHECK              machine id, e.g. "authentication"
    OWASP              the OWASP category it maps to
    run(client, cfg)   sends its requests through `client` and returns Findings
"""
from __future__ import annotations

from ..config import ScanConfig
from ..findings import Finding
from ..http_client import BudgetExceeded, ScanClient
from . import access_control, authentication, rate_limiting, sql_injection

# Order matters: rate_limiting deliberately triggers the API's limiter, so it
# must run after every other check or they would start receiving 429s.
ALL_CHECKS = (authentication, sql_injection, access_control, rate_limiting)


def run_all(client: ScanClient, cfg: ScanConfig) -> list[Finding]:
    """Run every check in order and collect their findings."""
    findings: list[Finding] = []
    for check in ALL_CHECKS:
        try:
            findings.extend(check.run(client, cfg))
        except BudgetExceeded as e:
            # Stop cleanly instead of crashing: report what we have so far.
            findings.append(Finding(check.CHECK, "Stopped: request budget used up", "info",
                                    check.OWASP, str(e), confidence="low"))
            break
    return findings
