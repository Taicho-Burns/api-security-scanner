"""Check 2 — SQL injection (OWASP A05:2025 Injection).

We never send anything that could change data. Three read-only probes are
compared against a harmless baseline request:

  quote   "'"                     unbalanced quote: breaks a string literal
  true    "' OR '1'='1' -- "      always-true condition
  false   "zzno' AND '1'='2' -- " always-false condition

Two independent signals mean "user input is reaching the SQL text":

  * error-based   a database error message appears in a probe response but
                  not in the baseline response;
  * boolean-based the always-true probe returns clearly more data than the
                  always-false probe. With a parameterised query both probes
                  are just odd strings that match nothing, so their responses
                  look the same and this signal stays quiet.
"""
from __future__ import annotations

import requests

from ..config import InjectionEndpoint, ScanConfig
from ..findings import Finding
from ..http_client import ScanClient
from .common import TOO_MANY_REQUESTS, rate_limited

CHECK = "sql_injection"
OWASP = "A05:2025 Injection"
FIX = ("Use parameterised queries or an ORM, never build SQL by joining strings, "
       "and return a generic error message to the client.")

# The probe strings, by name. None of them can modify or delete data: they
# only change whether a WHERE condition is true, or break the SQL syntax.
PROBES = {
    "quote": "'",
    "true": "' OR '1'='1' -- ",
    "false": "zzno' AND '1'='2' -- ",
}

# Lower-case fragments of error messages from common databases and drivers.
DB_ERROR_SIGNATURES = (
    "sql syntax", "syntax error", "sqlite3.", "unrecognized token", "unterminated",
    "psycopg2", "pg::", "sqlstate", "unclosed quotation", "quoted string not",
    "ora-0", "mysql_fetch", "you have an error in your sql", "odbc", "sql error",
)

# The always-true response must be at least this many bytes longer than the
# always-false one before we call it a boolean-based difference. A small
# threshold avoids noise from things like a request id echoed in the body.
BOOLEAN_MIN_DIFF = 10


def run(client: ScanClient, cfg: ScanConfig) -> list[Finding]:
    """Return one finding per configured endpoint (or one "skipped" finding)."""
    if not cfg.injection_endpoints:
        return [Finding(CHECK, "Skipped: no endpoints with parameters configured", "info", OWASP,
                        "Add checks.sql_injection.endpoints (path + param) to the config.")]
    return [_check_endpoint(client, ep) for ep in cfg.injection_endpoints]


def _db_error(body: str) -> str | None:
    """The first database error signature found in a response body, or None."""
    lowered = body.lower()
    return next((sig for sig in DB_ERROR_SIGNATURES if sig in lowered), None)


def _check_endpoint(client: ScanClient, ep: InjectionEndpoint) -> Finding:
    """Send the baseline and the three probes to one endpoint and compare."""
    endpoint = f"GET {ep.path}?{ep.param}="
    try:
        baseline = client.get(ep.path, params={ep.param: "ping"})
        # Send each probe exactly once and keep the responses: both signals
        # below are computed from the same three responses.
        responses = {name: client.get(ep.path, params={ep.param: value})
                     for name, value in PROBES.items()}
    except requests.RequestException as e:
        return Finding(CHECK, "Could not reach endpoint", "info", OWASP,
                       f"Request failed: {e}", endpoint=endpoint, confidence="low")

    evidence = [f"baseline '{ep.param}=ping' -> HTTP {baseline.status_code}"]

    # If the API rate-limited any of the four requests, the responses cannot
    # be compared: two identical "429" bodies would look like a false "pass".
    if any(r.status_code == TOO_MANY_REQUESTS for r in (baseline, *responses.values())):
        return rate_limited(CHECK, OWASP, endpoint, evidence)

    baseline_error = _db_error(baseline.text)

    # Signal 1: error-based. Ignore signatures already present in the baseline
    # (for example an API whose normal output mentions "syntax error").
    for name, resp in responses.items():
        sig = _db_error(resp.text)
        if sig and sig != baseline_error:
            evidence.append(f"probe {PROBES[name]!r} -> HTTP {resp.status_code}, "
                            f"database error text {sig!r}")
            return Finding(CHECK, "Database error leaked by a crafted input", "high", OWASP,
                           "A read-only probe made the API return a database error message, "
                           "which shows the input is placed directly into a SQL query.",
                           fix=FIX, endpoint=endpoint, confidence="high", evidence=evidence)

    # Signal 2: boolean-based. Only meaningful when both probes succeeded.
    r_true, r_false = responses["true"], responses["false"]
    len_true, len_false = len(r_true.content), len(r_false.content)
    evidence.append(f"always-true -> {len_true} bytes, always-false -> {len_false} bytes")
    if r_true.ok and r_false.ok and len_true - len_false >= BOOLEAN_MIN_DIFF:
        return Finding(CHECK, "Input changes the query result (boolean-based)", "high", OWASP,
                       "An always-true condition returned clearly more data than an always-false "
                       "one, so the input is changing the logic of the SQL query.",
                       fix=FIX, endpoint=endpoint, confidence="medium", evidence=evidence)

    # No signal. Worded carefully: a scanner can show a problem exists, but it
    # cannot prove that none exists.
    return Finding(CHECK, "No SQL injection signal", "pass", OWASP,
                   "Read-only probes caused no database errors and no boolean-based difference. "
                   "This does not prove the endpoint is injection-free.",
                   endpoint=endpoint, confidence="medium", evidence=evidence)
