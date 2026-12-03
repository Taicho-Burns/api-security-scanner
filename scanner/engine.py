"""Run one complete scan. This is the shared core used by all three ways of
scanning: the command line (cli.py), the agent (agent/agent.py) and the
one-command demo (demo/launcher.py), so they always behave the same.

The target guard is NOT called here on purpose: each caller decides which
verifier applies (none in CI mode, the platform in agent mode) and must run
the guard before calling run_scan().
"""
from __future__ import annotations

from collections.abc import Callable

from . import checks, report
from .config import ScanConfig, fill_from_openapi
from .findings import Finding
from .http_client import ScanClient
from .openapi_check import analyze_openapi, discover_targets, load_spec


def run_scan(cfg: ScanConfig, warn: Callable[[str], None] = print) -> tuple[list[Finding], dict]:
    """Scan cfg.target and return (findings, report).

    `warn` receives non-fatal problems, such as an unreadable OpenAPI file:
    the scan then simply continues without the static check."""
    static_findings: list[Finding] = []
    if cfg.openapi:
        try:
            spec = load_spec(cfg.openapi)
            static_findings = analyze_openapi(spec)
            # Endpoints from the OpenAPI document fill checks the config left empty.
            fill_from_openapi(cfg, discover_targets(spec))
        except Exception as e:  # noqa: BLE001 - a broken OpenAPI file must never stop the scan itself
            warn(f"warning: could not use the OpenAPI file {cfg.openapi}: {e}")

    client = ScanClient(cfg.target, max_requests=cfg.max_requests)
    try:
        findings = checks.run_all(client, cfg) + static_findings
    finally:
        client.close()   # always release the connection, even if a check crashed
    return findings, report.build_report(cfg.target, findings, client.sent)


def no_check_ran(findings: list[Finding]) -> bool:
    """True when no dynamic check reached a real result.

    Every finding being "info" (skipped / could not reach) usually means the
    API is not running or the config is wrong. Such a scan must be reported
    as an error, never as a green build. The static OpenAPI findings do not
    count, because they never talk to the API."""
    return not any(f.severity != "info" for f in findings if f.check != "openapi")
