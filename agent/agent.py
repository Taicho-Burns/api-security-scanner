"""Phase 2 agent: runs on the API owner's own machine.

Loop:  ask the platform for a job  ->  scan the job's target locally  ->  upload the report.

All connections go OUT from the agent to the platform (HTTPS polling), so the
owner never opens an inbound firewall port, and the scan traffic leaves the
owner's own machine and IP address — the platform itself never scans anything.

    PowerShell:  $env:AGENT_KEY="agt_..."
    macOS/Linux: export AGENT_KEY=agt_...
    python -m agent --platform http://127.0.0.1:5000 --config apiscan.yml

The key is read from the environment, not a flag, so it does not show up in
the process list or shell history.
"""
from __future__ import annotations

import argparse
import os
import time
from collections.abc import Callable

import requests

from scanner import report
from scanner.config import ConfigError, load_config
from scanner.engine import no_check_ran, run_scan
from scanner.guard import TargetError, check_target_allowed
from scanner.platform_client import PlatformClient

# Wait times after errors grow 5s, 10s, 20s ... up to 5 minutes, so an agent
# whose platform is down does not hammer it with retries.
MAX_BACKOFF = 300.0


def run_job(platform: PlatformClient, config_path: str | None, job: dict,
            log: Callable[[str], None] = print) -> str:
    """Scan one job's target and report back. Returns "done" or "failed".

    Never raises for a problem with the scan itself: every failure is
    reported to the platform as a failed job (with the reason), so a job can
    never hang in "running" and a long-running agent keeps working."""
    job_id, target = job["id"], job["target"]

    def fail(reason: str) -> str:
        """Log the reason, report the job as failed, and return "failed"."""
        log(f"  job #{job_id}: failed: {reason}")
        platform.fail_job(job_id, reason)
        return "failed"

    try:
        cfg = load_config(config_path)   # re-read every time, so edits apply without a restart
    except ConfigError as e:
        return fail(f"agent config error: {e}")
    cfg.target = target   # the job decides WHAT to scan; the local config says HOW

    # The agent applies the same gate as the CLI. The platform already checked
    # the domain when the job was queued, but the agent does not blindly trust
    # the server: it re-asks before sending any request.
    try:
        reason = check_target_allowed(target, verifier=platform.is_target_verified)
    except TargetError as e:
        return fail(f"refused by agent: {e}")

    log(f"  job #{job_id}: scanning {target} ({reason})")
    try:
        findings, rep = run_scan(cfg, warn=log)
    except Exception as e:  # noqa: BLE001 - any crash becomes a failed job, not a dead agent
        return fail(f"scan crashed: {e.__class__.__name__}: {e}")

    # Same rule as the CLI: if no check reached a result, the API was most
    # likely not running. Report that clearly instead of storing an empty scan.
    if no_check_ran(findings):
        return fail("no check could run: is the API running at this address?")

    resp = platform.upload_report(rep, job_id=job_id)
    if resp.status_code != 201:
        return fail(f"the platform did not accept the report (HTTP {resp.status_code})")
    s = rep["summary"]
    log(f"  job #{job_id}: {s['high']} high / {s['medium']} medium / {s['pass']} passed "
        f"-> uploaded (HTTP {resp.status_code})")
    return "done"


def poll_forever(platform: PlatformClient, config_path: str | None, interval: float, once: bool) -> int:
    """Poll for jobs until stopped. Returns the process exit code."""
    backoff = interval
    while True:
        try:
            job = platform.next_job()
            backoff = interval                       # success: back to the normal pace
            if job:
                run_job(platform, config_path, job)
        except requests.HTTPError as e:
            if e.response is not None and e.response.status_code == 401:
                # Retrying with a wrong or revoked key can never succeed.
                print("The platform rejected the agent key (wrong or revoked). Stopping.")
                return 1
            print(f"platform error: {e}")
            backoff = min(backoff * 2, MAX_BACKOFF)
        except requests.RequestException as e:
            print(f"cannot reach the platform: {e.__class__.__name__}; retrying in {backoff:.0f}s")
            backoff = min(backoff * 2, MAX_BACKOFF)
        if once:
            return 0
        time.sleep(backoff)


def main(argv: list[str] | None = None) -> int:
    """`python -m agent`: check the setup, then poll until Ctrl+C."""
    p = argparse.ArgumentParser(prog="python -m agent", description="API Security Scanner — agent (Phase 2)")
    p.add_argument("--platform", required=True, help="Platform URL, e.g. https://scanner.example.com")
    p.add_argument("--config", help="Local scan config (apiscan.yml): endpoints and test-user token")
    p.add_argument("--interval", type=float, default=5.0, help="Seconds between polls (default 5)")
    p.add_argument("--once", action="store_true", help="Poll once and exit (for testing)")
    args = p.parse_args(argv)
    report.make_console_safe()   # the agent is often run with its output sent to a log file

    key = os.environ.get("AGENT_KEY", "")
    if not key:
        print("Set the AGENT_KEY environment variable first (create a key on the dashboard).")
        return 2
    try:
        load_config(args.config)   # fail fast on a broken config, before polling
    except ConfigError as e:
        print(f"Config error: {e}")
        return 2

    print(f"Agent started: polling {args.platform} every {args.interval:.0f}s (Ctrl+C to stop)")
    try:
        return poll_forever(PlatformClient(args.platform, key), args.config, args.interval, args.once)
    except KeyboardInterrupt:
        print("Agent stopped.")
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
