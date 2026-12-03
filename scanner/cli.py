"""Command-line interface.

    python -m scanner --config apiscan.yml --target http://localhost:8000

Optional: send results to the platform dashboard. The token is read from the
SCANNER_TOKEN environment variable, never from a command-line flag, so it does
not end up in shell history or in the process list.

    SCANNER_TOKEN=scn_... python -m scanner --config apiscan.yml --platform http://localhost:5000

Exit codes: 0 = passed, 1 = a finding at or above --fail-on, 2 = refused or bad input.
"""
from __future__ import annotations

import argparse
import os
import sys

from . import report
from .config import ConfigError, load_config
from .engine import no_check_ran, run_scan
from .guard import TargetError, check_target_allowed
from .platform_client import PlatformClient


def build_parser() -> argparse.ArgumentParser:
    """The command-line flags. Every flag is optional; most come from the config file."""
    p = argparse.ArgumentParser(prog="python -m scanner",
                                description="Scan an API you control for common security weaknesses.")
    p.add_argument("--config", help="Scan config file (YAML or JSON), e.g. apiscan.yml")
    p.add_argument("--target", help="Base URL of the API; overrides the config file")
    p.add_argument("--openapi", help="OpenAPI file; overrides the config file")
    p.add_argument("--fail-on", choices=["high", "medium", "low"],
                   help="Lowest severity that fails the build (default: high)")
    p.add_argument("--platform", help="Platform URL to upload results to, e.g. http://localhost:5000")
    p.add_argument("--json-out", help="Also write the JSON report to this file")
    p.add_argument("--no-color", action="store_true", help="Plain text output")
    return p


def main(argv: list[str] | None = None) -> int:
    """Run one scan from the command line and return the process exit code."""
    args = build_parser().parse_args(argv)
    report.make_console_safe()
    # Status messages go to stderr, the report itself to stdout, so
    # `python -m scanner ... > report.txt` saves only the report.
    err = lambda msg: print(msg, file=sys.stderr)  # noqa: E731 - tiny local helper

    try:
        cfg = load_config(args.config)
    except ConfigError as e:
        err(f"Config error: {e}")
        return 2
    # Command-line flags override the file, so one config can serve several targets.
    cfg.target = args.target or cfg.target
    cfg.openapi = args.openapi or cfg.openapi
    cfg.fail_on = args.fail_on or cfg.fail_on
    if not cfg.target:
        err("No target: pass --target or set 'target' in the config file.")
        return 2

    token = os.environ.get("SCANNER_TOKEN", "")
    platform = PlatformClient(args.platform, token) if args.platform and token else None
    if args.platform and not token:
        err("warning: --platform given but SCANNER_TOKEN is not set; results will not be uploaded.")

    # The safety gate runs before any request is sent. Public hosts are only
    # allowed when the platform confirms the domain is verified.
    try:
        reason = check_target_allowed(cfg.target, verifier=platform.is_target_verified if platform else None)
    except TargetError as e:
        err(f"REFUSED: {e}")
        return 2
    err(f"Target allowed: {reason}")

    findings, rep = run_scan(cfg, warn=err)
    # Colour codes only when printing to a real terminal, never into a file.
    print(report.to_text(rep, color=not args.no_color and sys.stdout.isatty()))

    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as fh:
            fh.write(report.to_json(rep))
    # GitHub Actions shows anything written to this file on the run's summary page.
    summary_file = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_file:
        with open(summary_file, "a", encoding="utf-8") as fh:
            fh.write(report.to_markdown(rep))

    if platform:
        try:
            r = platform.upload_report(rep)
            err(f"Uploaded to platform: HTTP {r.status_code}")
        except Exception as e:  # noqa: BLE001 - an upload failure must not hide the scan result
            err(f"warning: upload failed: {e}")

    # A scan where no dynamic check produced a real result (target down, or
    # nothing configured) must not look like a green build.
    if no_check_ran(findings):
        err("\nResult: ERROR — no check could run. Is the API running and the config correct?")
        return 2

    code = report.exit_code(findings, cfg.fail_on)
    err(f"\nResult: {'FAILED' if code else 'PASSED'} (fail-on: {cfg.fail_on})")
    return code


if __name__ == "__main__":
    raise SystemExit(main())
