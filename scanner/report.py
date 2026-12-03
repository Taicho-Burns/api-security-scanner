"""Turn findings into output: terminal text, JSON, a GitHub job summary, and
the process exit code that decides whether a CI build passes."""
from __future__ import annotations

import json
import os
import sys

from .findings import SEVERITY_RANK, Finding, count_by_severity


def make_console_safe() -> None:
    """Never crash because the console cannot show a character.

    When output is redirected to a file or a pipe on Windows, Python encodes it with
    the legacy code page (cp932 on Japanese Windows), which has no "—", "·" or emoji.
    Without this, the report would stop halfway with a UnicodeEncodeError and the scan
    would end with exit code 1 even when nothing was found. Characters the console
    cannot encode are shown as "?" instead."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)   # absent on some test doubles
        if reconfigure is not None:
            reconfigure(errors="replace")


# ANSI colour codes for the terminal report (red, yellow, cyan, green, grey).
_COLOR = {"high": "\033[31m", "medium": "\033[33m", "low": "\033[36m",
          "pass": "\033[32m", "info": "\033[90m"}
_RESET = "\033[0m"
# Coloured circles for the GitHub job summary, where ANSI codes do not work.
_ICON = {"high": "🔴", "medium": "🟠", "low": "🔵", "pass": "🟢", "info": "⚪"}


def sort_findings(findings: list[Finding]) -> list[Finding]:
    """Findings ordered from most to least severe."""
    # Most severe first; Python's sort is stable, so checks keep their order
    # within the same severity.
    return sorted(findings, key=lambda f: -SEVERITY_RANK.get(f.severity, 0))


def build_report(target: str, findings: list[Finding], requests_sent: int) -> dict:
    """The JSON-ready report: what the CLI saves, prints and uploads to the platform."""
    report = {
        "target": target,
        "summary": count_by_severity(findings),
        "requests_sent": requests_sent,
        "findings": [f.to_dict() for f in sort_findings(findings)],
    }
    # Inside GitHub Actions, record which commit was scanned so the dashboard
    # can show "main @ 3f2a1c9".
    if os.environ.get("GITHUB_SHA"):
        report["commit"] = os.environ["GITHUB_SHA"][:7]
        report["branch"] = os.environ.get("GITHUB_REF_NAME", "")
    return report


def to_json(report: dict) -> str:
    """The report as pretty-printed JSON text."""
    # ensure_ascii=False keeps non-English text readable; the file is written as UTF-8.
    return json.dumps(report, indent=2, ensure_ascii=False)


def to_text(report: dict, color: bool = True) -> str:
    """The human-readable report printed in the terminal."""
    lines = [f"API Security Scanner — {report['target']}", "=" * 64]
    for f in report["findings"]:
        tag = f["severity"].upper()
        if color:
            tag = f"{_COLOR[f['severity']]}{tag}{_RESET}"
        where = f"  [{f['endpoint']}]" if f["endpoint"] else ""
        lines.append(f"[{tag}] {f['title']}{where}")
        lines.append(f"    {f['check']} · {f['owasp']} · confidence: {f['confidence']}")
        lines.append(f"    {f['detail']}")
        if f["fix"]:
            lines.append(f"    Fix: {f['fix']}")
        lines.extend(f"      - {e}" for e in f["evidence"])
        lines.append("")   # blank line between findings
    s = report["summary"]
    lines.append("-" * 64)
    lines.append(f"Summary: {s['high']} high, {s['medium']} medium, {s['low']} low, "
                 f"{s['pass']} passed, {s['info']} info  ({report['requests_sent']} requests sent)")
    return "\n".join(lines)


def to_markdown(report: dict) -> str:
    """Markdown for the GitHub Actions job summary page."""
    s = report["summary"]
    out = [f"## API Security Scanner — `{report['target']}`", "",
           f"**{s['high']} high · {s['medium']} medium · {s['low']} low · "
           f"{s['pass']} passed · {s['info']} info**", "",
           "| | Finding | Endpoint | OWASP |", "|---|---|---|---|"]
    for f in report["findings"]:
        out.append(f"| {_ICON[f['severity']]} {f['severity']} | {f['title']} | "
                   f"`{f['endpoint'] or '-'}` | {f['owasp']} |")
    return "\n".join(out) + "\n"


def exit_code(findings: list[Finding], fail_on: str = "high") -> int:
    """0 = build passes, 1 = at least one finding at or above `fail_on`."""
    threshold = SEVERITY_RANK[fail_on]
    # default=0: an empty list has no worst finding, so it passes.
    worst = max((SEVERITY_RANK.get(f.severity, 0) for f in findings), default=0)
    return 1 if worst >= threshold else 0
