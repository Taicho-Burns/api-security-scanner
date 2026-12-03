"""The Finding record that every check returns, plus severity helpers."""
from __future__ import annotations

from dataclasses import dataclass, field, asdict

# Severity levels, from most to least serious.
#   high / medium / low : a problem was found
#   pass                : the check ran and the API behaved correctly
#   info                : the check was skipped or could not reach a conclusion
SEVERITIES = ("high", "medium", "low", "pass", "info")

# Numeric rank used for sorting and for the --fail-on threshold.
SEVERITY_RANK = {"high": 3, "medium": 2, "low": 1, "pass": 0, "info": 0}


@dataclass
class Finding:
    """One result of one check. Problems, passes and skips all use this shape,
    so every output (terminal, JSON, dashboard) can treat them the same way."""
    check: str            # machine id of the check, e.g. "authentication"
    title: str            # one-line human summary
    severity: str         # one of SEVERITIES
    owasp: str            # the OWASP category this maps to
    detail: str           # what was observed
    fix: str = ""         # how to fix it (empty for pass/info)
    endpoint: str = ""    # e.g. "GET /api/account"
    confidence: str = "medium"   # high / medium / low: how sure the scanner is
    evidence: list[str] = field(default_factory=list)   # status codes, response snippets

    def to_dict(self) -> dict:
        """The finding as a plain dict."""
        # A plain dict is what json.dumps and the platform's upload expect.
        return asdict(self)


def count_by_severity(findings: list[Finding]) -> dict[str, int]:
    """{"high": 3, "medium": 1, ...}, with every severity present (0 if none)."""
    counts = {s: 0 for s in SEVERITIES}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    return counts
