"""Domain ownership check: does `host` publish our challenge in a DNS TXT record?

Only someone who controls a domain's DNS settings can add a TXT record to it,
so finding the random challenge there proves control of the domain. This is
the same idea as Let's Encrypt's DNS-01 challenge.

Two ways to simulate DNS, for demos and tests without a real domain:
  * the DEMO_TXT environment variable (used by the tests):
        DEMO_TXT="api.demo.example=apiscanner-verify=abc123;other.example=..."
  * the `simulated` records passed in by the caller, which the dashboard's
    "Add the TXT record for me (demo)" button fills in demo mode.
"""
from __future__ import annotations

import os


def txt_record_matches(host: str, expected: str, simulated: dict[str, str] | None = None) -> tuple[bool, str]:
    """Return (matched, explanation)."""
    # Demo mode's simulated records come first. A host that is not in them
    # falls through to the checks below, so real domains still work in the demo.
    if simulated and host in simulated:
        if simulated[host] == expected:
            return True, "matched the simulated DNS record (demo mode)"
        return False, "the simulated DNS record has a different value (demo mode)"

    demo = os.environ.get("DEMO_TXT")
    if demo:
        for entry in demo.split(";"):
            name, _, value = entry.partition("=")   # split on the FIRST "=" only
            if name.strip() == host and value.strip() == expected:
                return True, "matched simulated DNS record (DEMO_TXT)"
        return False, "no matching simulated record (DEMO_TXT)"

    try:
        import dns.resolver   # dnspython; imported here so the rest of the app works without it
    except ImportError:
        return False, "dnspython is not installed"
    try:
        answers = dns.resolver.resolve(host, "TXT", lifetime=5)   # give up after 5 seconds
    except Exception as e:  # noqa: BLE001 - NXDOMAIN, timeout, no answer... all mean "not verified"
        return False, f"DNS lookup failed: {e.__class__.__name__}"
    for rdata in answers:
        # A TXT record can be split into several quoted strings of up to 255
        # bytes each; join them back together before comparing.
        value = b"".join(rdata.strings).decode("utf-8", "replace")
        if value == expected:
            return True, "TXT record found"
    return False, "TXT record not found"
