"""A small, safety-minded HTTP client shared by all checks.

Every request the scanner sends goes through ScanClient. Centralising it here
lets us enforce three rules in one place instead of trusting each check:

  1. Same host only. Redirects are never followed, so a target cannot bounce
     the scanner to a different (possibly third-party) server.
  2. A request budget. A whole scan may send at most `max_requests` requests,
     which keeps the scanner from ever behaving like a flood tool.
  3. Short timeouts, so one slow endpoint cannot hang a CI job.
"""
from __future__ import annotations

from urllib.parse import urljoin, urlparse

import requests

from . import __version__


class BudgetExceeded(RuntimeError):
    """Raised when a scan tries to send more requests than its budget allows."""


class ScanClient:
    """requests.Session wrapper that enforces the three rules above."""

    def __init__(self, base_url: str, timeout: float = 8.0, max_requests: int = 300):
        """base_url: the target, e.g. http://127.0.0.1:8000. timeout in seconds."""
        # Normalise to exactly one trailing slash so urljoin keeps the base path
        # (urljoin("http://h/api", "x") would otherwise drop "/api").
        self.base_url = base_url.rstrip("/") + "/"
        self.host = urlparse(self.base_url).netloc   # "host:port", compared on every request
        self.timeout = timeout
        self.max_requests = max_requests
        self.sent = 0                                 # requests sent so far (shown in the report)
        # One Session = one reused connection (keep-alive) for the whole scan.
        self.session = requests.Session()
        # An honest User-Agent, so the API's logs show clearly what sent the traffic.
        self.session.headers["User-Agent"] = f"api-security-scanner/{__version__}"

    def url(self, path: str) -> str:
        """The full URL for a path on the target, or ValueError if it would leave the host."""
        # lstrip("/") makes "/api/items" relative, so it is appended to the base
        # URL instead of replacing the base URL's path.
        full = urljoin(self.base_url, path.lstrip("/"))
        if urlparse(full).netloc != self.host:
            # Defence in depth: a config path like "//evil.example/x" must not
            # turn into a request to another host.
            raise ValueError(f"path {path!r} points outside the target host")
        return full

    def get(self, path: str, **kwargs) -> requests.Response:
        """GET a path on the target (the scanner only ever sends GET requests)."""
        if self.sent >= self.max_requests:   # rule 2: the budget is checked before sending
            raise BudgetExceeded(f"request budget of {self.max_requests} reached")
        self.sent += 1
        kwargs.setdefault("timeout", self.timeout)   # rule 3
        kwargs["allow_redirects"] = False   # rule 1: never leave the target host
        return self.session.get(self.url(path), **kwargs)

    def close(self) -> None:
        """Close the connection (called when the scan ends)."""
        self.session.close()
