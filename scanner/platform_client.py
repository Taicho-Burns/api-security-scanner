"""Talks to the platform (the web dashboard's API) on behalf of the scanner
and the agent. Every call authenticates with `Authorization: Bearer <token>`,
where the token is a project token (scn_...) or an agent key (agt_...)."""
from __future__ import annotations

import requests


class PlatformClient:
    """A thin HTTP client for the platform's machine endpoints (server/routes/machine.py)."""

    def __init__(self, base_url: str, token: str, timeout: float = 15.0):
        """base_url: the platform, e.g. http://127.0.0.1:5000. token: scn_... or agt_...."""
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.session = requests.Session()
        # Sent with every request; the platform looks up the token's SHA-256 hash.
        self.session.headers["Authorization"] = f"Bearer {token}"

    def is_target_verified(self, hostname: str) -> bool:
        """Ask the platform whether this public host is DNS-verified for our
        project. The platform re-reads the live TXT record on every call, so
        deleting the record revokes access immediately. Any error counts as
        "not verified" — the safe default for a security gate."""
        try:
            r = self.session.get(f"{self.base_url}/api/scanner/verify-target",
                                 params={"host": hostname}, timeout=self.timeout)
            return r.status_code == 200 and r.json().get("allowed") is True
        except (requests.RequestException, ValueError):
            return False

    def upload_report(self, report: dict, job_id: int | None = None) -> requests.Response:
        """Store a scan report on the dashboard. Agents pass the job it belongs to."""
        payload = dict(report)   # copy, so the caller's report is not modified
        if job_id is not None:
            payload["job_id"] = job_id
        return self.session.post(f"{self.base_url}/api/scanner/results",
                                 json=payload, timeout=self.timeout)

    def next_job(self) -> dict | None:
        """Agent only: claim the next queued job for this agent's project."""
        r = self.session.get(f"{self.base_url}/api/agent/next-job", timeout=self.timeout)
        r.raise_for_status()
        return r.json().get("job")

    def fail_job(self, job_id: int, reason: str) -> None:
        """Agent only: tell the platform a job could not be completed."""
        try:
            self.session.post(f"{self.base_url}/api/agent/jobs/{job_id}/fail",
                              json={"reason": reason}, timeout=self.timeout)
        except requests.RequestException:
            pass  # best effort: if the platform is unreachable the job stays "running"
