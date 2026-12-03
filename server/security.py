"""Tokens, password-guessing protection, and the two ways a request can
authenticate: a browser session (people) or a bearer token (scanner/agent)."""
from __future__ import annotations

import functools
import hashlib
import secrets
import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass

from flask import current_app, g, jsonify, request, session

from .models import AgentKey, Project, User, utcnow

# Every secret starts with a short prefix that says what it is. That makes a
# leaked token easy to recognise (and to search for in logs or code).
PROJECT_TOKEN_PREFIX = "scn_"   # used by CI scanners
AGENT_KEY_PREFIX = "agt_"       # used by agents


def new_token(prefix: str) -> str:
    """A new random secret such as "scn_Q2x..."."""
    # 32 random bytes = 256 bits: far too many possibilities to guess.
    # `secrets` uses the operating system's cryptographic random generator.
    return prefix + secrets.token_urlsafe(32)


def hash_token(token: str) -> str:
    """Tokens are long random strings, so a fast hash is enough to store them
    safely: unlike passwords they cannot be guessed from a dictionary. (Passwords
    use werkzeug's slow, salted scrypt hash instead.)"""
    return hashlib.sha256(token.encode()).hexdigest()


def client_ip() -> str:
    """The caller's IP address, for the audit log and login throttling."""
    # Behind a reverse proxy, X-Forwarded-For holds the real client address.
    # Only trust it when the deployment sets TRUST_PROXY (otherwise anyone
    # could send the header and fake their IP in the audit log).
    if current_app.config.get("TRUST_PROXY"):
        forwarded = request.headers.get("X-Forwarded-For", "")
        if forwarded:
            return forwarded.split(",")[0].strip()
    return request.remote_addr or ""


class LoginThrottle:
    """Slow down password guessing: after `max_failures` wrong passwords for
    the same email from the same IP within `window` seconds, further attempts
    are refused until the oldest failure falls out of the window.

    Kept in memory for simplicity; a deployment with several server processes
    would keep these counters in Redis or the database instead.
    """

    def __init__(self, max_failures: int = 5, window: float = 900.0):
        """max_failures wrong passwords per `window` seconds, per email+IP."""
        self.max_failures, self.window = max_failures, window   # 5 failures per 15 minutes
        # key ("email|ip") -> times of recent failures, oldest on the left.
        self._failures: dict[str, deque] = defaultdict(deque)
        self._lock = threading.Lock()   # requests are handled on several threads

    def _prune(self, key: str, now: float) -> deque:
        """Drop failures older than the window and return the rest."""
        q = self._failures[key]
        while q and now - q[0] >= self.window:
            q.popleft()
        return q

    def retry_after(self, key: str) -> int:
        """Seconds until another attempt is allowed (0 = allowed now)."""
        now = time.monotonic()
        with self._lock:
            q = self._prune(key, now)
            if len(q) < self.max_failures:
                return 0
            # Blocked until the oldest failure is `window` seconds old (+1 to round up).
            return int(self.window - (now - q[0])) + 1

    def record_failure(self, key: str) -> None:
        """Remember one wrong password for this email+IP."""
        with self._lock:
            self._failures[key].append(time.monotonic())

    def reset(self, key: str) -> None:
        """Forget the failures after a successful login."""
        with self._lock:
            self._failures.pop(key, None)


# ---------------------------------------------------------------- people
def login_required(view):
    """Route decorator: requires a logged-in user and puts it in g.user."""
    @functools.wraps(view)
    def wrapper(*args, **kwargs):
        """Runs instead of the view: check the session, then call the view."""
        uid = session.get("uid")
        user = g.db.get(User, uid) if uid else None
        if user is None:
            return jsonify(error="login required"), 401
        g.user = user
        return view(*args, **kwargs)
    return wrapper


def owned_project(project_id: int) -> Project | None:
    """The project, but only if it belongs to the logged-in user. Returning
    None for someone else's project (and answering 404) avoids revealing that
    the id exists at all."""
    project = g.db.get(Project, project_id)
    return project if project and project.owner_id == g.user.id else None


# ---------------------------------------------------------------- machines
@dataclass
class MachineIdentity:
    """Who is calling a machine endpoint: always a project, plus the agent key
    when the caller is an agent rather than a CI scanner."""
    project: Project
    agent_key: AgentKey | None   # set when an agent (not the CI scanner) is calling

    @property
    def mode(self) -> str:
        # Stored with each scan run, so the dashboard can label where it came from.
        """"agent" for agents, "ci" for the CI scanner."""
        return "agent" if self.agent_key else "ci"


def authenticate_machine() -> MachineIdentity | None:
    """Resolve `Authorization: Bearer <token>` to a project.

    The prefix says which table to look in, so we never compare a token
    against the wrong kind of secret. Only hashes are compared, so the
    database never needs to contain a usable token.
    """
    header = request.headers.get("Authorization", "")
    if not header.startswith("Bearer "):
        return None
    token = header[len("Bearer "):].strip()
    digest = hash_token(token)
    if token.startswith(PROJECT_TOKEN_PREFIX):
        project = g.db.query(Project).filter_by(token_hash=digest).first()
        return MachineIdentity(project, None) if project else None
    if token.startswith(AGENT_KEY_PREFIX):
        key = g.db.query(AgentKey).filter_by(key_hash=digest, revoked=False).first()
        if key:
            key.last_seen_at = utcnow()   # shown on the dashboard as "Last seen"
            g.db.commit()
            return MachineIdentity(g.db.get(Project, key.project_id), key)
    return None
