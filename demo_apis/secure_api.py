"""The same demo API with every weakness fixed — the scanner should pass it.

Run with:
    python -m demo_apis.secure_api              # http://127.0.0.1:8001
"""
from __future__ import annotations

import sqlite3
import threading
import time
from collections import defaultdict, deque

from flask import Flask, Response, jsonify, request

# Test tokens for the demo. token -> the user id that owns it.
TOKENS = {"token-user-a": "1", "token-user-b": "2"}
# The same two users as in the vulnerable API.
PROFILES = {
    "1": {"id": 1, "name": "alice", "email": "alice@example.com"},
    "2": {"id": 2, "name": "bob", "email": "bob@example.com"},
}


class SlidingWindowLimiter:
    """Allow at most `limit` requests per client in any `window`-second span.

    For each client we keep a queue of recent request times. On every request
    we drop timestamps older than the window from the left of the queue, then
    count what is left. A deque makes those drops O(1). The lock matters
    because Flask's development server handles requests on several threads.
    """

    def __init__(self, limit: int = 15, window: float = 10.0):
        """limit = requests allowed per client within `window` seconds."""
        self.limit, self.window = limit, window
        self._hits: dict[str, deque] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, client: str) -> bool:
        """True if this client may make another request now (and count it)."""
        now = time.monotonic()
        with self._lock:
            hits = self._hits[client]
            while hits and now - hits[0] >= self.window:
                hits.popleft()
            if len(hits) >= self.limit:
                return False
            hits.append(now)
            return True


def _user_from_token() -> str | None:
    """The user id that owns the request's bearer token, or None if there is no valid token."""
    auth = request.headers.get("Authorization", "")
    return TOKENS.get(auth.removeprefix("Bearer ")) if auth.startswith("Bearer ") else None


def create_app(limit: int = 15, window: float = 10.0) -> Flask:
    """Build the secure demo API. The tests pass a smaller limit to provoke 429s."""
    app = Flask(__name__)
    limiter = SlidingWindowLimiter(limit, window)

    @app.before_request
    def rate_limit():
        """Refuse the request with 429 when the client is over its limit."""
        # SAFE: runs before every endpoint; over the limit -> 429 with Retry-After.
        if not limiter.allow(request.remote_addr or "unknown"):
            return Response("rate limit exceeded", status=429,
                            headers={"Retry-After": str(int(window))})

    @app.get("/api/account")
    def account():
        """The logged-in user's account data."""
        # SAFE: no valid token, no data.
        if _user_from_token() is None:
            return Response("unauthorized", status=401)
        return jsonify({"user": "alice", "email": "alice@example.com", "balance": 4200})

    @app.get("/api/items")
    def items():
        """Search items by exact name (?q=...)."""
        q = request.args.get("q", "")
        db = sqlite3.connect(":memory:")
        try:
            db.execute("CREATE TABLE items (id INTEGER, name TEXT)")
            db.executemany("INSERT INTO items VALUES (?, ?)", [(1, "alpha"), (2, "beta")])
            # SAFE: a parameterised query. The input is always treated as data,
            # so quotes in `q` cannot change the SQL.
            rows = db.execute("SELECT id, name FROM items WHERE name = ?", (q,)).fetchall()
            return jsonify([{"id": r[0], "name": r[1]} for r in rows])
        finally:
            db.close()

    @app.get("/api/users/<uid>/profile")
    def profile(uid):
        """A user's profile, readable only by that user."""
        owner = _user_from_token()
        if owner is None:
            return Response("unauthorized", status=401)
        # SAFE: the caller may only read their own profile.
        if owner != uid:
            return Response("forbidden", status=403)
        return jsonify(PROFILES.get(uid, {}))

    return app


if __name__ == "__main__":
    from demo_apis import serve
    serve(create_app(), port=8001)
