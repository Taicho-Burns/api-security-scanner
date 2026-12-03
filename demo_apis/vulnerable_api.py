"""A deliberately INSECURE demo API — a target for the scanner, nothing else.

Each endpoint has one planted weakness (marked VULNERABLE below):
  /api/account              returns private data without any login
  /api/items?q=             builds SQL by string concatenation and leaks DB errors
  /api/users/<id>/profile   checks that a token exists, not who owns the profile
  (everywhere)              no rate limiting

Never copy this code into a real service. Run with:
    python -m demo_apis.vulnerable_api          # http://127.0.0.1:8000
"""
from __future__ import annotations

import sqlite3

from flask import Flask, Response, jsonify, request

# Two users' private profiles (user 1 = alice, user 2 = bob).
PROFILES = {
    "1": {"id": 1, "name": "alice", "email": "alice@example.com"},
    "2": {"id": 2, "name": "bob", "email": "bob@example.com"},
}


def _items_db() -> sqlite3.Connection:
    """A tiny in-memory database, created fresh for each request (nothing can be changed for good)."""
    db = sqlite3.connect(":memory:")
    db.execute("CREATE TABLE items (id INTEGER, name TEXT)")
    db.executemany("INSERT INTO items VALUES (?, ?)", [(1, "alpha"), (2, "beta"), (3, "gamma")])
    return db


def create_app() -> Flask:
    """Build the vulnerable demo API."""
    app = Flask(__name__)

    @app.get("/api/account")
    def account():
        """The account data (meant to be private)."""
        # VULNERABLE: no authentication check at all.
        return jsonify({"user": "alice", "email": "alice@example.com", "balance": 4200})

    @app.get("/api/items")
    def items():
        """Search items by exact name (?q=...)."""
        q = request.args.get("q", "")
        db = _items_db()
        try:
            # VULNERABLE: the input is pasted into the SQL text, so a quote in
            # `q` changes the query itself.
            rows = db.execute(f"SELECT id, name FROM items WHERE name = '{q}'").fetchall()
            return jsonify([{"id": r[0], "name": r[1]} for r in rows])
        except sqlite3.Error as e:
            # VULNERABLE: the raw database error is sent to the client.
            return Response(f"SQL error: {e}", status=500)
        finally:
            db.close()

    @app.get("/api/users/<uid>/profile")
    def profile(uid):
        """A user's profile (meant to be readable only by that user)."""
        # VULNERABLE: any token is accepted for any profile (BOLA / IDOR).
        if not request.headers.get("Authorization", "").startswith("Bearer "):
            return Response("missing token", status=401)
        if uid not in PROFILES:
            return Response("not found", status=404)
        return jsonify(PROFILES[uid])

    return app


if __name__ == "__main__":
    from demo_apis import serve
    serve(create_app(), port=8000)
