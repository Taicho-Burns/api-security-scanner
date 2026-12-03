"""Platform application factory.

    from server.app import create_app
    app = create_app()

Settings come from environment variables (all optional for local use):
    DATABASE_URL   default sqlite:///platform.db
    SECRET_KEY     signs session cookies; set a long random value in production
    COOKIE_SECURE  "1" when served over HTTPS (cookies then never travel over plain HTTP)
    TRUST_PROXY    "1" when running behind a reverse proxy that sets X-Forwarded-For
    SMTP_HOST ...  see mailer.py; without it, confirmation links are shown instead of emailed

Demo mode (DEMO_MODE=True) can only be switched on in code, through
create_app({"DEMO_MODE": True, ...}), which only the one-command demo
(demo/launcher.py) does. There is deliberately no environment variable for it,
so a real deployment cannot turn the demo-only routes on by accident.
"""
from __future__ import annotations

import logging
import os
import secrets

from flask import Flask, g, jsonify, request, send_from_directory
from werkzeug.exceptions import HTTPException

from .models import make_session_factory
from .routes import agent_mode, auth, demo, machine, projects
from .security import LoginThrottle

STATIC_DIR = os.path.join(os.path.dirname(__file__), "static")


def create_app(overrides: dict | None = None) -> Flask:
    """Build and configure the Flask app. `overrides` replaces settings (tests, demo)."""
    overrides = overrides or {}
    app = Flask(__name__, static_folder=None)   # static files are served by our own route below

    secret = overrides.get("SECRET_KEY") or os.environ.get("SECRET_KEY")
    if not secret:
        secret = secrets.token_hex(32)
        logging.getLogger(__name__).warning(
            "SECRET_KEY is not set: using a random key, so everyone is logged out on restart.")
    app.config.update(
        SECRET_KEY=secret,
        DATABASE_URL=os.environ.get("DATABASE_URL", "sqlite:///platform.db"),
        SESSION_COOKIE_HTTPONLY=True,      # page scripts cannot read the session cookie
        SESSION_COOKIE_SAMESITE="Lax",     # the cookie is not sent with cross-site POSTs
        SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE") == "1",
        TRUST_PROXY=os.environ.get("TRUST_PROXY") == "1",
        MAX_CONTENT_LENGTH=2 * 1024 * 1024,  # reject request bodies over 2 MB
        DEMO_MODE=False,
    )
    app.config.update(overrides)
    app.config["SECRET_KEY"] = secret   # keep the key chosen above, even if overrides held an empty one

    Session = make_session_factory(app.config["DATABASE_URL"])
    app.extensions["db"] = Session                     # lets the demo launcher reach the database
    app.extensions["login_throttle"] = LoginThrottle()

    @app.before_request
    def open_db_session():
        """Give every request its own database session (g.db)."""
        # One database session per request, closed again in close_db_session.
        g.db = Session()

    @app.before_request
    def require_json_for_writes():
        """Refuse POST/PUT/PATCH/DELETE requests that are not JSON (CSRF protection)."""
        # Every state-changing endpoint takes JSON. A browser cannot send a
        # cross-site request with Content-Type: application/json without a
        # CORS preflight (which this app never approves), so this rule plus
        # SameSite cookies blocks cross-site request forgery (CSRF).
        if request.method in ("POST", "PUT", "PATCH", "DELETE") and not request.is_json:
            return jsonify(error="Content-Type must be application/json"), 415

    @app.teardown_request
    def close_db_session(_exc):
        """Close the request's database session, even after an error."""
        db = g.pop("db", None)
        if db is not None:
            db.close()

    @app.after_request
    def security_headers(response):
        """Add browser security headers to every response."""
        # setdefault: a route may set a stricter value itself.
        response.headers.setdefault("X-Content-Type-Options", "nosniff")   # no MIME-type guessing
        response.headers.setdefault("X-Frame-Options", "DENY")             # no embedding (clickjacking)
        response.headers.setdefault("Referrer-Policy", "same-origin")
        # Only this site's own scripts and styles may run: no inline or third-party scripts.
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'")
        return response

    @app.errorhandler(HTTPException)
    def http_error(e: HTTPException):
        """Turn HTTP errors under /api/ into JSON."""
        # JSON errors for the API, so the dashboard can always show a message.
        if request.path.startswith("/api/"):
            return jsonify(error=e.description), e.code
        return e

    for module in (auth, projects, agent_mode, machine):
        app.register_blueprint(module.bp)
    if app.config["DEMO_MODE"]:
        # Demo-only routes (one-time login link, simulated DNS) exist only in demo mode.
        app.config.setdefault("SIMULATED_DNS", {})   # host -> TXT value, kept in memory
        app.register_blueprint(demo.bp)

    @app.get("/api/health")
    def health():
        # Used by Docker and monitoring to check that the server answers.
        """Health check: answers {"status": "ok"}."""
        return jsonify(status="ok")

    # The dashboard: a single page plus its compiled script (built from web/).
    @app.get("/")
    def dashboard():
        return send_from_directory(STATIC_DIR, "index.html")

    @app.get("/static/<path:filename>")
    def static_files(filename: str):
        """The dashboard's compiled script and styles."""
        # send_from_directory refuses paths that try to leave STATIC_DIR ("../").
        return send_from_directory(STATIC_DIR, filename)

    return app
