"""Accounts: register, confirm email, log in, log out, and "who am I"."""
from __future__ import annotations

import re
import secrets

from flask import Blueprint, current_app, g, jsonify, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

from .. import audit, mailer
from ..models import User
from ..security import client_ip, hash_token
from .demo import demo_info

bp = Blueprint("auth", __name__, url_prefix="/api/auth")

# Deliberately simple: something@something.something, no spaces. The real
# proof that an address works is the confirmation link.
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
MIN_PASSWORD = 8

# A real hash of a random password. When someone logs in with an email that
# does not exist we still run check_password_hash against this, so the reply
# takes the same time either way and cannot reveal which emails are registered.
_DUMMY_HASH = generate_password_hash(secrets.token_hex(16))


@bp.post("/register")
def register():
    """Create an unconfirmed account and send (or return) the confirmation link."""
    data = request.get_json(silent=True) or {}
    email = str(data.get("email", "")).strip().lower()
    password = str(data.get("password", ""))
    if not EMAIL_RE.match(email):
        return jsonify(error="Enter a valid email address."), 400
    if len(password) < MIN_PASSWORD:
        return jsonify(error=f"Password must be at least {MIN_PASSWORD} characters."), 400
    if g.db.query(User).filter_by(email=email).first():
        return jsonify(error="This email is already registered."), 409

    confirm_token = secrets.token_urlsafe(32)
    # generate_password_hash = salted scrypt: slow on purpose, so a stolen
    # database cannot be turned back into passwords quickly.
    user = User(email=email, password_hash=generate_password_hash(password),
                confirm_token_hash=hash_token(confirm_token))
    g.db.add(user)
    g.db.commit()
    audit.record("register", user_id=user.id)

    link = url_for("auth.confirm", token=confirm_token, _external=True)
    emailed = mailer.send_confirmation(email, link)
    body = {"status": "registered", "email_sent": emailed}
    if not emailed:
        body["confirm_link"] = link   # only when no mail server is configured
    return jsonify(body), 201


@bp.get("/confirm")
def confirm():
    """Mark the account confirmed. The link works once."""
    token = request.args.get("token", "")
    user = g.db.query(User).filter_by(confirm_token_hash=hash_token(token)).first() if token else None
    if user is None:
        return jsonify(error="This confirmation link is invalid or was already used."), 400
    user.email_confirmed = True
    user.confirm_token_hash = None   # single use
    g.db.commit()
    audit.record("confirm_email", user_id=user.id)
    return jsonify(status="email confirmed")


@bp.post("/login")
def login():
    """Check the password (with throttling) and start a session."""
    data = request.get_json(silent=True) or {}
    email = str(data.get("email", "")).strip().lower()
    password = str(data.get("password", ""))

    throttle = current_app.extensions["login_throttle"]
    key = f"{email}|{client_ip()}"   # failures are counted per email AND per IP address
    wait = throttle.retry_after(key)
    if wait:
        audit.record("login", status="blocked", detail=email)
        return jsonify(error=f"Too many failed attempts. Try again in {wait} seconds."), 429, {"Retry-After": str(wait)}

    user = g.db.query(User).filter_by(email=email).first()
    password_ok = check_password_hash(user.password_hash if user else _DUMMY_HASH, password)
    if not user or not password_ok:
        throttle.record_failure(key)
        audit.record("login", status="failed", detail=email, user_id=user.id if user else None)
        return jsonify(error="Wrong email or password."), 401   # same message for both cases
    if not user.email_confirmed:
        return jsonify(error="Please confirm your email first."), 403

    throttle.reset(key)
    session.clear()          # start from an empty session: nothing carries over from before login
    session["uid"] = user.id  # Flask signs the cookie with SECRET_KEY, so it cannot be forged
    audit.record("login", user_id=user.id)
    return jsonify(status="logged in", email=user.email)


@bp.post("/logout")
def logout():
    """End the session (the signed cookie is emptied)."""
    session.clear()
    return jsonify(status="logged out")


@bp.get("/me")
def me():
    """Who is logged in (email or null), plus demo-mode info for the dashboard."""
    # Answers 200 even when logged out, so the dashboard's first check does not
    # show up as an error in the browser console. "demo" is null outside demo
    # mode; in demo mode it tells the dashboard what to show (see routes/demo.py).
    user = g.db.get(User, session["uid"]) if session.get("uid") else None
    return jsonify(email=user.email if user else None, demo=demo_info())
