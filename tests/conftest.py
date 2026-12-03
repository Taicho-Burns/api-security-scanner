"""Shared test fixtures.

Demo APIs and the platform run on real sockets in background threads, on
port 0 (the OS picks a free port), so tests never clash with servers you
might have running on 8000/8001/5000.
"""
from __future__ import annotations

import pytest

from demo_apis import BackgroundServer, secure_api, vulnerable_api
from scanner.config import load_config
from server.app import create_app

DEMO_CONFIG = "demo_apis/apiscan.yml"

# The tests use the same helper as the one-command demo to run apps in the background.
LiveServer = BackgroundServer


@pytest.fixture(scope="session")
def vulnerable_url():
    # Session scope: one vulnerable API for all tests (it has no state that tests could change).
    server = LiveServer(vulnerable_api.create_app())
    yield server.url
    server.stop()


@pytest.fixture()
def secure_url():
    # Function scope: every test gets a fresh rate limiter, so no test has to
    # wait for a previous test's rate-limit window to expire.
    server = LiveServer(secure_api.create_app())
    yield server.url
    server.stop()


@pytest.fixture()
def demo_cfg(monkeypatch):
    # The demo config with its inline test token (no SCANNER_USER_A_TOKEN from the environment).
    monkeypatch.delenv("SCANNER_USER_A_TOKEN", raising=False)
    return load_config(DEMO_CONFIG)


@pytest.fixture()
def app(tmp_path, monkeypatch):
    # A fresh platform with its own database file for every test. Environment
    # variables that change behaviour are removed so the developer's own
    # settings cannot leak into a test.
    for var in ("DEMO_TXT", "SMTP_HOST", "GITHUB_SHA", "GITHUB_STEP_SUMMARY"):
        monkeypatch.delenv(var, raising=False)
    return create_app({"DATABASE_URL": f"sqlite:///{tmp_path}/test.db", "SECRET_KEY": "test", "TESTING": True})


@pytest.fixture()
def client(app):
    # Flask's test client calls the app directly, without a network socket.
    return app.test_client()


def register_and_login(client, email="edward@example.com", password="password123"):
    """Create, confirm and log in an account (no mail server, so the link is in the reply)."""
    r = client.post("/api/auth/register", json={"email": email, "password": password})
    assert r.status_code == 201, r.get_json()
    client.get(r.get_json()["confirm_link"])
    r = client.post("/api/auth/login", json={"email": email, "password": password})
    assert r.status_code == 200, r.get_json()


def create_project(client, name="Demo API") -> tuple[int, str]:
    """Create a project and return (id, token)."""
    body = client.post("/api/projects", json={"name": name}).get_json()
    return body["id"], body["token"]


def bearer(token: str) -> dict:
    """The header the scanner and the agent send."""
    return {"Authorization": f"Bearer {token}"}
