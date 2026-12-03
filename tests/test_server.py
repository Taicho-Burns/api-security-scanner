"""Platform: accounts, projects, result uploads, and its own security controls."""
import json

from conftest import bearer, create_project, register_and_login

REPORT = {"target": "http://127.0.0.1:8000", "requests_sent": 30,
          "summary": {"high": 3, "medium": 1, "low": 0, "pass": 0, "info": 0},
          "findings": [{"check": "authentication", "severity": "high", "title": "t"}]}


# ---------------------------------------------------------------- accounts
def test_login_requires_confirmed_email(client):
    client.post("/api/auth/register", json={"email": "a@example.com", "password": "password123"})
    r = client.post("/api/auth/login", json={"email": "a@example.com", "password": "password123"})
    assert r.status_code == 403


def test_register_validation(client):
    assert client.post("/api/auth/register", json={"email": "bad", "password": "password123"}).status_code == 400
    assert client.post("/api/auth/register", json={"email": "a@example.com", "password": "short"}).status_code == 400
    register_and_login(client)
    assert client.post("/api/auth/register",
                       json={"email": "edward@example.com", "password": "password123"}).status_code == 409


def test_confirm_link_is_single_use(client):
    link = client.post("/api/auth/register",
                       json={"email": "a@example.com", "password": "password123"}).get_json()["confirm_link"]
    assert client.get(link).status_code == 200
    assert client.get(link).status_code == 400


def test_login_throttled_after_five_failures(client):
    register_and_login(client)
    for _ in range(5):
        r = client.post("/api/auth/login", json={"email": "edward@example.com", "password": "wrong-password"})
        assert r.status_code == 401
    r = client.post("/api/auth/login", json={"email": "edward@example.com", "password": "password123"})
    assert r.status_code == 429 and "Retry-After" in r.headers


def test_unknown_email_gets_same_message_as_wrong_password(client):
    register_and_login(client)
    a = client.post("/api/auth/login", json={"email": "nobody@example.com", "password": "x" * 10}).get_json()
    b = client.post("/api/auth/login", json={"email": "edward@example.com", "password": "x" * 10}).get_json()
    assert a == b


# ---------------------------------------------------------------- web security controls
def test_form_posts_rejected(client):
    # A cross-site HTML form can only send form encodings, never JSON.
    r = client.post("/api/auth/login", data={"email": "a", "password": "b"})
    assert r.status_code == 415


def test_security_headers_present(client):
    h = client.get("/api/health").headers
    assert h["X-Frame-Options"] == "DENY" and "default-src 'self'" in h["Content-Security-Policy"]


def test_api_errors_are_json(client):
    assert client.get("/api/nope").get_json()["error"]


def test_users_cannot_see_each_others_projects(app):
    alice, bob = app.test_client(), app.test_client()
    register_and_login(alice, "alice@example.com")
    register_and_login(bob, "bob@example.com")
    pid, _ = create_project(alice)
    assert bob.get(f"/api/projects/{pid}/runs").status_code == 404
    assert bob.get("/api/projects").get_json() == []


# ---------------------------------------------------------------- projects and uploads
def test_project_token_shown_once_and_stored_hashed(client, tmp_path):
    register_and_login(client)
    body = client.post("/api/projects", json={"name": "P"}).get_json()
    assert body["token"].startswith("scn_") and "API_SCANNER_TOKEN" in body["workflow"]
    assert body["token"] not in json.dumps(client.get("/api/projects").get_json())
    raw_db = (tmp_path / "test.db").read_bytes()
    assert body["token"].encode() not in raw_db


def test_upload_for_localhost_target(client):
    register_and_login(client)
    pid, token = create_project(client)
    r = client.post("/api/scanner/results", json=REPORT, headers=bearer(token))
    assert r.status_code == 201
    run = client.get(f"/api/projects/{pid}/runs").get_json()[0]
    assert (run["mode"], run["high"], run["requests_sent"]) == ("ci", 3, 30)
    assert run["at"].endswith("Z")   # timestamps are sent as UTC
    detail = client.get(f"/api/runs/{run['id']}").get_json()
    assert detail["findings"][0]["check"] == "authentication"


def test_upload_for_unverified_public_host_refused(client):
    register_and_login(client)
    _, token = create_project(client)
    r = client.post("/api/scanner/results", json=REPORT | {"target": "https://someone-else.example"},
                    headers=bearer(token))
    assert r.status_code == 403


def test_upload_rejects_bad_token_and_malformed_report(client):
    register_and_login(client)
    _, token = create_project(client)
    assert client.post("/api/scanner/results", json=REPORT, headers=bearer("scn_wrong")).status_code == 401
    assert client.post("/api/scanner/results", json=REPORT).status_code == 401
    bad = REPORT | {"summary": {"high": "lots"}}
    assert client.post("/api/scanner/results", json=bad, headers=bearer(token)).status_code == 400


def test_rotate_token_invalidates_old_token(client):
    register_and_login(client)
    pid, old = create_project(client)
    new = client.post(f"/api/projects/{pid}/rotate-token", json={}).get_json()["token"]
    assert client.post("/api/scanner/results", json=REPORT, headers=bearer(old)).status_code == 401
    assert client.post("/api/scanner/results", json=REPORT, headers=bearer(new)).status_code == 201


def test_audit_log_records_actions(client):
    register_and_login(client)
    _, token = create_project(client)
    client.post("/api/scanner/results", json=REPORT, headers=bearer(token))
    actions = {e["action"] for e in client.get("/api/audit").get_json()}
    assert {"register", "confirm_email", "login", "create_project", "results_stored"} <= actions


def test_database_from_an_older_version_is_upgraded(tmp_path):
    # Version 1.0 had no scan_jobs.error column; starting the new version adds it.
    import sqlite3

    from server.app import create_app
    db = tmp_path / "old.db"
    con = sqlite3.connect(db)
    con.execute("CREATE TABLE scan_jobs (id INTEGER PRIMARY KEY, project_id INTEGER, target VARCHAR(500), "
                "status VARCHAR(10), agent_key_id INTEGER, created_at DATETIME, started_at DATETIME, "
                "finished_at DATETIME)")
    con.commit()
    con.close()
    create_app({"DATABASE_URL": f"sqlite:///{db}", "SECRET_KEY": "t"})
    columns = {row[1] for row in sqlite3.connect(db).execute("PRAGMA table_info(scan_jobs)")}
    assert "error" in columns


def test_verify_target_needs_a_host(client):
    register_and_login(client)
    _, token = create_project(client)
    assert client.get("/api/scanner/verify-target", headers=bearer(token)).status_code == 400
