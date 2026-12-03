"""The one-command demo (python -m demo) and the demo-only routes.

Demo mode adds a login link and simulated DNS, so these tests also make sure
none of it exists outside demo mode.
"""
import socket
import time

import pytest
import requests

from conftest import bearer, create_project, register_and_login
from demo import launcher
from demo_apis import port_is_free
from server.app import create_app

HOST = "api.demo.example"


def wait_for_job(session, base, project_id, job_id, timeout=30):
    """Poll the jobs list until the job is done or failed (the demo agent works in the background)."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        job = next(j for j in session.get(f"{base}/api/projects/{project_id}/jobs").json() if j["id"] == job_id)
        if job["status"] in ("done", "failed"):
            return job
        time.sleep(0.3)
    raise AssertionError("the demo agent did not finish the job in time")


def test_demo_starts_seeds_and_scans_from_the_dashboard():
    demo = launcher.start(ports={"vulnerable": 0, "secure": 0, "platform": 0}, log=lambda _msg: None)
    ports = [s.port for s in demo.servers.values()]
    try:
        base = demo.platform_url
        # The first two CI-style scans ran at start-up.
        assert [s["result"] for s in demo.first_scans] == ["FAILED", "PASSED"]

        # The one-time link logs the browser in and opens the demo project.
        web = requests.Session()
        r = web.get(demo.login_url, allow_redirects=False)
        assert r.status_code == 302 and r.headers["Location"] == f"/#/project/{demo.project_id}"
        me = web.get(f"{base}/api/auth/me").json()
        assert me["email"] == launcher.DEMO_EMAIL and len(me["demo"]["targets"]) == 2
        runs = web.get(f"{base}/api/projects/{demo.project_id}/runs").json()
        assert [(r["mode"], r["high"]) for r in runs] == [("ci", 0), ("ci", 3)]

        # "Scan" on the dashboard = an ordinary job, done by the demo agent.
        vulnerable = demo.servers["vulnerable"].url
        job = web.post(f"{base}/api/projects/{demo.project_id}/jobs", json={"target": vulnerable}).json()
        assert wait_for_job(web, base, demo.project_id, job["id"])["status"] == "done"
        latest = web.get(f"{base}/api/projects/{demo.project_id}/runs").json()[0]
        assert latest["mode"] == "agent" and latest["high"] == 3

        # The link works only once; a second use just shows the login page.
        again = requests.get(demo.login_url, allow_redirects=False)
        assert again.headers["Location"] == "/"

        # Revoking the demo agent's key on the dashboard stops the demo agent (instead of
        # it retrying forever with a key that can never work again).
        key_id = web.get(f"{base}/api/projects/{demo.project_id}/agent-keys").json()[0]["id"]
        web.post(f"{base}/api/agent-keys/{key_id}/revoke", json={})
        demo.agent_thread.join(timeout=5)
        assert not demo.agent_thread.is_alive()
    finally:
        demo.stop()
    assert all(port_is_free(p) for p in ports)   # stopping released every port


def test_demo_explains_a_port_that_is_already_taken():
    with socket.socket() as busy:
        busy.bind(("127.0.0.1", 0))
        busy.listen()
        port = busy.getsockname()[1]
        with pytest.raises(launcher.DemoError, match=f"Port {port}"):
            launcher.start(ports={"vulnerable": 0, "secure": 0, "platform": port}, log=lambda _msg: None)


def test_demo_routes_do_not_exist_outside_demo_mode(client):
    register_and_login(client)
    assert client.get("/demo/login?token=x").status_code == 404
    assert client.post("/api/demo/domains/1/dns", json={"present": True}).status_code == 404
    assert client.get("/api/auth/me").get_json()["demo"] is None


@pytest.fixture()
def demo_client(tmp_path, monkeypatch):
    monkeypatch.delenv("DEMO_TXT", raising=False)
    app = create_app({"DATABASE_URL": f"sqlite:///{tmp_path}/demo.db", "SECRET_KEY": "t", "DEMO_MODE": True})
    return app.test_client()


def test_simulated_dns_record_verifies_and_removing_it_revokes(demo_client):
    register_and_login(demo_client)
    pid, token = create_project(demo_client)
    domain = demo_client.post(f"/api/projects/{pid}/domains", json={"host": HOST}).get_json()

    # "Add the TXT record for me (demo)", then the normal Verify.
    assert demo_client.post(f"/api/demo/domains/{domain['id']}/dns", json={"present": True}).get_json()["simulated"]
    assert demo_client.post(f"/api/domains/{domain['id']}/verify", json={}).get_json()["verified"] is True
    check = {"query_string": {"host": HOST}, "headers": bearer(token)}
    assert demo_client.get("/api/scanner/verify-target", **check).get_json()["allowed"] is True

    # Removing the record revokes access at the next check.
    demo_client.post(f"/api/demo/domains/{domain['id']}/dns", json={"present": False})
    assert demo_client.get("/api/scanner/verify-target", **check).get_json()["allowed"] is False
    assert demo_client.get(f"/api/projects/{pid}/domains").get_json()[0]["verified"] is False


def test_simulated_dns_needs_login_and_ownership(demo_client):
    register_and_login(demo_client, "alice@example.com")
    pid, _ = create_project(demo_client)
    domain_id = demo_client.post(f"/api/projects/{pid}/domains", json={"host": HOST}).get_json()["id"]
    demo_client.post("/api/auth/logout", json={})
    assert demo_client.post(f"/api/demo/domains/{domain_id}/dns", json={}).status_code == 401
    register_and_login(demo_client, "bob@example.com")
    assert demo_client.post(f"/api/demo/domains/{domain_id}/dns", json={}).status_code == 404
