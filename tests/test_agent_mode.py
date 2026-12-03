"""Phase 2: domain verification gates everything; jobs flow queued -> running -> done.

DNS is simulated with the DEMO_TXT environment variable, so no real domain is needed.
"""
from conftest import bearer, create_project, register_and_login

HOST = "api.demo.example"


def setup_project(client):
    register_and_login(client)
    return create_project(client)


def add_domain(client, pid):
    return client.post(f"/api/projects/{pid}/domains", json={"host": HOST}).get_json()


def new_agent_key(client, pid):
    return client.post(f"/api/projects/{pid}/agent-keys", json={"name": "laptop"}).get_json()["agent_key"]


def test_domain_must_be_verified_before_a_job_is_queued(client, monkeypatch):
    pid, token = setup_project(client)
    domain = add_domain(client, pid)
    assert domain["txt_value"].startswith("apiscanner-verify=")

    assert client.post(f"/api/domains/{domain['id']}/verify", json={}).get_json()["verified"] is False
    assert client.post(f"/api/projects/{pid}/jobs", json={"target": f"https://{HOST}"}).status_code == 403

    monkeypatch.setenv("DEMO_TXT", f"{HOST}={domain['txt_value']}")
    assert client.post(f"/api/domains/{domain['id']}/verify", json={}).get_json()["verified"] is True
    assert client.post(f"/api/projects/{pid}/jobs", json={"target": f"https://{HOST}/api"}).status_code == 201
    allowed = client.get("/api/scanner/verify-target", query_string={"host": HOST}, headers=bearer(token))
    assert allowed.get_json()["allowed"] is True


def test_removing_the_txt_record_revokes_access(client, monkeypatch):
    pid, token = setup_project(client)
    domain = add_domain(client, pid)
    monkeypatch.setenv("DEMO_TXT", f"{HOST}={domain['txt_value']}")
    client.post(f"/api/domains/{domain['id']}/verify", json={})

    monkeypatch.delenv("DEMO_TXT")   # the record disappears
    r = client.get("/api/scanner/verify-target", query_string={"host": HOST}, headers=bearer(token))
    assert r.get_json()["allowed"] is False
    assert client.get(f"/api/projects/{pid}/domains").get_json()[0]["verified"] is False
    assert client.post(f"/api/projects/{pid}/jobs", json={"target": f"https://{HOST}"}).status_code == 403


def test_bad_domain_input_rejected(client):
    pid, _ = setup_project(client)
    for bad in ("https://api.example.com", "api.example.com/path", "localhost", ""):
        assert client.post(f"/api/projects/{pid}/domains", json={"host": bad}).status_code == 400


def test_job_lifecycle_queued_running_done(client):
    pid, _ = setup_project(client)
    key = new_agent_key(client, pid)
    job = client.post(f"/api/projects/{pid}/jobs", json={"target": "http://127.0.0.1:8000"}).get_json()
    assert job["status"] == "queued"

    claimed = client.get("/api/agent/next-job", headers=bearer(key)).get_json()["job"]
    assert claimed["id"] == job["id"]
    assert client.get("/api/agent/next-job", headers=bearer(key)).get_json()["job"] is None  # claimed once

    report = {"target": "http://127.0.0.1:8000", "job_id": job["id"],
              "summary": {"high": 1}, "findings": []}
    assert client.post("/api/scanner/results", json=report, headers=bearer(key)).status_code == 201
    assert client.get(f"/api/projects/{pid}/jobs").get_json()[0]["status"] == "done"
    assert client.get(f"/api/projects/{pid}/runs").get_json()[0]["mode"] == "agent"


def test_agent_can_mark_a_job_failed(client):
    pid, _ = setup_project(client)
    key = new_agent_key(client, pid)
    job = client.post(f"/api/projects/{pid}/jobs", json={"target": "http://127.0.0.1:8000"}).get_json()
    client.get("/api/agent/next-job", headers=bearer(key))
    assert client.post(f"/api/agent/jobs/{job['id']}/fail", json={"reason": "x"}, headers=bearer(key)).status_code == 200
    assert client.get(f"/api/projects/{pid}/jobs").get_json()[0]["status"] == "failed"


def test_only_agent_keys_can_take_jobs_and_revoked_keys_stop_working(client):
    pid, project_token = setup_project(client)
    assert client.get("/api/agent/next-job", headers=bearer(project_token)).status_code == 401
    key = new_agent_key(client, pid)
    key_id = client.get(f"/api/projects/{pid}/agent-keys").get_json()[0]["id"]
    client.post(f"/api/agent-keys/{key_id}/revoke", json={})
    assert client.get("/api/agent/next-job", headers=bearer(key)).status_code == 401


def test_result_with_job_of_another_target_rejected(client):
    pid, _ = setup_project(client)
    key = new_agent_key(client, pid)
    job = client.post(f"/api/projects/{pid}/jobs", json={"target": "http://127.0.0.1:8000"}).get_json()
    report = {"target": "http://127.0.0.1:9999", "job_id": job["id"], "summary": {}, "findings": []}
    assert client.post("/api/scanner/results", json=report, headers=bearer(key)).status_code == 400


def test_only_the_agent_that_claimed_a_job_can_close_it(client):
    pid, project_token = setup_project(client)
    key_a, key_b = new_agent_key(client, pid), new_agent_key(client, pid)
    job = client.post(f"/api/projects/{pid}/jobs", json={"target": "http://127.0.0.1:8000"}).get_json()
    report = {"target": "http://127.0.0.1:8000", "job_id": job["id"], "summary": {}, "findings": []}
    # Not claimed yet: nobody may close it.
    assert client.post("/api/scanner/results", json=report, headers=bearer(key_a)).status_code == 409
    client.get("/api/agent/next-job", headers=bearer(key_a))          # agent A claims it
    # A CI token or a different agent cannot close agent A's job...
    assert client.post("/api/scanner/results", json=report, headers=bearer(project_token)).status_code == 409
    assert client.post(f"/api/agent/jobs/{job['id']}/fail", json={}, headers=bearer(key_b)).status_code == 409
    # ...agent A can, exactly once.
    assert client.post("/api/scanner/results", json=report, headers=bearer(key_a)).status_code == 201
    assert client.post("/api/scanner/results", json=report, headers=bearer(key_a)).status_code == 409


def test_failed_job_shows_the_reason(client):
    pid, _ = setup_project(client)
    key = new_agent_key(client, pid)
    job = client.post(f"/api/projects/{pid}/jobs", json={"target": "http://127.0.0.1:8000"}).get_json()
    client.get("/api/agent/next-job", headers=bearer(key))
    client.post(f"/api/agent/jobs/{job['id']}/fail", json={"reason": "API not running"}, headers=bearer(key))
    assert client.get(f"/api/projects/{pid}/jobs").get_json()[0]["error"] == "API not running"


def test_agent_reports_a_target_that_is_down_as_failed(app, client):
    # Over real HTTP: the agent's run_job() against an address where nothing listens.
    from agent.agent import run_job
    from conftest import LiveServer
    from scanner.platform_client import PlatformClient

    platform = LiveServer(app)
    try:
        pid, _ = setup_project(client)
        key = new_agent_key(client, pid)
        client.post(f"/api/projects/{pid}/jobs", json={"target": "http://127.0.0.1:9"})
        agent = PlatformClient(platform.url, key)
        status = run_job(agent, "demo_apis/apiscan.yml", agent.next_job(), log=lambda _msg: None)
        assert status == "failed"
        job = client.get(f"/api/projects/{pid}/jobs").get_json()[0]
        assert job["status"] == "failed" and "no check could run" in job["error"]
    finally:
        platform.stop()
