"""Whole system over real HTTP: platform + demo API + scanner CLI + agent."""
import requests

from agent.agent import main as agent_main
from conftest import LiveServer
from scanner.cli import main as scanner_main


def logged_in_session(base: str) -> requests.Session:
    s = requests.Session()
    r = s.post(f"{base}/api/auth/register", json={"email": "e2e@example.com", "password": "password123"})
    s.get(r.json()["confirm_link"])
    s.post(f"{base}/api/auth/login", json={"email": "e2e@example.com", "password": "password123"})
    return s


def test_ci_scan_and_agent_job_reach_the_dashboard(app, vulnerable_url, monkeypatch):
    platform = LiveServer(app)
    try:
        web = logged_in_session(platform.url)
        project = web.post(f"{platform.url}/api/projects", json={"name": "E2E"}).json()

        # Phase 1: the CI scanner uploads its results with the project token.
        monkeypatch.setenv("SCANNER_TOKEN", project["token"])
        code = scanner_main(["--config", "demo_apis/apiscan.yml", "--target", vulnerable_url,
                             "--platform", platform.url, "--no-color"])
        assert code == 1
        runs = web.get(f"{platform.url}/api/projects/{project['id']}/runs").json()
        assert runs[0]["mode"] == "ci" and runs[0]["high"] == 3

        # Phase 2: queue a job from the dashboard; the agent picks it up once.
        key = web.post(f"{platform.url}/api/projects/{project['id']}/agent-keys", json={}).json()["agent_key"]
        web.post(f"{platform.url}/api/projects/{project['id']}/jobs", json={"target": vulnerable_url})
        monkeypatch.setenv("AGENT_KEY", key)
        assert agent_main(["--platform", platform.url, "--config", "demo_apis/apiscan.yml", "--once"]) == 0

        jobs = web.get(f"{platform.url}/api/projects/{project['id']}/jobs").json()
        runs = web.get(f"{platform.url}/api/projects/{project['id']}/runs").json()
        assert jobs[0]["status"] == "done"
        assert runs[0]["mode"] == "agent" and runs[0]["job_id"] == jobs[0]["id"] and runs[0]["high"] == 3
    finally:
        platform.stop()
