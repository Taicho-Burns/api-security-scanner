"""One-command demo: the whole system in one window.

    python -m demo            (on Windows you can also double-click start-demo.bat)

Inside this single process it starts:
  * the vulnerable demo API      http://127.0.0.1:8000
  * the secure demo API          http://127.0.0.1:8001
  * the platform (dashboard)     http://127.0.0.1:5000, in demo mode
  * a demo agent, which scans whatever you queue on the dashboard

Then it creates a demo account and project, runs one CI-style scan of each
demo API (exactly what GitHub Actions would run), and opens your browser on
the dashboard, already logged in. Close the window or press Ctrl+C to stop.

Nothing about the security design changes: the platform still never scans
anything itself. The scans are done by the same agent code as in real use;
it just runs inside this window instead of on a separate machine. All data
lives in a temporary folder that is deleted when the demo stops.
"""
from __future__ import annotations

import argparse
import logging
import secrets
import shutil
import signal
import sys
import tempfile
import threading
import time
import webbrowser
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

import requests
from flask import Flask

from agent.agent import run_job
from demo_apis import BackgroundServer, port_is_free, secure_api, vulnerable_api
from scanner import report
from scanner.config import load_config
from scanner.engine import run_scan
from scanner.guard import check_target_allowed
from scanner.platform_client import PlatformClient
from server.app import create_app
from server.routes.demo import issue_login_link

ROOT = Path(__file__).resolve().parent.parent              # the project folder
CONFIG = ROOT / "demo_apis" / "apiscan.yml"                 # which endpoints the checks test
OPENAPI = {"vulnerable": ROOT / "demo_apis" / "openapi_vulnerable.json",
           "secure": ROOT / "demo_apis" / "openapi_secure.json"}

# The ports the README and the config file use. Tests pass 0 ("any free port").
DEFAULT_PORTS = {"vulnerable": 8000, "secure": 8001, "platform": 5000}
DEMO_EMAIL = "demo@example.com"
DATA_PREFIX = "api-scanner-demo-"   # name of the temporary data folder: api-scanner-demo-xxxxxxxx

AGENT_POLL_SECONDS = 1.0   # how often the demo agent asks for work (fast, so buttons feel instant)
# The secure demo API allows 15 requests per 10 seconds, and a scan uses them
# all. Scanning it again sooner would only measure our own previous scan, so
# the demo agent leaves this much time between two scans of it. (The
# vulnerable API has no rate limiter, so its scans never wait.)
SAME_API_GAP_SECONDS = 11.0

Log = Callable[[str], None]


class DemoError(RuntimeError):
    """A problem the user can fix (for example a port already in use)."""


@dataclass
class Demo:
    """Everything that makes up a running demo, as returned by start()."""
    servers: dict[str, BackgroundServer]
    app: Flask
    data_dir: tempfile.TemporaryDirectory
    password: str
    login_url: str
    project_id: int
    first_scans: list[dict]                       # one summary per CI-style scan at start-up
    stop_event: threading.Event = field(default_factory=threading.Event)
    agent_thread: threading.Thread | None = None

    @property
    def platform_url(self) -> str:
        """The dashboard's address, e.g. http://127.0.0.1:5000."""
        return self.servers["platform"].url

    def stop(self) -> None:
        """Stop the agent and all servers, then delete the demo data."""
        self.stop_event.set()                     # wakes the agent loop out of its wait
        if self.agent_thread is not None:
            self.agent_thread.join(timeout=10)
        for server in self.servers.values():
            server.stop()
        # Close the database file first; Windows cannot delete an open file.
        self.app.extensions["db"].kw["bind"].dispose()
        self.data_dir.cleanup()


def _port_message(name: str, port: int) -> str:
    """Explain a busy port in words the user can act on."""
    message = (f"Port {port} (for the {name}) is already in use. Another program is using it, "
               f"often an earlier demo or a `python -m server` / `python -m demo_apis...` window "
               f"that is still open. Close it and start the demo again.")
    if sys.platform == "darwin" and port == 5000:
        message += " On macOS, port 5000 is used by AirPlay Receiver, which can be switched off in System Settings."
    return message


def _remove_leftover_data() -> None:
    """Delete demo data left behind by a demo that ended abruptly (killed, or
    a crashed PC), which had no chance to clean up. Only called after the
    port check passed, i.e. when no other demo is running."""
    for folder in Path(tempfile.gettempdir()).glob(DATA_PREFIX + "*"):
        shutil.rmtree(folder, ignore_errors=True)


def _stop_on_signal(_signum, _frame) -> None:
    """Treat "please stop" signals like Ctrl+C, so the demo still cleans up."""
    raise KeyboardInterrupt


def _api_key(target: str) -> str:
    """'http://127.0.0.1:8001/' and 'http://127.0.0.1:8001' are the same API."""
    return urlsplit(target).netloc


def _agent_loop(platform_url: str, agent_key: str, stop: threading.Event,
                last_scan: dict[str, float], spaced: set[str], log: Log) -> None:
    """The demo agent: the real agent's run_job(), polled quickly in a thread.

    `spaced` holds the APIs with a rate limiter, whose scans are kept
    SAME_API_GAP_SECONDS apart; `last_scan` remembers when each was scanned."""
    platform = PlatformClient(platform_url, agent_key)
    while not stop.is_set():
        try:
            job = platform.next_job()
        except requests.HTTPError as e:
            if e.response is not None and e.response.status_code == 401:
                # Someone pressed "Revoke" on the demo agent's key: it can never work again.
                log("  The demo agent's key was revoked on the dashboard, so the demo agent has stopped. "
                    "Restart the demo to use the Scan buttons again.")
                return
            job = None                            # another platform error: try again shortly
        except requests.RequestException:
            job = None                            # platform busy or shutting down: try again
        if job is None:
            stop.wait(AGENT_POLL_SECONDS)         # like sleep(), but ends at once when stopping
            continue
        # Keep scans of a rate-limited API apart (see SAME_API_GAP_SECONDS).
        api = _api_key(job["target"])
        since_last = time.monotonic() - last_scan.get(api, float("-inf"))
        if api in spaced and since_last < SAME_API_GAP_SECONDS:
            log(f"  job #{job['id']}: waiting {SAME_API_GAP_SECONDS - since_last:.0f}s "
                f"(the API's rate limiter is still counting the previous scan)")
            stop.wait(SAME_API_GAP_SECONDS - since_last)
        if stop.is_set():
            break
        try:
            run_job(platform, str(CONFIG), job, log=log)
        except requests.RequestException as e:    # the scan itself never raises; the upload can
            log(f"  job #{job['id']}: could not reach the dashboard: {e.__class__.__name__}")
        last_scan[api] = time.monotonic()


def start(ports: dict[str, int] | None = None, log: Log = print, remove_leftovers: bool = False) -> Demo:
    """Start everything and return the running Demo. Raises DemoError for
    problems the user can fix. Whatever was already started is stopped again
    if a later step fails, so no port is left blocked.

    remove_leftovers: also delete data folders of earlier demos that did not
    stop cleanly (the real launcher does; the tests, which run several demos
    at once, do not)."""
    ports = {**DEFAULT_PORTS, **(ports or {})}
    for name, label in (("vulnerable", "vulnerable demo API"), ("secure", "secure demo API"),
                        ("platform", "dashboard")):
        if ports[name] and not port_is_free(ports[name]):
            raise DemoError(_port_message(label, ports[name]))
    if remove_leftovers:
        _remove_leftover_data()

    servers: dict[str, BackgroundServer] = {}
    data_dir = tempfile.TemporaryDirectory(prefix=DATA_PREFIX, ignore_cleanup_errors=True)
    app = None
    try:
        # 1) The two demo APIs.
        servers["vulnerable"] = BackgroundServer(vulnerable_api.create_app(), ports["vulnerable"])
        servers["secure"] = BackgroundServer(secure_api.create_app(), ports["secure"])
        log(f"  Vulnerable demo API ... {servers['vulnerable'].url}")
        log(f"  Secure demo API ....... {servers['secure'].url}")

        # 2) The platform in demo mode, with a fresh database in the temporary folder.
        db_file = Path(data_dir.name) / "demo.db"
        app = create_app({
            "DATABASE_URL": f"sqlite:///{db_file.as_posix()}",   # forward slashes work on Windows too
            "SECRET_KEY": secrets.token_hex(32),                  # new key per run: old cookies are invalid
            "SESSION_COOKIE_SECURE": False,                       # plain http on 127.0.0.1, whatever COOKIE_SECURE says
            "DEMO_MODE": True,
            "DEMO_EMAIL": DEMO_EMAIL,
            "DEMO_TARGETS": [{"label": "vulnerable API", "url": servers["vulnerable"].url},
                             {"label": "secure API", "url": servers["secure"].url}],
        })
        servers["platform"] = BackgroundServer(app, ports["platform"])
        log(f"  Dashboard ............. {servers['platform'].url}")

        # 3) Account, project and agent key, created through the platform's own
        #    routes (Flask's test client calls them in-process), so the same
        #    validation, hashing and audit logging apply as for a real user.
        password = secrets.token_urlsafe(9)
        web = app.test_client()
        registered = web.post("/api/auth/register", json={"email": DEMO_EMAIL, "password": password})
        web.get(registered.get_json()["confirm_link"])           # confirm the email address
        web.post("/api/auth/login", json={"email": DEMO_EMAIL, "password": password})
        project = web.post("/api/projects", json={"name": "Demo API",
                                                  "repo": "Taicho-Burns/api-security-scanner"}).get_json()
        agent_key = web.post(f"/api/projects/{project['id']}/agent-keys",
                             json={"name": "demo-agent (runs in the demo window)"}).get_json()["agent_key"]
        log("  Demo account and project created")

        # 4) One CI-style scan of each API, uploaded with the project token,
        #    so the dashboard has results to show from the first second.
        uploader = PlatformClient(servers["platform"].url, project["token"])
        last_scan: dict[str, float] = {}
        first_scans = []
        log("  First scans (CI mode with the OpenAPI file check, as GitHub Actions would run them):")
        for name in ("vulnerable", "secure"):
            cfg = load_config(str(CONFIG))
            cfg.target, cfg.openapi = servers[name].url, str(OPENAPI[name])
            check_target_allowed(cfg.target)                     # local target: always allowed
            findings, rep = run_scan(cfg, warn=log)
            last_scan[_api_key(cfg.target)] = time.monotonic()
            uploaded = uploader.upload_report(rep)
            if uploaded.status_code != 201:
                raise DemoError(f"the dashboard did not accept the first scan (HTTP {uploaded.status_code})")
            result = "FAILED" if report.exit_code(findings, cfg.fail_on) else "PASSED"
            s = rep["summary"]
            first_scans.append({"target": cfg.target, "result": result, **s})
            log(f"    {cfg.target}  ->  {result}   {s['high']} high, {s['medium']} medium, "
                f"{s['low']} low, {s['pass']} passed")

        demo = Demo(servers=servers, app=app, data_dir=data_dir, password=password,
                    login_url=issue_login_link(app, DEMO_EMAIL, project["id"], servers["platform"].url),
                    project_id=project["id"], first_scans=first_scans)

        # 5) The demo agent, in a background thread.
        demo.agent_thread = threading.Thread(
            target=_agent_loop,
            args=(demo.platform_url, agent_key, demo.stop_event, last_scan,
                  {_api_key(servers["secure"].url)}, log),
            daemon=True, name="demo-agent")
        demo.agent_thread.start()
        log("  Demo agent running: it scans whatever you queue on the dashboard")
        return demo
    except Exception:
        # Undo what was started, so a second attempt does not find the ports taken.
        for server in servers.values():
            server.stop()
        if app is not None:
            app.extensions["db"].kw["bind"].dispose()
        data_dir.cleanup()
        raise


def main(argv: list[str] | None = None) -> int:
    """`python -m demo`: start everything, open the browser, wait for Ctrl+C."""
    parser = argparse.ArgumentParser(prog="python -m demo",
                                     description="Start the whole API Security Scanner demo in one window.")
    parser.add_argument("--no-browser", action="store_true", help="do not open the browser automatically")
    args = parser.parse_args(argv)
    report.make_console_safe()
    logging.getLogger("werkzeug").setLevel(logging.WARNING)   # no log line for every single request

    line = "-" * 68
    print(f"API Security Scanner - demo\n{line}\nStarting...")
    try:
        demo = start(log=print, remove_leftovers=True)
    except DemoError as e:
        print(f"\nCannot start the demo: {e}")
        return 1

    # Stop cleanly not only on Ctrl+C but also on SIGTERM ("kill"), and on
    # Windows on SIGBREAK, which Python receives when the console window is
    # closed (Windows then allows a few seconds to finish).
    for name in ("SIGTERM", "SIGBREAK"):
        if hasattr(signal, name):
            signal.signal(getattr(signal, name), _stop_on_signal)

    try:
        print(f"{line}\nReady. Your browser should open on the dashboard, already logged in.")
        print(f"If it does not, open {demo.platform_url} and log in with:")
        print(f"    email:    {DEMO_EMAIL}\n    password: {demo.password}")
        print("\nOn the dashboard: Overview -> Run a scan, and the Agent mode tab.")
        print("To stop everything, close this window or press Ctrl+C.")
        print(f"The demo data is temporary and is deleted when the demo stops.\n{line}\nActivity:")
        if not args.no_browser:
            webbrowser.open(demo.login_url)
        while True:
            time.sleep(0.5)   # short sleeps: Ctrl+C is noticed quickly on every OS
    except KeyboardInterrupt:
        print("\nStopping...")
    finally:
        demo.stop()
    print("Stopped. The demo data was deleted.")
    return 0
