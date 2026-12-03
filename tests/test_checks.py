"""Each check must find its planted weakness and pass the fixed API."""
import pytest

from scanner.checks import access_control, authentication, rate_limiting, run_all, sql_injection
from scanner.config import ScanConfig
from scanner.findings import count_by_severity
from scanner.http_client import BudgetExceeded, ScanClient


def severities(findings):
    return [f.severity for f in findings]


@pytest.mark.parametrize("check, expected", [
    (authentication, "high"), (sql_injection, "high"),
    (access_control, "high"), (rate_limiting, "medium"),
])
def test_check_finds_weakness_in_vulnerable_api(check, expected, vulnerable_url, demo_cfg):
    findings = check.run(ScanClient(vulnerable_url), demo_cfg)
    assert severities(findings) == [expected]


@pytest.mark.parametrize("check", [authentication, sql_injection, access_control, rate_limiting])
def test_check_passes_secure_api(check, secure_url, demo_cfg):
    findings = check.run(ScanClient(secure_url), demo_cfg)
    assert severities(findings) == ["pass"]


def test_full_scan_counts(vulnerable_url, secure_url, demo_cfg):
    assert count_by_severity(run_all(ScanClient(vulnerable_url), demo_cfg))["high"] == 3
    assert count_by_severity(run_all(ScanClient(secure_url), demo_cfg))["pass"] == 4


@pytest.mark.parametrize("check", [authentication, sql_injection, access_control, rate_limiting])
def test_unconfigured_check_is_skipped_not_failed(check, vulnerable_url):
    findings = check.run(ScanClient(vulnerable_url), ScanConfig(target=vulnerable_url))
    assert severities(findings) == ["info"]


def test_unreachable_target_gives_info(demo_cfg):
    findings = authentication.run(ScanClient("http://127.0.0.1:9", timeout=1), demo_cfg)
    assert severities(findings) == ["info"]


def test_request_budget_is_enforced(vulnerable_url):
    client = ScanClient(vulnerable_url, max_requests=2)
    client.get("/api/items")
    client.get("/api/items")
    with pytest.raises(BudgetExceeded):
        client.get("/api/items")


def test_run_all_stops_cleanly_when_budget_runs_out(vulnerable_url, demo_cfg):
    findings = run_all(ScanClient(vulnerable_url, max_requests=3), demo_cfg)
    assert findings[-1].title.startswith("Stopped: request budget")


def test_client_never_leaves_target_host(vulnerable_url):
    client = ScanClient(vulnerable_url)
    # A full URL to another host in a config path is refused...
    with pytest.raises(ValueError):
        client.url("http://evil.example/steal")
    # ...and a protocol-relative one becomes a harmless path on the target.
    assert client.url("//evil.example/steal") == vulnerable_url + "/evil.example/steal"


def test_client_keeps_base_path():
    assert ScanClient("http://127.0.0.1:8000/v1").url("/items") == "http://127.0.0.1:8000/v1/items"


def test_rate_limited_api_is_reported_as_not_tested():
    # A secure API that allows only one request, which we use up first. Every
    # check must then say "not tested" (info), not guess a pass or a problem.
    from conftest import LiveServer
    from demo_apis import secure_api
    from scanner.config import load_config

    server = LiveServer(secure_api.create_app(limit=1, window=60))
    try:
        cfg = load_config("demo_apis/apiscan.yml")
        client = ScanClient(server.url)
        client.get("/api/items")                      # uses the only allowed request
        for check in (authentication, sql_injection, access_control):
            finding = check.run(client, cfg)[0]
            assert finding.severity == "info" and finding.title.startswith("Not tested")
    finally:
        server.stop()


def test_access_control_path_with_other_braces(vulnerable_url, demo_cfg):
    # "{id}" is replaced; any other "{...}" in the path must not crash the check.
    demo_cfg.access_control.path = "/api/users/{id}/profile?view={full}"
    assert access_control.run(ScanClient(vulnerable_url), demo_cfg)[0].severity == "high"
