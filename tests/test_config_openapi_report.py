"""Config loading, OpenAPI analysis/discovery, and report output."""
import json

import pytest

from scanner.config import RATE_LIMIT_HARD_CAP, ConfigError, ScanConfig, fill_from_openapi, load_config
from scanner.findings import Finding
from scanner.openapi_check import analyze_openapi, discover_targets, load_spec
from scanner.report import build_report, exit_code, to_markdown


# ---------------------------------------------------------------- config
def test_demo_config_loads(demo_cfg):
    assert demo_cfg.target == "http://127.0.0.1:8000"
    assert demo_cfg.protected_paths == ["/api/account"]
    assert demo_cfg.access_control.configured


def test_token_env_wins_over_inline_token(monkeypatch):
    monkeypatch.setenv("SCANNER_USER_A_TOKEN", "from-env")
    assert load_config("demo_apis/apiscan.yml").access_control.token == "from-env"


def test_rate_limit_burst_is_capped(tmp_path):
    f = tmp_path / "c.yml"
    f.write_text("checks:\n  rate_limiting:\n    path: /x\n    max_requests: 5000\n")
    assert load_config(str(f)).rate_limit_requests == RATE_LIMIT_HARD_CAP


@pytest.mark.parametrize("text", [
    "fail_on: critical\n",
    "checks:\n  access_control:\n    path: /no/placeholder\n",
    "checks:\n  sql_injection:\n    endpoints:\n      - path: /x\n",
    "- just\n- a list\n",
    "max_requests: lots\n",                         # not a number
    "checks:\n  rate_limiting:\n    max_requests: 0\n",
    "checks: [authentication]\n",                   # a list where a mapping belongs
    "checks: {authentication: [\n",                  # broken YAML syntax
])
def test_bad_config_rejected(tmp_path, text):
    f = tmp_path / "c.yml"
    f.write_text(text)
    with pytest.raises(ConfigError):
        load_config(str(f))


def test_missing_config_file():
    with pytest.raises(ConfigError):
        load_config("does/not/exist.yml")


def test_broken_json_config_and_openapi_files(tmp_path):
    bad = tmp_path / "c.json"
    bad.write_text("{not json")
    with pytest.raises(ConfigError):
        load_config(str(bad))
    spec = tmp_path / "openapi.yml"
    spec.write_text("paths: {broken: [\n")
    with pytest.raises(ValueError):                  # the scan then continues without it
        load_spec(str(spec))


# ---------------------------------------------------------------- OpenAPI
def test_vulnerable_spec_flagged():
    titles = {f.title for f in analyze_openapi(load_spec("demo_apis/openapi_vulnerable.json"))}
    assert {"Server URL uses plain HTTP", "No security schemes defined",
            "Operations with no security requirement"} <= titles


def test_secure_spec_passes_and_explicit_public_is_respected():
    findings = analyze_openapi(load_spec("demo_apis/openapi_secure.json"))
    assert [f.severity for f in findings] == ["pass"]


def test_discovery_fills_only_empty_config():
    discovered = discover_targets(load_spec("demo_apis/openapi_secure.json"))
    assert discovered["protected_paths"] == ["/api/account"]
    assert discovered["query_params"] == [("/api/items", "q")]
    cfg = ScanConfig(protected_paths=["/mine"])
    fill_from_openapi(cfg, discovered)
    assert cfg.protected_paths == ["/mine"]                 # explicit config wins
    assert cfg.injection_endpoints[0].param == "q"           # empty part was filled


# ---------------------------------------------------------------- report
def F(sev):
    return Finding("x", "t", sev, "o", "d")


@pytest.mark.parametrize("sevs, fail_on, code", [
    (["pass", "info"], "high", 0), (["medium"], "high", 0), (["medium"], "medium", 1),
    (["low"], "low", 1), (["high", "pass"], "high", 1), ([], "high", 0),
])
def test_exit_code_threshold(sevs, fail_on, code):
    assert exit_code([F(s) for s in sevs], fail_on) == code


def test_report_sorted_and_tagged_with_commit(monkeypatch):
    monkeypatch.setenv("GITHUB_SHA", "3f2a1c9deadbeef")
    monkeypatch.setenv("GITHUB_REF_NAME", "main")
    rep = build_report("http://127.0.0.1:8000", [F("pass"), F("high"), F("medium")], requests_sent=7)
    assert [f["severity"] for f in rep["findings"]] == ["high", "medium", "pass"]
    assert rep["commit"] == "3f2a1c9" and rep["branch"] == "main"
    assert json.loads(json.dumps(rep))["summary"]["high"] == 1


def test_markdown_has_one_row_per_finding():
    rep = build_report("http://t", [F("high"), F("pass")], 2)
    assert to_markdown(rep).count("\n| ") == 3   # header + 2 rows (separator starts with |---)


def test_single_protected_path_without_a_list(tmp_path):
    # "protected_paths: /api/account" must mean one path, not 12 one-letter paths.
    f = tmp_path / "c.yml"
    f.write_text("checks:\n  authentication:\n    protected_paths: /api/account\n")
    assert load_config(str(f)).protected_paths == ["/api/account"]
