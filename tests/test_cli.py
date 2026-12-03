"""The command line, as the GitHub Action runs it."""
import json
import os
import subprocess
import sys
from pathlib import Path

from scanner.cli import main

ROOT = Path(__file__).resolve().parents[1]

CFG = ["--config", "demo_apis/apiscan.yml", "--no-color"]


def test_vulnerable_api_fails_build(vulnerable_url, tmp_path, monkeypatch):
    monkeypatch.delenv("SCANNER_USER_A_TOKEN", raising=False)
    out = tmp_path / "report.json"
    summary = tmp_path / "summary.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    code = main(CFG + ["--target", vulnerable_url, "--openapi", "demo_apis/openapi_vulnerable.json",
                       "--json-out", str(out)])
    assert code == 1
    report = json.loads(out.read_text(encoding="utf-8"))
    assert report["summary"]["high"] == 3 and report["summary"]["medium"] == 4
    assert "API Security Scanner" in summary.read_text(encoding="utf-8")


def test_secure_api_passes_build(secure_url, monkeypatch):
    monkeypatch.delenv("SCANNER_USER_A_TOKEN", raising=False)
    assert main(CFG + ["--target", secure_url, "--openapi", "demo_apis/openapi_secure.json"]) == 0


def test_fail_on_medium_fails_on_missing_rate_limit(vulnerable_url):
    assert main(CFG + ["--target", vulnerable_url, "--fail-on", "medium"]) == 1


def test_public_target_refused():
    assert main(["--target", "https://example.com"]) == 2


def test_unreachable_target_is_an_error_not_a_pass():
    assert main(CFG + ["--target", "http://127.0.0.1:9"]) == 2


def test_missing_target_and_bad_config():
    assert main([]) == 2
    assert main(["--config", "nope.yml"]) == 2


def test_output_redirected_on_japanese_windows_does_not_crash(secure_url):
    # Redirected output on Japanese Windows uses the cp932 code page, which cannot
    # encode characters such as "—". The scan must still finish with its real result.
    env = dict(os.environ, PYTHONIOENCODING="cp932")
    env.pop("SCANNER_USER_A_TOKEN", None)
    r = subprocess.run([sys.executable, "-m", "scanner", *CFG, "--target", secure_url,
                        "--openapi", "demo_apis/openapi_secure.json"],
                       cwd=ROOT, env=env, capture_output=True, timeout=60)
    assert b"Traceback" not in r.stderr
    assert r.returncode == 0


def test_broken_openapi_file_is_a_warning_not_a_crash(secure_url, tmp_path, monkeypatch, capsys):
    # A document with the wrong shape ("paths" is a list): the scan still runs.
    monkeypatch.delenv("SCANNER_USER_A_TOKEN", raising=False)
    spec = tmp_path / "openapi.json"
    spec.write_text('{"paths": ["not", "a", "mapping"], "servers": ["x"]}')
    assert main(CFG + ["--target", secure_url, "--openapi", str(spec)]) == 0
