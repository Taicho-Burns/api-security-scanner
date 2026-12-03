# API Security Scanner

[![self-test](https://github.com/Taicho-Burns/api-security-scanner/actions/workflows/self-test.yml/badge.svg)](https://github.com/Taicho-Burns/api-security-scanner/actions/workflows/self-test.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)

**English** · [日本語](README.ja.md)

A web service that checks a REST API for four common security weaknesses on every
`git push`, and explains how to fix what it finds. It is built so that it **cannot be
used against APIs you do not control**: scans only ever run on the API owner's side,
never from the platform's server.

This is a personal learning project (個人開発). Its results are findings to confirm,
not a replacement for a professional security assessment.

![Dashboard overview](docs/images/dashboard-overview.png)

---

## What it checks

| Check | OWASP category | How |
|---|---|---|
| Authentication | API2:2023 Broken Authentication | Calls endpoints that should require login, with no credentials |
| SQL injection | A05:2025 Injection | Three **read-only** probes; looks for leaked database errors and for boolean-based differences |
| Object-level access control (BOLA/IDOR) | API1:2023 Broken Object Level Authorization | Test user A asks for user B's object |
| Rate limiting | API4:2023 Unrestricted Resource Consumption | A short burst (capped at 100 requests); looks for HTTP 429 |
| OpenAPI document (static) | A01 / A04:2025 | Undeclared security, plain-HTTP servers. Sends no traffic |

Every finding has a severity (high / medium / low / pass / info), a confidence level,
the evidence (status codes, response snippets), and a concrete fix.

## Two ways to run scans

```mermaid
flowchart LR
  subgraph P1["Phase 1 · CI mode (main)"]
    dev[Developer] -- git push --> gh[GitHub]
    gh -- starts --> runner
    subgraph runner[GitHub Actions runner]
      api1[Your API on localhost] <-- 4 checks --> sc[Scanner]
    end
  end
  subgraph P2["Phase 2 · Agent mode"]
    agent[Agent on owner's machine] -- scans --> api2[Owner's deployed API]
  end
  sc -- results --> platform[(Platform: dashboard + DB)]
  agent -- polls for jobs over HTTPS --> platform
  platform -. DNS TXT check .-> dns[(DNS)]
```

**Phase 1, CI mode.** The scanner is a GitHub Action. On every push it starts your API
on `localhost` inside the temporary CI runner and scans that copy. A high-severity
finding fails the job, so the pull request gets a ❌. Scan traffic never leaves the runner.

**Phase 2, agent mode.** For APIs that are already deployed. You prove you control the
domain with a DNS TXT record (the same idea as Let's Encrypt's DNS-01 challenge), then run
a small agent on your own machine. It polls the platform for jobs over HTTPS and scans from
your own network. The platform re-checks the TXT record before every scan.

![Agent mode](docs/images/agent-mode.png)

## How it stays safe to publish

- **Target guard.** Before sending a single request, the scanner refuses any public host
  unless the platform confirms it is DNS-verified. Hostnames are resolved, so a public
  name that points at a private address is still treated correctly (`scanner/guard.py`).
- **The platform never scans.** It only issues jobs and stores results, and it stores
  results only for localhost/private targets or verified domains.
- **Non-destructive checks.** Only GET requests and read-only probe strings. A request
  budget per scan, no redirects followed (so a target cannot bounce the scanner elsewhere).
- **Platform hardening.** Passwords hashed with scrypt; tokens and keys stored only as
  SHA-256 hashes and shown once; login throttling; JSON-only writes plus SameSite cookies
  against CSRF; security headers (CSP, X-Frame-Options); an audit log of every action.
- **GitHub Action hardening.** Inputs reach the shell only through environment variables,
  never through `${{ }}` interpolation, which prevents command injection.

## Quick start: the one-click demo

Requires Python 3.10 or newer.

1. Download the project (**Code → Download ZIP** on GitHub, or `git clone`) and unzip it.
2. **Windows:** double-click **`start-demo.bat`**. **macOS/Linux:** run `python -m demo` in the project folder.
   The first start installs the required Python packages.
3. Your browser opens on the dashboard, already logged in, with the first two scans in it.
   Click **Scan the vulnerable API** or **Scan the secure API**, or try the **Agent mode** tab.

Close the demo window (or press Ctrl+C) to stop everything. The demo data is temporary
and is deleted when the demo stops.

The demo window starts both demo APIs, the dashboard and an agent in one process, and
shows what is happening:

```
Starting...
  Vulnerable demo API ... http://127.0.0.1:8000
  Secure demo API ....... http://127.0.0.1:8001
  Dashboard ............. http://127.0.0.1:5000
  Demo account and project created
  First scans (CI mode with the OpenAPI file check, as GitHub Actions would run them):
    http://127.0.0.1:8000  ->  FAILED   3 high, 4 medium, 0 low, 0 passed
    http://127.0.0.1:8001  ->  PASSED   0 high, 0 medium, 0 low, 5 passed
  Demo agent running: it scans whatever you queue on the dashboard
```

Demo mode changes nothing about the safety design: the platform still never scans. The
scans are done by the normal agent code, which simply runs inside the demo window. The
demo-only extras, a one-time login link and a **simulate DNS record** button for domain
verification, exist only when the platform is started by the demo, which listens on
127.0.0.1 only.

### Running the parts by hand

This is what CI mode does, step by step (one PowerShell window per server):

```powershell
python -m pip install -r requirements.txt
python -m demo_apis.vulnerable_api      # window 1: http://127.0.0.1:8000
python -m demo_apis.secure_api          # window 2: http://127.0.0.1:8001

# window 3: scan them
python -m scanner --config demo_apis/apiscan.yml --openapi demo_apis/openapi_vulnerable.json
python -m scanner --config demo_apis/apiscan.yml --target http://127.0.0.1:8001 --openapi demo_apis/openapi_secure.json
```

The first scan reports 3 high and 4 medium findings and exits with code 1 (a failing
build). The second passes with exit code 0. `python -m scanner --target https://example.com`
is refused with exit code 2. Wait about 10 seconds between two scans of the secure API:
its rate limiter (one of the things being tested) is still counting the previous scan.

For the dashboard on its own, run `python -m server` and open http://127.0.0.1:5000.
Create an account (it is confirmed automatically when no mail server is configured),
create a project, and upload scans with the token it shows:

```powershell
$env:SCANNER_TOKEN="scn_..."
python -m scanner --config demo_apis/apiscan.yml --platform http://127.0.0.1:5000
```

On macOS/Linux use `export SCANNER_TOKEN=scn_...` instead of `$env:...`.
With Docker: `docker compose up --build` (platform + PostgreSQL).

## Use it in your own repository

1. Copy [`demo_apis/apiscan.yml`](demo_apis/apiscan.yml) to your repository as `apiscan.yml`
   and change the paths to your API's endpoints.
2. Copy [`examples/example-workflow.yml`](examples/example-workflow.yml) to
   `.github/workflows/api-security.yml` and change the line that starts your API.
3. Optional: add the secrets `API_SCANNER_TOKEN` (to upload to your dashboard) and
   `SCANNER_USER_A_TOKEN` (a test user's token for the access-control check).

Endpoints missing from `apiscan.yml` are discovered from your OpenAPI file when you pass
one. A check with nothing to test reports `info: skipped`, and a scan where no check could
run (for example, the API did not start) exits with code 2 instead of passing silently.

## Documentation

- **Technical description (Word):** [English](docs/API_Security_Scanner_How_It_Works_EN.docx) ·
  [日本語](docs/API_Security_Scanner_How_It_Works_JA.docx). Architecture, how each check
  decides, the platform's security controls, agent mode, testing, and known limits.
- **Interactive diagram:** [`docs/how-it-works-diagram.html`](docs/how-it-works-diagram.html).
  Download it and open it in a browser. It animates each scenario step by step, names the
  file that handles each step, and switches between English and Japanese.
- **Diagram images:** CI mode ([EN](docs/images/diagram-ci-en.png) · [JA](docs/images/diagram-ci-ja.png)),
  agent mode ([EN](docs/images/diagram-agent-en.png) · [JA](docs/images/diagram-agent-ja.png)).

## Project layout

```
scanner/        scanning engine: config, target guard, HTTP client, 4 checks, OpenAPI check, report, CLI
action/         the GitHub Action (composite)
server/         platform: Flask API (auth, projects, agent mode, scanner endpoints, demo-only routes) + dashboard
web/            dashboard source (React + Recharts), built into server/static/app.js
agent/          Phase 2 agent: polls for jobs, scans locally, uploads results
demo/           the one-command demo (python -m demo); start-demo.bat runs it on Windows
demo_apis/      a deliberately vulnerable API, a fixed one, their OpenAPI files and scan config
tests/          99 tests: unit, platform, agent mode, demo, end to end over real HTTP
docs/           screenshots and design documents (English / Japanese)
```

## Development

```powershell
python -m pytest -q                      # 99 tests, about 10 seconds
python -m pip install pyflakes; python -m pyflakes scanner server agent demo_apis demo tests
cd web; npm install; npm run build       # only needed after changing the dashboard source
```

The [`self-test`](.github/workflows/self-test.yml) workflow runs on every push. It runs
the tests, checks that the Action fails the vulnerable API and passes the secure one,
checks that a public host is refused, and builds and starts both Docker images.

## Known limits

- Four checks cover common problems, not all of them. A pass means "this check found
  nothing", not "the API is secure".
- The scanner and agent run on the user's side, so someone could modify them. That is no
  different from free tools such as OWASP ZAP. The traffic would carry their own IP, and
  the platform refuses to store results or create jobs for unverified targets. The same
  applies to DNS tricks such as a domain whose answer changes during a scan (DNS
  rebinding): the target guard stops mistakes and casual misuse, not a determined person
  on their own machine.
- Login throttling is kept in memory per server process; a multi-server deployment would
  keep it in Redis or the database.

## About AI use

I built this project with help from AI tools (Claude). I decided the design myself (CI mode first, then agent mode, and the rule that only the owner of an API can scan it) and checked that it works.

## License

[MIT](LICENSE)
