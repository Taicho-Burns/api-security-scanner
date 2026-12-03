"""Scan configuration: which endpoints each check should test.

A scan is described by a small YAML (or JSON) file, usually `apiscan.yml` in
the root of the repository being scanned. Example:

    target: http://localhost:8000
    openapi: openapi.json
    fail_on: high
    checks:
      authentication:
        protected_paths: [/api/account]
      sql_injection:
        endpoints:
          - {path: /api/items, param: q}
      access_control:
        path: /api/users/{id}/profile
        own_id: "1"
        other_id: "2"
        token_env: SCANNER_USER_A_TOKEN
      rate_limiting:
        path: /api/items
        max_requests: 25

Anything missing from the file can be filled in from the API's OpenAPI document
(see openapi_check.discover_targets). A check with nothing to test is reported
as "info: skipped" instead of failing.
"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass, field

# Hard upper limit for the rate-limiting burst, whatever the config says. The
# scanner is a testing tool, not a load generator.
RATE_LIMIT_HARD_CAP = 100
# Limits for the whole scan's request budget (see http_client.ScanClient).
MAX_REQUESTS_DEFAULT = 300
MAX_REQUESTS_LIMIT = 1000


class ConfigError(ValueError):
    """Raised for a config file that cannot be used. The CLI prints the
    message and exits with code 2 instead of showing a Python traceback."""


@dataclass
class InjectionEndpoint:
    """One endpoint for the SQL injection check: GET <path>?<param>=<probe>."""
    path: str
    param: str


@dataclass
class AccessControlConfig:
    """Settings for the object-level access-control (BOLA) check."""
    path: str = ""            # template with "{id}", e.g. /api/users/{id}/profile
    own_id: str = ""          # an object that belongs to test user A
    other_id: str = ""        # an object that belongs to test user B
    token: str = ""           # test user A's token (resolved from token_env if set)

    @property
    def configured(self) -> bool:
        """True when all four settings needed by the check are present."""
        # The check needs all four values; with any of them missing it is skipped.
        return bool(self.path and self.own_id and self.other_id and self.token)


@dataclass
class ScanConfig:
    """Everything one scan needs. Built from the config file, then the CLI
    flags (--target, --openapi, --fail-on) may overwrite single fields."""
    target: str = ""                    # base URL of the API, e.g. http://127.0.0.1:8000
    openapi: str = ""                   # optional path to the API's OpenAPI document
    fail_on: str = "high"               # lowest severity that fails the build
    max_requests: int = MAX_REQUESTS_DEFAULT
    protected_paths: list[str] = field(default_factory=list)
    injection_endpoints: list[InjectionEndpoint] = field(default_factory=list)
    access_control: AccessControlConfig = field(default_factory=AccessControlConfig)
    rate_limit_path: str = ""
    rate_limit_requests: int = 25       # size of the rate-limit burst


def _read_file(path: str) -> dict:
    """Read a YAML or JSON file and return its top-level mapping."""
    try:
        with open(path, "r", encoding="utf-8") as fh:
            text = fh.read()
    except FileNotFoundError:
        raise ConfigError(f"config file not found: {path}") from None
    except OSError as e:
        raise ConfigError(f"cannot read config file {path}: {e}") from None
    try:
        if path.endswith(".json"):
            data = json.loads(text)
        else:
            import yaml  # imported lazily so JSON-only users do not need PyYAML
            data = yaml.safe_load(text)
    except Exception as e:  # noqa: BLE001 - JSON and YAML raise different error types
        # Turn a syntax error into a ConfigError, so the user sees one clear
        # line ("Config error: ...") rather than a long traceback.
        raise ConfigError(f"{path} is not valid {'JSON' if path.endswith('.json') else 'YAML'}: {e}") from None
    if data is None:
        return {}  # an empty file is allowed and means "all defaults"
    if not isinstance(data, dict):
        raise ConfigError("config file must contain a mapping at the top level")
    return data


def _section(data: dict, name: str) -> dict:
    """Return data[name] as a dict, or {} when it is missing. Anything else
    (for example a list written by mistake) is a config error."""
    value = data.get(name) or {}
    if not isinstance(value, dict):
        raise ConfigError(f"'{name}' must be a mapping")
    return value


def _paths(value, name: str) -> list[str]:
    """A list of paths. A single path written without a list is accepted too
    (without this, "/api/x" would be split into its characters)."""
    if value is None or value == "":
        return []
    if isinstance(value, str):
        return [value]
    if not isinstance(value, list):
        raise ConfigError(f"{name} must be a list of paths")
    return [str(p) for p in value]


def _int(value, name: str, default: int) -> int:
    """Convert a config value to int, with a clear error for text like "many"."""
    if value is None or value == "":
        return default
    try:
        return int(value)
    except (TypeError, ValueError):
        raise ConfigError(f"{name} must be a whole number (got {value!r})") from None


def load_config(path: str | None) -> ScanConfig:
    """Build a ScanConfig from a file (or return defaults when path is None)."""
    cfg = ScanConfig()
    if not path:
        return cfg
    data = _read_file(path)
    checks = _section(data, "checks")

    cfg.target = str(data.get("target") or "")
    cfg.openapi = str(data.get("openapi") or "")
    cfg.fail_on = str(data.get("fail_on") or "high")
    cfg.max_requests = _int(data.get("max_requests"), "max_requests", MAX_REQUESTS_DEFAULT)

    auth = _section(checks, "authentication")
    cfg.protected_paths = _paths(auth.get("protected_paths"), "authentication.protected_paths")

    sqli = _section(checks, "sql_injection")
    endpoints = sqli.get("endpoints") or []
    if not isinstance(endpoints, list):
        raise ConfigError("sql_injection.endpoints must be a list of {path, param} entries")
    for item in endpoints:
        if not isinstance(item, dict) or "path" not in item or "param" not in item:
            raise ConfigError("each sql_injection endpoint needs 'path' and 'param'")
        cfg.injection_endpoints.append(InjectionEndpoint(str(item["path"]), str(item["param"])))

    ac = _section(checks, "access_control")
    # Secrets should come from the environment (e.g. a GitHub secret), so
    # token_env wins over an inline token. The inline form exists only so the
    # bundled demo works without any setup.
    token = os.environ.get(str(ac["token_env"]), "") if ac.get("token_env") else ""
    cfg.access_control = AccessControlConfig(
        path=str(ac.get("path") or ""),
        own_id=str(ac.get("own_id") or ""),
        other_id=str(ac.get("other_id") or ""),
        token=token or str(ac.get("token") or ""),
    )
    if cfg.access_control.path and "{id}" not in cfg.access_control.path:
        raise ConfigError("access_control.path must contain '{id}'")

    rl = _section(checks, "rate_limiting")
    cfg.rate_limit_path = str(rl.get("path") or "")
    # min() applies the hard cap silently: asking for 5000 requests gives 100.
    cfg.rate_limit_requests = min(_int(rl.get("max_requests"), "rate_limiting.max_requests", 25),
                                  RATE_LIMIT_HARD_CAP)

    validate(cfg)
    return cfg


def validate(cfg: ScanConfig) -> None:
    """Reject values that would make the scan meaningless or unsafe."""
    if cfg.fail_on not in ("high", "medium", "low"):
        raise ConfigError("fail_on must be high, medium or low")
    if not 1 <= cfg.max_requests <= MAX_REQUESTS_LIMIT:
        raise ConfigError(f"max_requests must be between 1 and {MAX_REQUESTS_LIMIT}")
    if cfg.rate_limit_requests < 1:
        raise ConfigError("rate_limiting.max_requests must be at least 1")


def fill_from_openapi(cfg: ScanConfig, discovered: dict) -> None:
    """Use endpoints discovered in the OpenAPI document for checks the config
    file left empty. Explicit config always wins over discovery."""
    if not cfg.protected_paths:
        cfg.protected_paths = discovered.get("protected_paths", [])
    if not cfg.injection_endpoints:
        cfg.injection_endpoints = [InjectionEndpoint(p, q) for p, q in discovered.get("query_params", [])]
    if not cfg.rate_limit_path:
        cfg.rate_limit_path = discovered.get("rate_limit_path", "")
