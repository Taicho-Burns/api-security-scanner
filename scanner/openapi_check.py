"""Static analysis of an OpenAPI 3 document (no network traffic at all).

Two jobs:
  * analyze_openapi()   flags problems visible in the API description itself;
  * discover_targets()  finds endpoints the dynamic checks can test, so a
                        project does not have to list them all by hand.
"""
from __future__ import annotations

import json

from .findings import Finding

# The keys under a path item that describe operations (other keys, such as
# "parameters" or "summary", are not operations).
HTTP_METHODS = ("get", "put", "post", "delete", "patch", "options", "head")


def load_spec(path: str) -> dict:
    """Read an OpenAPI document (JSON or YAML).

    Raises OSError if the file cannot be read and ValueError if it cannot be
    parsed; the caller turns either into a warning and scans without it."""
    with open(path, "r", encoding="utf-8") as fh:
        text = fh.read()
    try:
        if path.endswith(".json"):
            return json.loads(text)
        import yaml  # lazy import: only needed for YAML documents
        return yaml.safe_load(text) or {}
    except ValueError:
        raise                                   # json.JSONDecodeError is already a ValueError
    except Exception as e:  # noqa: BLE001 - yaml.YAMLError: re-raise as ValueError for one code path
        raise ValueError(f"not valid YAML: {e}") from None


def _operations(spec: dict):
    """Yield (path, method, operation, effective_security) for every operation.

    OpenAPI security is inherited: an operation without its own `security`
    key uses the document-level `security`, while an explicit empty list
    (`security: []`) means "public". `op.get("security", None)` keeps those
    two cases apart.
    """
    global_security = spec.get("security") or []
    paths = spec.get("paths") or {}
    if not isinstance(paths, dict):
        return   # not a valid OpenAPI "paths" section: nothing to analyse
    for path, item in paths.items():
        if not isinstance(item, dict):
            continue
        for method in HTTP_METHODS:
            op = item.get(method)
            if isinstance(op, dict):
                own = op.get("security", None)
                yield path, method, op, (own if own is not None else global_security)


def analyze_openapi(spec: dict) -> list[Finding]:
    """Return findings about the document itself (no requests are sent)."""
    if not isinstance(spec, dict) or "paths" not in spec:
        return [Finding("openapi", "OpenAPI document could not be read", "info",
                        "-", "The file is not an OpenAPI document with a 'paths' section.")]

    findings: list[Finding] = []
    schemes = (spec.get("components") or {}).get("securitySchemes") or {}

    # 1) Server URLs: plain http:// is only acceptable for local development.
    for server in spec.get("servers") or []:
        url = (server or {}).get("url", "")
        is_local = any(h in url for h in ("localhost", "127.0.0.1"))
        if url.startswith("http://") and not is_local:
            findings.append(Finding(
                "openapi", "Server URL uses plain HTTP", "medium", "A04:2025 Cryptographic Failures",
                f"{url} is declared over http://, so traffic and tokens travel unencrypted.",
                fix="Serve the API over HTTPS and declare https:// server URLs.",
                confidence="high", evidence=[url]))

    # 2) No security schemes at all: the document never says how clients log in.
    if not schemes:
        findings.append(Finding(
            "openapi", "No security schemes defined", "medium", "A01:2025 Broken Access Control",
            "The document defines no securitySchemes, so it does not describe how any "
            "endpoint is protected.",
            fix="Define a security scheme (for example bearer tokens) and apply it.",
            confidence="medium"))

    # 3) Operations without any security requirement.
    # An operation that says `security: []` is *intentionally* public, so only
    # operations with no security declared anywhere are reported.
    unprotected = [f"{m.upper()} {p}" for p, m, op, sec in _operations(spec)
                   if not sec and "security" not in op]
    if unprotected:
        findings.append(Finding(
            "openapi", "Operations with no security requirement", "medium",
            "A01:2025 Broken Access Control",
            f"{len(unprotected)} operation(s) declare no security. If they return or change "
            "data, the description says anyone may call them.",
            fix="Add a security requirement to every operation that is not meant to be public.",
            confidence="medium", evidence=unprotected[:12]))

    if not findings:
        findings.append(Finding("openapi", "No issues in the OpenAPI document", "pass",
                                "A01:2025 Broken Access Control",
                                "Every operation declares its security (or is explicitly public) and servers use HTTPS."))
    return findings


def discover_targets(spec: dict) -> dict:
    """Pick endpoints for the dynamic checks from the document.

    Only GET operations without path parameters are chosen: GET should not
    change data, and we cannot guess valid values for {id}-style parameters.
    """
    protected, query_params = [], []
    for path, method, op, security in _operations(spec):
        if method != "get" or "{" in path:
            continue
        if security:
            protected.append(path)          # declares security -> test it without credentials
        for param in op.get("parameters") or []:
            if isinstance(param, dict) and param.get("in") == "query" and param.get("name"):
                query_params.append((path, param["name"]))
    return {
        "protected_paths": protected,
        "query_params": query_params,
        # Any read-only endpoint will do for the rate-limit burst; use the first.
        "rate_limit_path": query_params[0][0] if query_params else "",
    }
