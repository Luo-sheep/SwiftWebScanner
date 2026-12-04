"""Load and validate a JSON target profile."""

from __future__ import annotations

import json
from typing import Any

from .models import TargetProfile

VALID_SCHEMES = {"http", "https"}


class ConfigError(Exception):
    pass


def load_profile(path: str) -> TargetProfile:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except FileNotFoundError as exc:
        raise ConfigError(f"profile not found: {path}") from exc
    except json.JSONDecodeError as exc:
        raise ConfigError(f"profile is not valid JSON: {exc}") from exc
    return from_dict(data)


def from_dict(data: dict[str, Any]) -> TargetProfile:
    if not isinstance(data, dict):
        raise ConfigError("profile must be a JSON object")

    base_url = data.get("base_url")
    if not isinstance(base_url, str) or not base_url:
        raise ConfigError("profile.base_url is required")

    allowed_hosts = data.get("allowed_hosts", [])
    if not isinstance(allowed_hosts, list) or not all(
        isinstance(h, str) for h in allowed_hosts
    ):
        raise ConfigError("profile.allowed_hosts must be a non-empty list of strings")
    if not allowed_hosts:
        raise ConfigError("profile.allowed_hosts must not be empty")

    allowed_schemes = data.get("allowed_schemes", ["http", "https"])
    if not isinstance(allowed_schemes, list) or not allowed_schemes:
        raise ConfigError("profile.allowed_schemes must be a non-empty list")
    if not all(isinstance(s, str) for s in allowed_schemes):
        raise ConfigError("profile.allowed_schemes must be a list of strings")
    unknown_schemes = set(allowed_schemes) - VALID_SCHEMES
    if unknown_schemes:
        raise ConfigError(
            f"profile.allowed_schemes contains unsupported scheme(s): "
            f"{sorted(unknown_schemes)} (supported: {sorted(VALID_SCHEMES)})"
        )

    allowed_paths = data.get("allowed_paths", ["/"])
    if not isinstance(allowed_paths, list) or not allowed_paths:
        raise ConfigError("profile.allowed_paths must be a non-empty list")
    if not all(isinstance(p, str) and p.startswith("/") for p in allowed_paths):
        raise ConfigError("profile.allowed_paths must be a list of paths starting with '/'")

    rules = data.get(
        "rules",
        [
            "HDR-01", "CSRF-01", "SQLI-01", "SQLI-02", "SQLI-03", "SQLI-04",
            "XSS-01", "XSS-02", "SSRF-01", "FILE-01", "IDOR-01", "RATE-01",
        ],
    )
    if not isinstance(rules, list) or not all(isinstance(r, str) for r in rules):
        raise ConfigError("profile.rules must be a list of rule ids")
    _validate_rule_ids(rules)

    profile = TargetProfile(
        base_url=base_url,
        allowed_hosts=allowed_hosts,
        allowed_schemes=allowed_schemes,
        allowed_paths=allowed_paths,
        max_depth=_int(data, "max_depth", 2, min_value=0),
        max_pages=_int(data, "max_pages", 100, min_value=1),
        max_requests=_int(data, "max_requests", 500, min_value=1),
        rate_per_sec=_float(data, "rate_per_sec", 5.0, min_value=0.0),
        timeout=_float(data, "timeout", 10.0, min_value=0.1),
        cookies=_str_map(data.get("cookies", {})),
        headers=_str_map(data.get("headers", {})),
        rules=rules,
        api_endpoints=_api_endpoints(data.get("api_endpoints", [])),
        upload_endpoints=_api_endpoints(data.get("upload_endpoints", [])),
        auth=_auth(data.get("auth", {})),
        access_control_tests=_api_endpoints(data.get("access_control_tests", [])),
        rate_limit_tests=_api_endpoints(data.get("rate_limit_tests", [])),
    )
    return profile


def _api_endpoints(value: Any) -> list[dict[str, Any]]:
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(e, dict) for e in value):
        raise ConfigError("profile.api_endpoints must be a list of objects")
    return value


def _auth(value: Any) -> dict[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ConfigError("profile.auth must be an object")
    return value


def _validate_rule_ids(rule_ids: list[str]) -> None:
    from .rules import RULE_REGISTRY  # local import avoids a load-order cycle

    unknown = [rid for rid in rule_ids if rid not in RULE_REGISTRY]
    if unknown:
        raise ConfigError(
            f"profile.rules references unknown rule(s): {unknown}; "
            f"known rules: {sorted(RULE_REGISTRY)}"
        )


def _int(data: dict, key: str, default: int, min_value: int) -> int:
    value = data.get(key, default)
    if isinstance(value, bool) or not isinstance(value, int):
        raise ConfigError(f"profile.{key} must be an integer")
    if value < min_value:
        raise ConfigError(f"profile.{key} must be >= {min_value}")
    return value


def _float(data: dict, key: str, default: float, min_value: float) -> float:
    value = data.get(key, default)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ConfigError(f"profile.{key} must be a number")
    if value < min_value:
        raise ConfigError(f"profile.{key} must be >= {min_value}")
    return float(value)


def _str_map(value: Any) -> dict[str, str]:
    if not isinstance(value, dict):
        raise ConfigError("cookies/headers must be a JSON object")
    return {str(k): str(v) for k, v in value.items()}
