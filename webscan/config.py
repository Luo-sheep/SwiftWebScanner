"""Load and validate a JSON target profile."""

from __future__ import annotations

import json
from typing import Any

from .models import TargetProfile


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

    profile = TargetProfile(
        base_url=base_url,
        allowed_hosts=allowed_hosts,
        allowed_schemes=data.get("allowed_schemes", ["http", "https"]),
        allowed_paths=data.get("allowed_paths", ["/"]),
        max_depth=_int(data, "max_depth", 2, min_value=0),
        max_pages=_int(data, "max_pages", 100, min_value=1),
        max_requests=_int(data, "max_requests", 500, min_value=1),
        rate_per_sec=_float(data, "rate_per_sec", 5.0, min_value=0.0),
        timeout=_float(data, "timeout", 10.0, min_value=0.1),
        cookies=_str_map(data.get("cookies", {})),
        headers=_str_map(data.get("headers", {})),
        rules=data.get("rules", ["HDR-01", "SQLI-01", "SQLI-02", "XSS-01"]),
    )
    return profile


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
