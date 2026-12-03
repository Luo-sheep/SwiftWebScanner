"""Scope validation: decide whether a URL may be requested.

The scanner is deliberately conservative. Every URL the crawler or a rule wants
to fetch must pass these checks first, so an accidental cross-host redirect, a
different port on the same host, or an out-of-scope link never turns into a real
request.
"""

from __future__ import annotations

from urllib.parse import urlsplit, urlunsplit

from .models import TargetProfile


class ScopeError(Exception):
    """Raised when the target itself is outside the authorized scope."""


_DEFAULT_PORTS = {"http": 80, "https": 443}


def _strip_fragment(url: str) -> str:
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, parts.query, ""))


def _port(parts) -> int | None:
    try:
        return parts.port
    except ValueError:
        # urlsplit().port raises on a non-numeric port string.
        return None


def _effective_port(parts) -> int | None:
    return _port(parts) or _DEFAULT_PORTS.get((parts.scheme or "").lower())


def _path_allowed(path: str, allowed_paths: list[str]) -> bool:
    if not allowed_paths:
        return True
    for prefix in allowed_paths:
        prefix = prefix.rstrip("/")
        if prefix == "" or path == prefix or path.startswith(prefix + "/"):
            return True
    return False


def is_allowed(url: str, profile: TargetProfile) -> bool:
    """True if ``url`` is inside the profile's authorized scope.

    Besides scheme/host/path this enforces a *port* check: only the port of
    ``profile.base_url`` is authorized, so ``http://host:8080`` never sneaks in
    when the operator authorized ``http://host:4280``.
    """
    parts = urlsplit(_strip_fragment(url))
    if parts.scheme not in profile.allowed_schemes:
        return False
    host = parts.hostname or ""
    if host not in profile.allowed_hosts:
        return False
    base_parts = urlsplit(profile.base_url)
    if _effective_port(parts) != _effective_port(base_parts):
        return False
    path = parts.path or "/"
    return _path_allowed(path, profile.allowed_paths)


def validate_base(profile: TargetProfile) -> None:
    """Raise ScopeError when the base_url is not explicitly authorized.

    ``allowed_hosts`` must be non-empty on purpose: scanning requires the
    operator to write down what they are allowed to touch.
    """
    parts = urlsplit(profile.base_url)
    if parts.scheme not in ("http", "https"):
        raise ScopeError(f"base_url scheme must be http/https, got {parts.scheme!r}")
    if not parts.hostname:
        raise ScopeError("base_url has no hostname")
    if not profile.allowed_hosts:
        raise ScopeError(
            "profile.allowed_hosts is empty; list the hosts you are authorized to scan"
        )
    if not is_allowed(profile.base_url, profile):
        raise ScopeError(
            f"base_url {profile.base_url!r} is not covered by allowed_hosts/schemes/paths"
        )
