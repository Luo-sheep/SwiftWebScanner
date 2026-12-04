"""HTTP client: the only module that is allowed to send network requests.

It owns a ``requests.Session`` and enforces every runtime safety constraint in
one place: rate limiting, timeout, a hard request budget, an HTTP method
whitelist, and redirect control. Rules and the crawler call
:meth:`HttpClient.request`; they never touch the network directly.
"""

from __future__ import annotations

import time
from urllib.parse import urljoin

import requests

from .models import RequestSpec, ResponseRecord, TargetProfile, now_iso
from .scope import is_allowed

# Only read-only methods are ever sent. This blocks accidental PUT/DELETE/TRACE.
ALLOWED_METHODS = {"GET", "POST", "HEAD"}
_REDIRECT_CODES = (301, 302, 303, 307, 308)
# 307/308 preserve the original method; the rest become GET.
_METHOD_PRESERVING = {307, 308}


class HttpError(Exception):
    """A request failed after retries, or the target rejected us."""


class RequestLimitReached(Exception):
    """The scan hit ``max_requests`` and must stop."""


class HttpClient:
    def __init__(self, profile: TargetProfile, session: requests.Session | None = None):
        self.profile = profile
        self.session = session or requests.Session()
        for name, value in profile.cookies.items():
            self.session.cookies.set(name, value)
        self._default_headers = dict(profile.headers)
        self.request_count = 0
        self.limit_reached = False
        self.rule_context = "crawler"  # set by the engine while running a rule
        self.trace: list[dict] = []  # raw request traces for the audit log
        self._last_ts = 0.0
        self._min_interval = (
            1.0 / profile.rate_per_sec if profile.rate_per_sec > 0 else 0.0
        )
        self.max_requests = profile.max_requests
        self.timeout = profile.timeout
        self.retries = 1

    def request(
        self, spec: RequestSpec, follow_redirects: bool = False
    ) -> ResponseRecord:
        """Send one request and return a ResponseRecord.

        ``follow_redirects`` only follows redirects whose target is still inside
        the authorized scope, up to a small depth. Active rules pass False so a
        redirect-to-login page is preserved for verdict logic.
        """
        if spec.method.upper() not in ALLOWED_METHODS:
            raise HttpError(
                f"method {spec.method!r} is not allowed "
                f"(allowed: {sorted(ALLOWED_METHODS)})"
            )
        response = self._send(spec)

        if follow_redirects:
            response = self._follow(response, spec, depth=0)

        return ResponseRecord(
            status=response.status_code,
            url=response.url,
            headers={k.lower(): v for k, v in response.headers.items()},
            body=response.text,
            elapsed=response.elapsed.total_seconds(),
            request=spec,
        )

    def _send(self, spec: RequestSpec) -> requests.Response:
        """Perform one request with retry protection and the shared budget."""
        for attempt in range(self.retries + 1):
            self._check_budget()
            self._throttle()
            self.request_count += 1
            try:
                response = self.session.request(
                    method=spec.method,
                    url=spec.url,
                    params=spec.params or None,
                    data=spec.data or None,
                    files=spec.files or None,
                    json=spec.json,
                    headers={**self._default_headers, **spec.headers},
                    timeout=self.timeout,
                    allow_redirects=False,
                )
                self._record_trace(spec, response)
                return response
            except (requests.ConnectionError, requests.Timeout) as exc:
                if attempt == self.retries:
                    raise HttpError(f"{spec.method} {spec.url}: {exc}") from exc
                time.sleep(0.5)
        # pragma: no cover - defensive
        raise HttpError(f"{spec.method} {spec.url}: failed after retries")

    def _record_trace(self, spec: RequestSpec, response) -> None:
        self.trace.append(
            {
                "timestamp": now_iso(),
                "method": spec.method,
                "url": spec.url,
                "rule_id": self.rule_context,
                "status_code": response.status_code,
                "elapsed_ms": round(response.elapsed.total_seconds() * 1000, 2),
                "verdict": "",
            }
        )

    def _follow(self, response, spec: RequestSpec, depth: int):
        while depth < 3 and response.status_code in _REDIRECT_CODES:
            location = response.headers.get("Location")
            if not location:
                break
            target = urljoin(response.url, location)
            if not is_allowed(target, self.profile):
                break  # never follow a redirect outside the authorized scope
            self._check_budget()
            if response.status_code in _METHOD_PRESERVING:
                follow_spec = RequestSpec(
                    method=spec.method,
                    url=target,
                    params=spec.params,
                    data=spec.data,
                    headers=spec.headers,
                )
            else:
                follow_spec = RequestSpec(
                    method="GET", url=target, headers=spec.headers
                )
            response = self._send(follow_spec)
            depth += 1
        return response

    def _check_budget(self) -> None:
        if self.request_count >= self.max_requests:
            self.limit_reached = True
            raise RequestLimitReached(
                f"request budget exhausted ({self.max_requests})"
            )

    def _throttle(self) -> None:
        if self._min_interval <= 0:
            return
        now = time.monotonic()
        wait = self._last_ts + self._min_interval - now
        if wait > 0:
            time.sleep(wait)
        self._last_ts = time.monotonic()
