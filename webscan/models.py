"""Core data model for webscan.

Everything the scanner exchanges between modules is represented by the
dataclasses in this file. Keeping them small and plain makes the tool easier to
test and easier for teammates to extend without touching unrelated code.
"""

from __future__ import annotations

import enum
from dataclasses import asdict, dataclass, field
from datetime import datetime
from typing import Any


def now_iso() -> str:
    """Local ISO-8601 timestamp with second precision, for report fields."""
    return datetime.now().astimezone().isoformat(timespec="seconds")


class Verdict(str, enum.Enum):
    SUSPECTED = "suspected"
    NO_SIGNAL = "no_signal"
    UNDETERMINED = "undetermined"


class Risk(str, enum.Enum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "informational"


class Confidence(str, enum.Enum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


@dataclass
class TargetProfile:
    """A target definition loaded from a JSON profile file."""

    base_url: str
    allowed_hosts: list[str] = field(default_factory=list)
    allowed_schemes: list[str] = field(default_factory=lambda: ["http", "https"])
    allowed_paths: list[str] = field(default_factory=lambda: ["/"])
    max_depth: int = 2
    max_pages: int = 100
    max_requests: int = 500
    rate_per_sec: float = 5.0
    timeout: float = 10.0
    cookies: dict[str, str] = field(default_factory=dict)
    headers: dict[str, str] = field(default_factory=dict)
    rules: list[str] = field(
        default_factory=lambda: [
            "HDR-01", "CSRF-01", "SQLI-01", "SQLI-02", "SQLI-03", "SQLI-04",
            "XSS-01", "XSS-02", "SSRF-01", "FILE-01", "IDOR-01", "RATE-01",
        ]
    )
    # Declared JSON API endpoints (for SPA/JSON targets) and optional JWT auth.
    api_endpoints: list[dict[str, Any]] = field(default_factory=list)
    upload_endpoints: list[dict[str, Any]] = field(default_factory=list)
    auth: dict[str, Any] = field(default_factory=dict)
    # Target-aware checks driven by explicit declarations (see rules idor/rate_limit).
    access_control_tests: list[dict[str, Any]] = field(default_factory=list)
    rate_limit_tests: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class RequestSpec:
    """A concrete HTTP request to send. Only the http module consumes this."""

    method: str
    url: str
    params: dict[str, str] = field(default_factory=dict)
    data: dict[str, str] = field(default_factory=dict)
    headers: dict[str, str] = field(default_factory=dict)
    # ``files`` carries multipart file uploads: {field: (filename, bytes, mime)}.
    files: Any = None
    # ``json`` carries a JSON request body (application/json).
    json: Any = None


@dataclass
class ResponseRecord:
    """A response plus the request that produced it. Headers are lower-cased."""

    status: int
    url: str
    headers: dict[str, str]
    body: str
    elapsed: float
    request: RequestSpec


@dataclass
class Form:
    """A parsed HTML form.

    ``fields`` are user-controllable inputs that are worth testing.
    ``hidden`` are carried along when rebuilding a request (e.g. CSRF tokens)
    but are never treated as injectable parameters themselves.
    ``fixed`` holds named submit/reset/button/image inputs: they are sent with
    every rebuilt request (some apps route on the submit button name) but are
    never mutated as injection points.
    """

    action: str
    method: str
    fields: dict[str, str]
    hidden: dict[str, str]
    source_url: str
    fixed: dict[str, str] = field(default_factory=dict)
    # Names of ``<input type="file">`` fields; tested by the upload rule.
    files: list[str] = field(default_factory=list)


@dataclass
class Page:
    """A crawled page and what was discovered on it."""

    url: str
    response: ResponseRecord
    links: list[str]
    forms: list[Form]


@dataclass
class ParamPoint:
    """One injectable parameter, plus enough context to rebuild a request."""

    method: str
    url: str
    param: str
    location: str  # "query" | "form"
    base_query: dict[str, str]
    base_form: dict[str, str]
    original_value: str
    # The page the parameter was discovered on; used by rules that need to
    # read the result back after a state-changing write (e.g. stored XSS).
    source_url: str = ""

    def build_request(self, value: str) -> RequestSpec:
        """Return a request that is identical to the original except for this
        parameter being replaced by ``value``."""
        if self.location == "form":
            data = {**self.base_form, self.param: value}
            return RequestSpec(
                method=self.method,
                url=self.url,
                params=dict(self.base_query),
                data=data,
            )
        params = {**self.base_query, self.param: value}
        return RequestSpec(method=self.method, url=self.url, params=params)

    def key(self) -> tuple[str, str, str, str]:
        return (self.method, self.url, self.location, self.param)


@dataclass
class UploadPoint:
    """One ``<input type="file">`` field plus enough context to rebuild it."""

    method: str
    url: str
    field: str
    base_form: dict[str, str]
    source_url: str = ""

    def build_request(self, filename: str, content: bytes, mime: str) -> RequestSpec:
        return RequestSpec(
            method=self.method,
            url=self.url,
            data=dict(self.base_form),
            files={self.field: (filename, content, mime)},
        )

    def key(self) -> tuple[str, str, str]:
        return (self.method, self.url, self.field)


@dataclass
class JsonPoint:
    """One injectable JSON body field, declared via ``profile.api_endpoints``.

    Mirrors :class:`ParamPoint` so active rules can treat a JSON field exactly
    like a query/form parameter (``build_request`` emits a ``json=`` body).
    """

    method: str
    url: str
    param: str  # the JSON key to mutate
    json_template: dict[str, Any]
    original_value: Any = ""
    source_url: str = ""
    location: str = "json"

    def build_request(self, value: Any) -> RequestSpec:
        body = dict(self.json_template)
        body[self.param] = value
        return RequestSpec(method=self.method, url=self.url, json=body)

    def key(self) -> tuple[str, str, str, str]:
        return (self.method, self.url, self.location, self.param)


@dataclass(frozen=True)
class RuleMeta:
    rule_id: str
    name: str
    kind: str  # "passive" | "active"
    risk: Risk
    confidence: Confidence
    remediation: str


@dataclass
class RuleConfig:
    """A rule's metadata loaded from ``rules_config/*.yaml|json``.

    Detection code lives in the rule class; everything an operator may want to
    tune (enabled, severity, priority, remediation, match patterns) lives here.
    """

    rule_id: str
    name: str
    kind: str  # "passive" | "active"
    enabled: bool = True
    severity: str = "medium"
    priority: int = 100
    description: str = ""
    remediation: str = ""
    match_patterns: list[str] = field(default_factory=list)


@dataclass
class Finding:
    id: str = ""
    rule_id: str = ""
    vuln_type: str = ""
    risk: str = ""
    confidence: str = ""
    verdict: str = ""
    method: str = ""
    url: str = ""
    param: str = ""
    location: str = ""
    technique: str = ""
    payload: str = ""
    evidence: dict[str, Any] = field(default_factory=dict)
    reason: str = ""
    remediation: str = ""
    rounds: list[dict[str, Any]] = field(default_factory=list)
    created_at: str = field(default_factory=now_iso)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def dedup_key(self) -> tuple[str, str, str, str]:
        # Header findings use an empty url and the header name as ``param`` so
        # that one missing header is reported once instead of once per page.
        return (self.rule_id, self.url, self.location, self.param)


@dataclass
class ScanResult:
    tool: dict[str, str]
    target: str
    started_at: str
    finished_at: str
    status: str  # "completed" | "canceled" | "error"
    stats: dict[str, int]
    findings: list[dict[str, Any]]
    rule_summary: list[dict[str, Any]] = field(default_factory=list)
    audit: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        # ``audit`` is a redacted request trace kept separate from the JSON
        # report schema (it is written to audit.jsonl instead).
        return {
            "tool": self.tool,
            "target": self.target,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "status": self.status,
            "stats": self.stats,
            "rule_summary": self.rule_summary,
            "findings": self.findings,
        }
