"""Redacted JSONL audit logging.

Every HTTP request is traced by :class:`HttpClient` and, after the scan, this
module turns those traces (plus one line per reported finding) into a redacted
JSONL stream that can later be diffed against WAF/interception logs. Cookie
values, session ids and tokens in URLs are masked so the audit file never leaks
credentials.
"""

from __future__ import annotations

import json
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from .models import now_iso

REDACTED = "***"
_SENSITIVE_HINTS = (
    "token", "session", "sessid", "phpsessid", "cookie", "password",
    "passwd", "pass", "auth", "apikey", "api_key", "secret", "sid", "csrf",
)


def redact_url(url: str) -> str:
    """Mask the values of sensitive query parameters in a URL."""
    parts = urlsplit(url)
    if not parts.query:
        return url
    params = []
    for key, value in parse_qsl(parts.query, keep_blank_values=True):
        if any(hint in key.lower() for hint in _SENSITIVE_HINTS):
            value = REDACTED
        params.append((key, value))
    query = urlencode(params)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, query, ""))


def request_lines(trace: list[dict]) -> list[dict]:
    """Convert raw HttpClient traces into redacted audit records."""
    lines = []
    for item in trace:
        lines.append(
            {
                "timestamp": item.get("timestamp", ""),
                "kind": "request",
                "method": item.get("method", ""),
                "url": redact_url(item.get("url", "")),
                "rule_id": item.get("rule_id", ""),
                "status_code": item.get("status_code", ""),
                "elapsed_ms": item.get("elapsed_ms", ""),
                "verdict": item.get("verdict", ""),
            }
        )
    return lines


def finding_lines(findings: list[dict]) -> list[dict]:
    """One audit record per reported finding, carrying its verdict."""
    lines = []
    for finding in findings:
        first_status = ""
        rounds = finding.get("rounds") or []
        if rounds:
            first_status = rounds[0].get("status", "")
        lines.append(
            {
                "timestamp": finding.get("created_at", now_iso()),
                "kind": "finding",
                "method": finding.get("method", ""),
                "url": redact_url(finding.get("url", "")),
                "rule_id": finding.get("rule_id", ""),
                "status_code": first_status,
                "elapsed_ms": "",
                "verdict": finding.get("verdict", ""),
            }
        )
    return lines


def collect_audit(trace: list[dict], findings: list[dict]) -> list[dict]:
    return request_lines(trace) + finding_lines(findings)


def write_jsonl(records: list[dict], path: str) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        for record in records:
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")
