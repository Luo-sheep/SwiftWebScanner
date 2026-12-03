"""SQLI-01: error-based SQL injection (active rule).

The DBMS error signatures are data-driven: they come from ``match_patterns`` in
``rules_config/`` (falling back to a conservative default set), so new DBMS
signatures can be added without editing detection code.
"""

from __future__ import annotations

from ..analyzer import is_login_response, is_stable, round_dict
from ..http import HttpError
from ..models import Confidence, Finding
from .base import ActiveRule, ScanContext, undetermined_finding

DEFAULT_SIGNATURES = [
    "you have an error in your sql syntax",
    "unclosed quotation mark",
    "unterminated string literal",
    "mysql_fetch",
    "microsoft ole db provider",
    "odbc driver",
    "ora-",
    "pg_query",
    "sqlite3::",
    "warning: mysql",
    "syntax error in",
    "postgresql",
    "sqlserver",
    "syntax error at or near",
]

PAYLOADS = ["'", '"', "')", "'))", "';--", '"--']


class SqliErrorRule(ActiveRule):
    rule_id = "SQLI-01"
    kind = "active"
    default_confidence = Confidence.MEDIUM

    def detect(self, ctx: ScanContext) -> list[Finding]:
        try:
            baseline = ctx.baseline(2)
        except HttpError as exc:
            return [undetermined_finding(self.meta, ctx, f"request failed: {exc}")]

        if any(is_login_response(r) for r in baseline):
            return [
                undetermined_finding(
                    self.meta, ctx, "redirected to login / not authenticated"
                )
            ]
        if not is_stable(baseline):
            return [undetermined_finding(self.meta, ctx, "baseline responses are unstable")]

        signatures = self.config.match_patterns or DEFAULT_SIGNATURES
        for payload in PAYLOADS:
            try:
                response = ctx.send(payload)
            except HttpError as exc:
                return [
                    undetermined_finding(self.meta, ctx, f"request failed: {exc}")
                ]
            matched = self._match(response, signatures)
            if matched:
                return [
                    Finding(
                        rule_id=self.meta.rule_id,
                        vuln_type="sql_injection",
                        risk=self.meta.risk.value,
                        confidence=self.meta.confidence.value,
                        verdict="suspected",
                        method=ctx.point.method,
                        url=ctx.point.url,
                        param=ctx.point.param,
                        location=ctx.point.location,
                        technique="error-based",
                        payload=payload,
                        evidence={
                            "signature": matched,
                            "snippet": self._snippet(response, matched),
                        },
                        reason=(
                            f"payload {payload!r} produced a database error "
                            f"signature in the response"
                        ),
                        remediation=self.meta.remediation,
                        rounds=[
                            round_dict(baseline[0], "baseline"),
                            round_dict(response, "error"),
                        ],
                    )
                ]

        return [
            Finding(
                rule_id=self.meta.rule_id,
                vuln_type="sql_injection",
                risk=self.meta.risk.value,
                confidence="low",
                verdict="no_signal",
                method=ctx.point.method,
                url=ctx.point.url,
                param=ctx.point.param,
                location=ctx.point.location,
                technique="error-based",
                payload="",
                evidence={"tested_payloads": PAYLOADS},
                reason="no database error signature observed",
                remediation=self.meta.remediation,
                rounds=[round_dict(baseline[0], "baseline")],
            )
        ]

    @staticmethod
    def _match(response, signatures) -> str | None:
        lowered = response.body.lower()
        for signature in signatures:
            if signature in lowered:
                return signature
        return None

    @staticmethod
    def _snippet(response, matched: str) -> str:
        idx = response.body.lower().find(matched)
        if idx < 0:
            return ""
        start = max(0, idx - 60)
        end = min(len(response.body), idx + len(matched) + 80)
        return response.body[start:end]
