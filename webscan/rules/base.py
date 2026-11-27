"""Rule interfaces and the scan context handed to every active rule."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from ..http import HttpClient
from ..models import (
    Finding,
    ParamPoint,
    ResponseRecord,
    RuleMeta,
    TargetProfile,
)


@dataclass
class ScanContext:
    """Everything an active rule needs to test one parameter.

    Rules never touch ``requests`` directly; they call :meth:`send` /
    :meth:`baseline`, which delegate to the single shared :class:`HttpClient`.
    """

    profile: TargetProfile
    http: HttpClient
    point: ParamPoint

    def send(self, value: str) -> ResponseRecord:
        return self.http.request(self.point.build_request(value))

    def baseline(self, count: int = 2) -> list[ResponseRecord]:
        return [self.send(self.point.original_value) for _ in range(count)]


class PassiveRule(Protocol):
    meta: RuleMeta

    def evaluate(
        self, response: ResponseRecord, profile: TargetProfile
    ) -> list[Finding]: ...


class ActiveRule(Protocol):
    meta: RuleMeta

    def detect(self, ctx: ScanContext) -> list[Finding]: ...


def undetermined_finding(
    meta: RuleMeta,
    ctx: ScanContext,
    reason: str,
    technique: str = "",
) -> Finding:
    """A standard "could not judge" result, e.g. login redirect or timeout."""
    return Finding(
        rule_id=meta.rule_id,
        vuln_type=_vuln_type(meta),
        risk=meta.risk.value,
        confidence="low",
        verdict="undetermined",
        method=ctx.point.method,
        url=ctx.point.url,
        param=ctx.point.param,
        location=ctx.point.location,
        technique=technique,
        payload="",
        evidence={},
        reason=reason,
        remediation=meta.remediation,
        rounds=[],
    )


def _vuln_type(meta: RuleMeta) -> str:
    mapping = {
        "HDR-01": "security_misconfiguration",
        "SQLI-01": "sql_injection",
        "SQLI-02": "sql_injection",
        "XSS-01": "xss",
    }
    return mapping.get(meta.rule_id, "unknown")
