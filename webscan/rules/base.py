"""Rule interfaces and the scan context handed to every active rule.

Rule classes register themselves by ``rule_id`` via ``__init_subclass__``, so
the engine does not hard-code which rules exist. The metadata (name, severity,
remediation, priority, match patterns) comes from a :class:`RuleConfig` loaded
from ``rules_config/``; the class only carries the detection logic plus its
structural ``rule_id`` / ``kind``.
"""

from __future__ import annotations

from dataclasses import dataclass

from ..http import HttpClient
from ..models import (
    Confidence,
    Finding,
    ParamPoint,
    RequestSpec,
    ResponseRecord,
    Risk,
    RuleConfig,
    RuleMeta,
    TargetProfile,
    UploadPoint,
)

# Populated automatically by ``Rule.__init_subclass__``.
RULE_REGISTRY: dict[str, type] = {}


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

    def baseline(self, count: int = 2, value: str | None = None) -> list[ResponseRecord]:
        """Send ``count`` identical baseline requests.

        ``value`` overrides the original parameter value, so a rule whose
        comparison rounds are built on ``original or "1"`` can keep its baseline
        consistent with those rounds instead of using the (possibly empty) raw
        default value.
        """
        baseline_value = self.point.original_value if value is None else value
        return [self.send(baseline_value) for _ in range(count)]


@dataclass
class UploadContext:
    """Everything an upload rule needs to test one ``<input type="file">``."""

    profile: TargetProfile
    http: HttpClient
    point: UploadPoint

    def send(self, filename: str, content: bytes, mime: str) -> ResponseRecord:
        return self.http.request(self.point.build_request(filename, content, mime))


@dataclass
class StandaloneContext:
    """Everything a standalone rule needs to run target-aware checks."""

    profile: TargetProfile
    http: HttpClient

    def send(self, spec: RequestSpec) -> ResponseRecord:
        return self.http.request(spec)


class Rule:
    """Base class for all rules. Subclasses auto-register by ``rule_id``."""

    rule_id: str = ""
    kind: str = ""  # "passive" | "active"
    default_confidence: Confidence = Confidence.MEDIUM

    def __init_subclass__(cls, **kwargs) -> None:
        super().__init_subclass__(**kwargs)
        if cls.rule_id:
            if cls.rule_id in RULE_REGISTRY:
                raise RuntimeError(f"duplicate rule_id {cls.rule_id!r}")
            RULE_REGISTRY[cls.rule_id] = cls

    def __init__(self, config: RuleConfig) -> None:
        if config.rule_id != self.rule_id:
            raise ValueError(
                f"config rule_id {config.rule_id!r} != class rule_id {self.rule_id!r}"
            )
        self.config = config
        self.meta = RuleMeta(
            rule_id=config.rule_id,
            name=config.name,
            kind=config.kind,
            risk=Risk(config.severity),
            confidence=self.default_confidence,
            remediation=config.remediation,
        )


class PassiveRule(Rule):
    def evaluate(
        self, response: ResponseRecord, profile: TargetProfile
    ) -> list[Finding]:
        raise NotImplementedError


class ActiveRule(Rule):
    def detect(self, ctx: ScanContext) -> list[Finding]:
        raise NotImplementedError


class UploadRule(Rule):
    def detect(self, ctx: UploadContext) -> list[Finding]:
        raise NotImplementedError


class StandaloneRule(Rule):
    def detect(self, ctx: StandaloneContext) -> list[Finding]:
        raise NotImplementedError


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
        "SQLI-03": "sql_injection",
        "SQLI-04": "sql_injection",
        "XSS-01": "xss",
        "XSS-02": "xss",
        "SSRF-01": "ssrf",
        "CSRF-01": "csrf",
        "FILE-01": "file_upload",
        "IDOR-01": "access_control",
        "RATE-01": "broken_authentication",
    }
    return mapping.get(meta.rule_id, "unknown")
