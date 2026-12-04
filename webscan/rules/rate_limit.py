"""RATE-01: login rate-limit failure (standalone).

Driven by ``profile.rate_limit_tests``: each test declares a login endpoint and
how many consecutive failed attempts to send. If no 429 response appears within
that budget, rate limiting is not enforced.
"""

from __future__ import annotations

from ..models import Confidence, Finding, RequestSpec
from .base import StandaloneContext, StandaloneRule


def _resolve_url(profile, path: str) -> str:
    if path.startswith("http"):
        return path
    return profile.base_url.rstrip("/") + (path if path.startswith("/") else "/" + path)


class RateLimitRule(StandaloneRule):
    rule_id = "RATE-01"
    kind = "standalone"
    default_confidence = Confidence.MEDIUM

    def detect(self, ctx: StandaloneContext) -> list[Finding]:
        findings: list[Finding] = []
        for test in ctx.profile.rate_limit_tests:
            method = str(test.get("method", "POST")).upper()
            path = str(test.get("path", "")).strip()
            body = test.get("json") or {}
            attempts = max(1, int(test.get("attempts", 12)))
            if not path:
                continue
            url = _resolve_url(ctx.profile, path)
            statuses: list[int] = []
            for _ in range(attempts):
                response = ctx.send(RequestSpec(method=method, url=url, json=body))
                statuses.append(response.status)
                if response.status == 429:
                    break

            if 429 not in statuses:
                findings.append(
                    Finding(
                        rule_id=self.meta.rule_id,
                        vuln_type="broken_authentication",
                        risk=self.meta.risk.value,
                        confidence=self.meta.confidence.value,
                        verdict="suspected",
                        method=method,
                        url=url,
                        param="",
                        location="login",
                        technique="rate-limit",
                        payload=str(attempts),
                        evidence={"attempts": attempts, "status_sequence": statuses},
                        reason=(
                            f"no 429 rate-limit response after {attempts} "
                            "failed login attempts"
                        ),
                        remediation=self.meta.remediation,
                        rounds=[{"kind": "probe", "status": statuses[-1] if statuses else 0,
                                 "length": 0}],
                    )
                )

        if not findings:
            return [
                Finding(
                    rule_id=self.meta.rule_id,
                    vuln_type="broken_authentication",
                    risk=self.meta.risk.value,
                    confidence="low",
                    verdict="no_signal",
                    technique="rate-limit",
                    reason="rate limiting enforced (or no tests declared)",
                    remediation=self.meta.remediation,
                    rounds=[],
                )
            ]
        return findings
