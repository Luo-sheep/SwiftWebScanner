"""SQLI-04: login authentication bypass via SQL injection (active rule).

Detects endpoints where injecting SQLi auth-bypass syntax into a credential
field flips the response from a failure (401/403, or no auth markers) to a
success (2xx plus an auth marker such as ``token``/``role``). This covers the
"skip password verification on injection syntax" pattern that error/boolean/
time-based rules do not see.
"""

from __future__ import annotations

from ..http import HttpError
from ..models import Confidence, Finding
from .base import ActiveRule, ScanContext, undetermined_finding

DEFAULT_PAYLOADS = ["' OR '1'='1", "' OR 1=1--", "' OR '1'='1' --"]
DEFAULT_MARKERS = ["token", "role"]


class SqliAuthBypassRule(ActiveRule):
    rule_id = "SQLI-04"
    kind = "active"
    default_confidence = Confidence.MEDIUM

    def detect(self, ctx: ScanContext) -> list[Finding]:
        markers = self.config.match_patterns or DEFAULT_MARKERS

        try:
            baseline = ctx.baseline(1)
        except HttpError as exc:
            return [undetermined_finding(self.meta, ctx, f"request failed: {exc}")]

        base = baseline[0]
        base_ok = base.status < 400 and any(m in base.body.lower() for m in markers)

        for payload in DEFAULT_PAYLOADS:
            try:
                response = ctx.send(payload)
            except HttpError as exc:
                return [
                    undetermined_finding(self.meta, ctx, f"request failed: {exc}")
                ]
            resp_ok = (
                response.status < 400
                and any(m in response.body.lower() for m in markers)
            )
            if resp_ok and not base_ok:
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
                        technique="auth-bypass",
                        payload=payload,
                        evidence={
                            "markers": markers,
                            "baseline_status": base.status,
                            "payload_status": response.status,
                        },
                        reason=(
                            "an auth-bypass payload turned a failed login "
                            "into a successful one"
                        ),
                        remediation=self.meta.remediation,
                        rounds=[
                            {"kind": "baseline", "status": base.status,
                             "length": len(base.body)},
                            {"kind": "bypass", "status": response.status,
                             "length": len(response.body)},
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
                technique="auth-bypass",
                payload="",
                evidence={"tested_payloads": DEFAULT_PAYLOADS},
                reason="no auth-bypass flip observed",
                remediation=self.meta.remediation,
                rounds=[],
            )
        ]
