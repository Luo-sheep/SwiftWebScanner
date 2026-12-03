"""XSS-01: reflected cross-site scripting (active rule).

The probe is a harmless marker plus an angle-bracket payload; it never executes
a real script. A hit means the payload comes back *unescaped* in the HTML body.
"""

from __future__ import annotations

import secrets

from ..analyzer import is_login_response, round_dict
from ..http import HttpError
from ..models import Confidence, Finding
from .base import ActiveRule, ScanContext, undetermined_finding


class XssReflectedRule(ActiveRule):
    rule_id = "XSS-01"
    kind = "active"
    default_confidence = Confidence.MEDIUM

    def detect(self, ctx: ScanContext) -> list[Finding]:
        marker = secrets.token_hex(4)
        payload = f"<wscan{marker}>'\""

        try:
            baseline = ctx.baseline(1)
            response = ctx.send(payload)
        except HttpError as exc:
            return [undetermined_finding(self.meta, ctx, f"request failed: {exc}")]

        if is_login_response(baseline[0]):
            return [
                undetermined_finding(
                    self.meta, ctx, "redirected to login / not authenticated"
                )
            ]

        if payload in response.body:
            return [
                Finding(
                    rule_id=self.meta.rule_id,
                    vuln_type="xss",
                    risk=self.meta.risk.value,
                    confidence=self.meta.confidence.value,
                    verdict="suspected",
                    method=ctx.point.method,
                    url=ctx.point.url,
                    param=ctx.point.param,
                    location=ctx.point.location,
                    technique="reflected",
                    payload=payload,
                    evidence={
                        "marker": f"wscan{marker}",
                        "reflected_unescaped": True,
                        "snippet": self._snippet(response, payload),
                    },
                    reason="payload is reflected unescaped in the HTML response",
                    remediation=self.meta.remediation,
                    rounds=[
                        round_dict(baseline[0], "baseline"),
                        round_dict(response, "reflected"),
                    ],
                )
            ]

        return [
            Finding(
                rule_id=self.meta.rule_id,
                vuln_type="xss",
                risk=self.meta.risk.value,
                confidence="low",
                verdict="no_signal",
                method=ctx.point.method,
                url=ctx.point.url,
                param=ctx.point.param,
                location=ctx.point.location,
                technique="reflected",
                payload=payload,
                evidence={"marker": f"wscan{marker}", "reflected_unescaped": False},
                reason="payload was not reflected unescaped",
                remediation=self.meta.remediation,
                rounds=[round_dict(baseline[0], "baseline")],
            )
        ]

    @staticmethod
    def _snippet(response, payload: str) -> str:
        idx = response.body.find(payload)
        if idx < 0:
            return ""
        start = max(0, idx - 40)
        end = min(len(response.body), idx + len(payload) + 40)
        return response.body[start:end]
