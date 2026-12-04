"""XSS-02: stored cross-site scripting (active rule).

Writes a unique, harmless marker tag through a state-changing (POST form)
parameter, then reads the page back and checks whether the marker is reflected
unescaped. The marker is a custom element, never a real script.
"""

from __future__ import annotations

import secrets

from ..http import HttpError
from ..models import Confidence, Finding, RequestSpec
from .base import ActiveRule, ScanContext, undetermined_finding


class XssStoredRule(ActiveRule):
    rule_id = "XSS-02"
    kind = "active"
    default_confidence = Confidence.MEDIUM

    def detect(self, ctx: ScanContext) -> list[Finding]:
        # Only meaningful for a state-changing form/JSON write (POST).
        if ctx.point.location not in ("form", "json") or ctx.point.method != "POST":
            return []

        marker = secrets.token_hex(4)
        payload = f"<wscanstore{marker}>"

        try:
            ctx.send(payload)
        except HttpError as exc:
            return [undetermined_finding(self.meta, ctx, f"request failed: {exc}")]

        read_url = ctx.point.source_url or ctx.point.url
        try:
            response = ctx.http.request(RequestSpec(method="GET", url=read_url))
        except HttpError as exc:
            return [undetermined_finding(self.meta, ctx, f"read-back failed: {exc}")]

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
                    technique="stored",
                    payload=payload,
                    evidence={
                        "marker": f"wscanstore{marker}",
                        "read_url": read_url,
                        "reflected_unescaped": True,
                    },
                    reason="payload persisted and is reflected unescaped on a later read",
                    remediation=self.meta.remediation,
                    rounds=[
                        {"kind": "write", "status": 0, "url": ctx.point.url},
                        {"kind": "read", "status": response.status, "url": read_url},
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
                technique="stored",
                payload=payload,
                evidence={"marker": f"wscanstore{marker}", "reflected_unescaped": False},
                reason="payload was not found unescaped on the read-back page",
                remediation=self.meta.remediation,
                rounds=[{"kind": "read", "status": response.status, "url": read_url}],
            )
        ]
