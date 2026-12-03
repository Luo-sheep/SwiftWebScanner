"""SSRF-01: server-side request forgery (active rule).

The probe injects a URL that points back at the *authorized host itself* and
looks for a canary marker that only appears if the server fetched that URL and
returned its content. No request is ever sent to an external host.
"""

from __future__ import annotations

from urllib.parse import urlsplit

from ..analyzer import is_login_response
from ..http import HttpError
from ..models import Confidence, Finding
from .base import ActiveRule, ScanContext, undetermined_finding

CANARY_MARKER = "SSRF_CANARY_HIT"


class SsrfRule(ActiveRule):
    rule_id = "SSRF-01"
    kind = "active"
    default_confidence = Confidence.MEDIUM

    def detect(self, ctx: ScanContext) -> list[Finding]:
        parts = urlsplit(ctx.point.url)
        canary = f"{parts.scheme}://{parts.netloc}/ssrf-canary"
        payloads = list(dict.fromkeys([canary, f"{canary}?x=1"]))

        try:
            baseline = ctx.baseline(1)
        except HttpError as exc:
            return [undetermined_finding(self.meta, ctx, f"request failed: {exc}")]

        if is_login_response(baseline[0]):
            return [
                undetermined_finding(
                    self.meta, ctx, "redirected to login / not authenticated"
                )
            ]

        for payload in payloads:
            try:
                response = ctx.send(payload)
            except HttpError as exc:
                return [
                    undetermined_finding(self.meta, ctx, f"request failed: {exc}")
                ]
            if CANARY_MARKER in response.body:
                return [
                    Finding(
                        rule_id=self.meta.rule_id,
                        vuln_type="ssrf",
                        risk=self.meta.risk.value,
                        confidence=self.meta.confidence.value,
                        verdict="suspected",
                        method=ctx.point.method,
                        url=ctx.point.url,
                        param=ctx.point.param,
                        location=ctx.point.location,
                        technique="canary",
                        payload=payload,
                        evidence={"canary": CANARY_MARKER, "injected_url": payload},
                        reason=(
                            "the server fetched an injected URL and returned "
                            "internal content"
                        ),
                        remediation=self.meta.remediation,
                        rounds=[
                            {"kind": "baseline", "status": baseline[0].status,
                             "length": len(baseline[0].body)},
                            {"kind": "probe", "status": response.status,
                             "length": len(response.body)},
                        ],
                    )
                ]

        return [
            Finding(
                rule_id=self.meta.rule_id,
                vuln_type="ssrf",
                risk=self.meta.risk.value,
                confidence="low",
                verdict="no_signal",
                method=ctx.point.method,
                url=ctx.point.url,
                param=ctx.point.param,
                location=ctx.point.location,
                technique="canary",
                payload="",
                evidence={"tested_payloads": payloads},
                reason="no server-side fetch of the canary URL observed",
                remediation=self.meta.remediation,
                rounds=[],
            )
        ]
