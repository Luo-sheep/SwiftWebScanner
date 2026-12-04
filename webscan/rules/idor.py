"""IDOR-01: horizontal privilege escalation / broken access control (standalone).

Driven by ``profile.access_control_tests``: each test declares a protected
endpoint whose path contains an ``{id}`` placeholder, plus ``foreign_ids`` that
belong to other users. If a request for a foreign id returns success (2xx)
instead of 403/404, the endpoint does not enforce ownership.
"""

from __future__ import annotations

from ..models import Confidence, Finding, RequestSpec
from .base import StandaloneContext, StandaloneRule


def _resolve_url(profile, path: str) -> str:
    if path.startswith("http"):
        return path
    return profile.base_url.rstrip("/") + (path if path.startswith("/") else "/" + path)


class IdorRule(StandaloneRule):
    rule_id = "IDOR-01"
    kind = "standalone"
    default_confidence = Confidence.MEDIUM

    def detect(self, ctx: StandaloneContext) -> list[Finding]:
        findings: list[Finding] = []
        for test in ctx.profile.access_control_tests:
            method = str(test.get("method", "GET")).upper()
            path = str(test.get("path", "")).strip()
            body = test.get("json") or {}
            foreign_ids = test.get("foreign_ids") or []
            if not path or not foreign_ids:
                continue
            for fid in foreign_ids:
                url = _resolve_url(ctx.profile, path.replace("{id}", str(fid)))
                response = ctx.send(RequestSpec(method=method, url=url, json=body))
                if response.status < 400:
                    findings.append(
                        Finding(
                            rule_id=self.meta.rule_id,
                            vuln_type="access_control",
                            risk=self.meta.risk.value,
                            confidence=self.meta.confidence.value,
                            verdict="suspected",
                            method=method,
                            url=url,
                            param="{id}",
                            location="path",
                            technique="idor",
                            payload=str(fid),
                            evidence={"foreign_id": str(fid), "status": response.status},
                            reason=(
                                "accessing another user's resource returned a "
                                "success status (ownership not enforced)"
                            ),
                            remediation=self.meta.remediation,
                            rounds=[{"kind": "probe", "status": response.status,
                                     "length": len(response.body)}],
                        )
                    )

        if not findings:
            return [
                Finding(
                    rule_id=self.meta.rule_id,
                    vuln_type="access_control",
                    risk=self.meta.risk.value,
                    confidence="low",
                    verdict="no_signal",
                    technique="idor",
                    reason="no foreign-resource access succeeded (or no tests declared)",
                    remediation=self.meta.remediation,
                    rounds=[],
                )
            ]
        return findings
