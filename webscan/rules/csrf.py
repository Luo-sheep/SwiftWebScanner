"""CSRF-01: state-changing forms without a CSRF token (passive rule).

The crawler already parses forms; this rule reuses that parser to inspect the
forms on a response and flags POST forms that carry no token-looking field.
"""

from __future__ import annotations

from urllib.parse import urljoin

from ..crawler import _parse_html
from ..models import Confidence, Finding
from .base import PassiveRule

_TOKEN_HINTS = ("csrf", "authenticity_token", "_token", "token")


def _looks_like_token(name: str) -> bool:
    lowered = (name or "").lower()
    return any(hint in lowered for hint in _TOKEN_HINTS)


class CsrfRule(PassiveRule):
    rule_id = "CSRF-01"
    kind = "passive"
    default_confidence = Confidence.MEDIUM

    def evaluate(self, response, profile) -> list[Finding]:
        findings: list[Finding] = []
        try:
            _, forms = _parse_html(response.body, response.url)
        except Exception:
            return findings

        for form in forms:
            if form.method != "POST":
                continue
            names = set(form.hidden) | set(form.fixed) | set(form.fields)
            if any(_looks_like_token(name) for name in names):
                continue
            findings.append(
                Finding(
                    rule_id=self.meta.rule_id,
                    vuln_type="csrf",
                    risk=self.meta.risk.value,
                    confidence=self.meta.confidence.value,
                    verdict="suspected",
                    method="POST",
                    url=urljoin(response.url, form.action),
                    param="",
                    location="form",
                    technique="missing-token",
                    payload="",
                    evidence={"form_action": urljoin(response.url, form.action)},
                    reason="state-changing form has no CSRF token field",
                    remediation=self.meta.remediation,
                    rounds=[
                        {"kind": "observed", "status": response.status, "url": response.url}
                    ],
                )
            )
        return findings
