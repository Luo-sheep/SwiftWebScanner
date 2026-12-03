"""SQLI-02: boolean-based blind SQL injection (active rule)."""

from __future__ import annotations

from ..analyzer import classify_boolean, round_dict
from ..http import HttpError
from ..models import Confidence, Finding, Verdict
from .base import ActiveRule, ScanContext, undetermined_finding

TRUE_APPEND = "' AND '1'='1"
FALSE_APPEND = "' AND '1'='2"


class SqliBooleanRule(ActiveRule):
    rule_id = "SQLI-02"
    kind = "active"
    default_confidence = Confidence.MEDIUM

    def detect(self, ctx: ScanContext) -> list[Finding]:
        # A field with no default value is injected on top of "1", so the
        # baseline must send the same "1" — not the empty raw default — to keep
        # the comparison rounds consistent.
        original = ctx.point.original_value or "1"
        true_value = original + TRUE_APPEND
        false_value = original + FALSE_APPEND

        try:
            baseline = ctx.baseline(2, value=original)
            true_list = [ctx.send(true_value) for _ in range(2)]
            false_list = [ctx.send(false_value) for _ in range(2)]
        except HttpError as exc:
            return [undetermined_finding(self.meta, ctx, f"request failed: {exc}")]

        verdict, reason, evidence = classify_boolean(
            baseline, true_list, false_list, true_value, false_value
        )

        rounds = (
            [round_dict(r, "baseline") for r in baseline]
            + [round_dict(r, "true") for r in true_list]
            + [round_dict(r, "false") for r in false_list]
        )

        if verdict is Verdict.SUSPECTED:
            confidence = self.meta.confidence.value
        else:
            confidence = "low"

        return [
            Finding(
                rule_id=self.meta.rule_id,
                vuln_type="sql_injection",
                risk=self.meta.risk.value,
                confidence=confidence,
                verdict=verdict.value,
                method=ctx.point.method,
                url=ctx.point.url,
                param=ctx.point.param,
                location=ctx.point.location,
                technique="boolean-blind",
                payload=f"{true_value} | {false_value}",
                evidence=evidence,
                reason=reason,
                remediation=self.meta.remediation,
                rounds=rounds,
            )
        ]
