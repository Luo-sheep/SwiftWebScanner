"""SQLI-02: boolean-based blind SQL injection (active rule)."""

from __future__ import annotations

from ..analyzer import classify_boolean, round_dict
from ..http import HttpError
from ..models import Confidence, Finding, Risk, RuleMeta, Verdict
from .base import ScanContext, undetermined_finding

TRUE_APPEND = "' AND '1'='1"
FALSE_APPEND = "' AND '1'='2"


class SqliBooleanRule:
    meta = RuleMeta(
        rule_id="SQLI-02",
        name="SQL injection (boolean-based blind)",
        kind="active",
        risk=Risk.HIGH,
        confidence=Confidence.MEDIUM,
        remediation=(
            "使用参数化查询/预编译语句；对输入做类型与白名单校验；"
            "最小化数据库账号权限"
        ),
    )

    def detect(self, ctx: ScanContext) -> list[Finding]:
        original = ctx.point.original_value or "1"
        true_value = original + TRUE_APPEND
        false_value = original + FALSE_APPEND

        try:
            baseline = ctx.baseline(2)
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
        elif verdict is Verdict.UNDETERMINED:
            confidence = "low"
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
