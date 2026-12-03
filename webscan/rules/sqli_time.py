"""SQLI-03: time-based blind SQL injection (active rule).

Measures wall-clock response time around each payload and compares it to the
baseline. A consistent, large slowdown after a time-delay payload is treated as
a signal.
"""

from __future__ import annotations

import time

from ..analyzer import is_login_response
from ..http import HttpError
from ..models import Confidence, Finding
from .base import ActiveRule, ScanContext, undetermined_finding

DEFAULT_PAYLOADS = [
    "1' AND SLEEP(3)-- -",
    "1' AND pg_sleep(3)-- -",
    "1'; WAITFOR DELAY '0:0:3'-- -",
]
SLEEP_THRESHOLD = 2.0  # seconds above the baseline


def _timed(ctx: ScanContext, value: str):
    start = time.perf_counter()
    response = ctx.send(value)
    return response, time.perf_counter() - start


class SqliTimeRule(ActiveRule):
    rule_id = "SQLI-03"
    kind = "active"
    default_confidence = Confidence.MEDIUM

    def detect(self, ctx: ScanContext) -> list[Finding]:
        try:
            baseline_responses = []
            for _ in range(2):
                response, _ = _timed(ctx, ctx.point.original_value)
                baseline_responses.append(response)
        except HttpError as exc:
            return [undetermined_finding(self.meta, ctx, f"request failed: {exc}")]

        if any(is_login_response(r) for r in baseline_responses):
            return [
                undetermined_finding(
                    self.meta, ctx, "redirected to login / not authenticated"
                )
            ]

        # baseline latency from one extra request, measured cleanly
        try:
            _, base_elapsed = _timed(ctx, ctx.point.original_value)
        except HttpError as exc:
            return [undetermined_finding(self.meta, ctx, f"request failed: {exc}")]

        payloads = self.config.match_patterns or DEFAULT_PAYLOADS
        rounds = [{"kind": "baseline", "status": baseline_responses[0].status,
                   "length": len(baseline_responses[0].body), "seconds": round(base_elapsed, 3)}]
        for payload in payloads:
            try:
                response, elapsed = _timed(ctx, payload)
            except HttpError as exc:
                return [
                    undetermined_finding(self.meta, ctx, f"request failed: {exc}")
                ]
            rounds.append({"kind": "probe", "status": response.status,
                           "length": len(response.body), "seconds": round(elapsed, 3)})
            if elapsed - base_elapsed >= SLEEP_THRESHOLD:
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
                        technique="time-based",
                        payload=payload,
                        evidence={
                            "baseline_seconds": round(base_elapsed, 3),
                            "payload_seconds": round(elapsed, 3),
                        },
                        reason="response time rose sharply after a time-delay payload",
                        remediation=self.meta.remediation,
                        rounds=rounds,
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
                technique="time-based",
                payload="",
                evidence={"tested_payloads": payloads},
                reason="no significant time difference observed",
                remediation=self.meta.remediation,
                rounds=rounds,
            )
        ]
