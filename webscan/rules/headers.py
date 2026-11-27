"""HDR-01: missing security response headers (passive rule)."""

from __future__ import annotations

from ..models import (
    Confidence,
    Finding,
    ResponseRecord,
    Risk,
    RuleMeta,
    TargetProfile,
)

_CHECKS = [
    (
        "x-frame-options",
        Risk.MEDIUM,
        "设置 X-Frame-Options（如 DENY/SAMEORIGIN）防止页面被嵌入导致点击劫持",
    ),
    (
        "x-content-type-options",
        Risk.MEDIUM,
        "设置 X-Content-Type-Options: nosniff，禁止浏览器对响应做 MIME 嗅探",
    ),
    (
        "content-security-policy",
        Risk.MEDIUM,
        "配置 Content-Security-Policy 限制可加载的脚本/样式/资源来源",
    ),
    (
        "referrer-policy",
        Risk.LOW,
        "设置 Referrer-Policy 限制跨站跳转时泄露的来源信息",
    ),
]

_HSTS_CHECK = (
    "strict-transport-security",
    Risk.MEDIUM,
    "HTTPS 服务应设置 Strict-Transport-Security 强制安全连接",
)


class SecurityHeadersRule:
    meta = RuleMeta(
        rule_id="HDR-01",
        name="Missing security headers",
        kind="passive",
        risk=Risk.MEDIUM,
        confidence=Confidence.HIGH,
        remediation="按站点需要配置上述安全响应头，并在回归测试中持续校验",
    )

    def evaluate(
        self, response: ResponseRecord, profile: TargetProfile
    ) -> list[Finding]:
        findings: list[Finding] = []
        for header, risk, remediation in _CHECKS:
            if header not in response.headers:
                findings.append(self._finding(header, risk, remediation, response))
        if response.url.startswith("https://") and _HSTS_CHECK[0] not in response.headers:
            findings.append(self._finding(*_HSTS_CHECK, response))
        return findings

    def _finding(
        self,
        header: str,
        risk: Risk,
        remediation: str,
        response: ResponseRecord,
    ) -> Finding:
        return Finding(
            rule_id=self.meta.rule_id,
            vuln_type="security_misconfiguration",
            risk=risk.value,
            confidence=self.meta.confidence.value,
            verdict="suspected",
            method="GET",
            url="",  # deduplicated across pages on purpose
            param=header,
            location="header",
            technique="passive",
            payload="",
            evidence={"header": header},
            reason=f"response is missing the {header} header",
            remediation=remediation,
            rounds=[
                {"kind": "observed", "status": response.status, "url": response.url}
            ],
        )
