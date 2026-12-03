"""HDR-01: missing security response headers (passive rule).

The headers to check are data-driven: they come from the rule's
``match_patterns`` in ``rules_config/`` (falling back to a conservative default
set), so an operator can enable or disable individual header checks without
touching this module.
"""

from __future__ import annotations

from ..models import Confidence, Finding, ResponseRecord, TargetProfile
from .base import PassiveRule

DEFAULT_HEADERS = [
    "x-frame-options",
    "x-content-type-options",
    "content-security-policy",
    "referrer-policy",
    "strict-transport-security",
]

_HSTS = "strict-transport-security"

_HEADER_RISK = {
    "content-security-policy": "medium",
    "x-frame-options": "medium",
    "strict-transport-security": "medium",
    "x-content-type-options": "low",
    "referrer-policy": "low",
}

_HEADER_REMEDIATION = {
    "x-frame-options": "设置 X-Frame-Options（如 DENY/SAMEORIGIN）防止页面被嵌入导致点击劫持",
    "x-content-type-options": "设置 X-Content-Type-Options: nosniff，禁止浏览器对响应做 MIME 嗅探",
    "content-security-policy": "配置 Content-Security-Policy 限制可加载的脚本/样式/资源来源",
    "referrer-policy": "设置 Referrer-Policy 限制跨站跳转时泄露的来源信息",
    "strict-transport-security": "HTTPS 服务应设置 Strict-Transport-Security 强制安全连接",
}


class SecurityHeadersRule(PassiveRule):
    rule_id = "HDR-01"
    kind = "passive"
    default_confidence = Confidence.HIGH

    def evaluate(
        self, response: ResponseRecord, profile: TargetProfile
    ) -> list[Finding]:
        headers = list(self.config.match_patterns) or DEFAULT_HEADERS
        findings: list[Finding] = []
        for header in headers:
            if header == _HSTS and not response.url.startswith("https://"):
                continue  # HSTS only matters for TLS endpoints
            if header not in response.headers:
                findings.append(self._finding(header, response))
        return findings

    def _finding(self, header: str, response: ResponseRecord) -> Finding:
        return Finding(
            rule_id=self.meta.rule_id,
            vuln_type="security_misconfiguration",
            risk=_HEADER_RISK.get(header, self.meta.risk.value),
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
            remediation=_HEADER_REMEDIATION.get(header, self.meta.remediation),
            rounds=[
                {"kind": "observed", "status": response.status, "url": response.url}
            ],
        )
