"""FILE-01: insecure file upload (upload rule).

Uploads a harmless HTML probe through a discovered ``<input type="file">`` field
and flags the endpoint when it accepts the non-whitelisted content type.
"""

from __future__ import annotations

from ..http import HttpError
from ..models import Confidence, Finding
from .base import UploadContext, UploadRule

PROBE_FILENAME = "wscan-probe.html"
PROBE_MIME = "text/html"
PROBE_CONTENT = b"<html><body>wscan-upload-probe</body></html>"


class FileUploadRule(UploadRule):
    rule_id = "FILE-01"
    kind = "upload"
    default_confidence = Confidence.MEDIUM

    def detect(self, ctx: UploadContext) -> list[Finding]:
        try:
            response = ctx.send(PROBE_FILENAME, PROBE_CONTENT, PROBE_MIME)
        except HttpError as exc:
            return [self._finding(ctx, "undetermined", 0, f"request failed: {exc}")]

        if 200 <= response.status < 300:
            return [
                self._finding(
                    ctx,
                    "suspected",
                    response.status,
                    "upload endpoint accepted a non-whitelisted HTML content type",
                    evidence={"filename": PROBE_FILENAME, "mime": PROBE_MIME,
                              "accepted_status": response.status},
                )
            ]
        return [
            self._finding(
                ctx,
                "no_signal",
                response.status,
                "upload endpoint rejected the non-whitelisted content type",
                evidence={"rejected_status": response.status},
            )
        ]

    def _finding(
        self, ctx: UploadContext, verdict: str, status: int, reason: str, evidence=None
    ) -> Finding:
        return Finding(
            rule_id=self.meta.rule_id,
            vuln_type="file_upload",
            risk=self.meta.risk.value,
            confidence=self.meta.confidence.value if verdict == "suspected" else "low",
            verdict=verdict,
            method=ctx.point.method,
            url=ctx.point.url,
            param=ctx.point.field,
            location="file",
            technique="content-type",
            payload=PROBE_MIME,
            evidence=evidence or {},
            reason=reason,
            remediation=self.meta.remediation,
            rounds=[{"kind": "upload", "status": status}],
        )
