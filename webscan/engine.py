"""Scan orchestration: crawl, run rules, normalize, deduplicate, report."""

from __future__ import annotations

import logging

from . import __version__
from .crawler import crawl
from .http import HttpClient, RequestLimitReached
from .models import Finding, ScanResult, TargetProfile, now_iso
from .params import build_param_points
from .rules import ACTIVE_BY_ID, ACTIVE_RULES, PASSIVE_BY_ID, PASSIVE_RULES
from .rules.base import ScanContext
from .scope import validate_base

log = logging.getLogger("webscan")

RISK_ORDER = {"high": 0, "medium": 1, "low": 2, "informational": 3}


def plan_scan(profile: TargetProfile):
    """Crawl and build the parameter list without running active rules."""
    validate_base(profile)
    http = HttpClient(profile)
    pages = crawl(http, profile)
    points = build_param_points(pages, profile)
    return http, pages, points


def run_scan(profile: TargetProfile) -> ScanResult:
    started = now_iso()
    http, pages, points = plan_scan(profile)

    findings: list[Finding] = []
    status = "completed"

    # Passive rules run once per crawled response.
    for page in pages:
        for rule in PASSIVE_RULES:
            if rule.meta.rule_id not in profile.rules:
                continue
            findings.extend(rule.evaluate(page.response, profile))

    # Active rules run once per parameter point.
    for point in points:
        for rule in ACTIVE_RULES:
            if rule.meta.rule_id not in profile.rules:
                continue
            ctx = ScanContext(profile=profile, http=http, point=point)
            try:
                findings.extend(rule.detect(ctx))
            except RequestLimitReached:
                log.warning("request budget reached; stopping active scan")
                status = "canceled"
                break
        if status == "canceled":
            break

    findings = [f for f in findings if f.verdict != "no_signal"]
    findings = deduplicate(findings)
    stats = {
        "pages": len(pages),
        "params": len(points),
        "requests": http.request_count,
        "findings": len(findings),
    }
    return ScanResult(
        tool={"name": "webscan", "version": __version__},
        target=profile.base_url,
        started_at=started,
        finished_at=now_iso(),
        status=status,
        stats=stats,
        findings=[f.to_dict() for f in findings],
    )


def deduplicate(findings: list[Finding]) -> list[Finding]:
    seen: dict[tuple, Finding] = {}
    for finding in findings:
        key = finding.dedup_key()
        if key not in seen:
            seen[key] = finding
    ordered = sorted(
        seen.values(),
        key=lambda f: (RISK_ORDER.get(f.risk, 9), f.rule_id, f.url, f.param),
    )
    for index, finding in enumerate(ordered, start=1):
        finding.id = f"F-{index:04d}"
    return ordered
