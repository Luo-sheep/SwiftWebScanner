"""Scan orchestration: crawl, run rules, normalize, deduplicate, report."""

from __future__ import annotations

import logging

from . import __version__
from .audit import collect_audit
from .crawler import crawl
from .http import HttpClient, RequestLimitReached
from .models import Finding, ScanResult, TargetProfile, now_iso
from .params import build_param_points, build_upload_points
from .ruleconfig import load_rule_configs
from .rules import build_rules
from .rules.base import ScanContext, UploadContext
from .scope import validate_base

log = logging.getLogger("webscan")

RISK_ORDER = {"high": 0, "medium": 1, "low": 2, "informational": 3}


def _rules_for(profile: TargetProfile):
    """Load rule configs, build enabled instances, and apply the profile filter."""
    passive, active, upload = build_rules(load_rule_configs())
    enabled = set(profile.rules)
    passive = [r for r in passive if r.meta.rule_id in enabled]
    active = [r for r in active if r.meta.rule_id in enabled]
    upload = [r for r in upload if r.meta.rule_id in enabled]
    return passive, active, upload


def plan_scan(profile: TargetProfile):
    """Crawl and build the parameter/upload lists without running rules."""
    validate_base(profile)
    http = HttpClient(profile)
    pages = crawl(http, profile)
    points = build_param_points(pages)
    upload_points = build_upload_points(pages)
    return http, pages, points, upload_points


def run_scan(profile: TargetProfile) -> ScanResult:
    started = now_iso()
    http, pages, points, upload_points = plan_scan(profile)
    passive_rules, active_rules, upload_rules = _rules_for(profile)

    raw_findings: list[Finding] = []
    status = "completed"
    if http.limit_reached:
        # The crawl already exhausted the budget: report what we have.
        status = "canceled"

    # Passive rules run once per crawled response.
    for page in pages:
        for rule in passive_rules:
            raw_findings.extend(rule.evaluate(page.response, profile))

    # Active rules run once per parameter point.
    if status != "canceled":
        for point in points:
            for rule in active_rules:
                http.rule_context = rule.meta.rule_id
                start_index = len(http.trace)
                ctx = ScanContext(profile=profile, http=http, point=point)
                try:
                    findings = rule.detect(ctx)
                except RequestLimitReached:
                    log.warning("request budget reached; stopping active scan")
                    status = "canceled"
                    break
                raw_findings.extend(findings)
                verdict = findings[0].verdict if findings else "no_signal"
                for trace in http.trace[start_index:]:
                    trace["verdict"] = verdict
            http.rule_context = "crawler"
            if status == "canceled":
                break

    # Upload rules run once per discovered file-upload field.
    if status != "canceled":
        for upoint in upload_points:
            for rule in upload_rules:
                http.rule_context = rule.meta.rule_id
                start_index = len(http.trace)
                uctx = UploadContext(profile=profile, http=http, point=upoint)
                try:
                    findings = rule.detect(uctx)
                except RequestLimitReached:
                    log.warning("request budget reached; stopping upload scan")
                    status = "canceled"
                    break
                raw_findings.extend(findings)
                verdict = findings[0].verdict if findings else "no_signal"
                for trace in http.trace[start_index:]:
                    trace["verdict"] = verdict
            http.rule_context = "crawler"
            if status == "canceled":
                break

    no_signal_count = sum(1 for f in raw_findings if f.verdict == "no_signal")
    findings = [f for f in raw_findings if f.verdict != "no_signal"]
    findings = deduplicate(findings)
    stats = {
        "pages": len(pages),
        "params": len(points),
        "uploads": len(upload_points),
        "requests": http.request_count,
        "findings": len(findings),
        "no_signal": no_signal_count,
    }
    result_findings = [f.to_dict() for f in findings]
    return ScanResult(
        tool={"name": "webscan", "version": __version__},
        target=profile.base_url,
        started_at=started,
        finished_at=now_iso(),
        status=status,
        stats=stats,
        findings=result_findings,
        audit=collect_audit(http.trace, result_findings),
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
