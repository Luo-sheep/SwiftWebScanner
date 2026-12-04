"""Scan orchestration: crawl, run rules, normalize, deduplicate, report."""

from __future__ import annotations

import logging

from . import __version__
from .audit import collect_audit
from .crawler import crawl
from .http import HttpClient, HttpError, RequestLimitReached
from .models import Finding, RequestSpec, ScanResult, TargetProfile, now_iso
from .params import (
    build_declared_upload_points,
    build_json_points,
    build_param_points,
    build_upload_points,
)
from .ruleconfig import load_rule_configs
from .rules import build_rules
from .rules.base import ScanContext, StandaloneContext, UploadContext
from .scope import validate_base

log = logging.getLogger("webscan")

RISK_ORDER = {"high": 0, "medium": 1, "low": 2, "informational": 3}

RULE_CATEGORY = {
    "SQLI-01": "sql_injection",
    "SQLI-02": "sql_injection",
    "SQLI-03": "sql_injection",
    "SQLI-04": "sql_injection",
    "XSS-01": "xss",
    "XSS-02": "xss",
    "CSRF-01": "csrf",
    "FILE-01": "file_upload",
    "SSRF-01": "ssrf",
    "HDR-01": "security_misconfiguration",
    "IDOR-01": "access_control",
    "RATE-01": "broken_authentication",
}


def _build_rule_summary(
    all_rules: list,
    tested_counts: dict[str, int],
    no_signal_counts: dict[str, int],
    findings: list[dict],
    pages_count: int,
    points_count: int,
    uploads_count: int,
    status: str,
) -> list[dict]:
    suspected_counts: dict[str, int] = {}
    undetermined_counts: dict[str, int] = {}
    for item in findings:
        rid = item.get("rule_id", "")
        if item.get("verdict") == "undetermined":
            undetermined_counts[rid] = undetermined_counts.get(rid, 0) + 1
        else:
            suspected_counts[rid] = suspected_counts.get(rid, 0) + 1

    ordered = sorted(
        all_rules,
        key=lambda r: (getattr(getattr(r, "config", None), "priority", 100), r.meta.rule_id),
    )
    summary: list[dict] = []
    for rule in ordered:
        rid = rule.meta.rule_id
        kind = getattr(rule, "kind", getattr(getattr(rule, "config", None), "kind", "active"))
        name = getattr(getattr(rule, "config", None), "name", rid)
        category = RULE_CATEGORY.get(rid, "other")
        tested = tested_counts.get(rid, 0)
        suspected = suspected_counts.get(rid, 0)
        undetermined = undetermined_counts.get(rid, 0)
        no_sig = no_signal_counts.get(rid, 0)

        skip_reason = ""
        if suspected > 0:
            rule_status = "detected"
        elif undetermined > 0:
            rule_status = "inconclusive"
        elif tested > 0:
            rule_status = "clean"
        else:
            rule_status = "skipped"
            if status == "canceled":
                skip_reason = "请求预算已耗尽"
            elif kind == "passive":
                skip_reason = "未抓取到页面" if pages_count == 0 else "未执行"
            elif kind == "upload":
                skip_reason = "未发现文件上传表单" if uploads_count == 0 else "未执行"
            elif kind == "standalone":
                skip_reason = "未声明相关测试配置"
            else:
                skip_reason = (
                    "未发现可测参数点（可能为 SPA 或需登录）"
                    if points_count == 0
                    else "未执行"
                )

        summary.append(
            {
                "rule_id": rid,
                "name": name,
                "kind": kind,
                "category": category,
                "tested": tested,
                "suspected": suspected,
                "undetermined": undetermined,
                "no_signal": no_sig,
                "status": rule_status,
                "skip_reason": skip_reason,
            }
        )
    return summary


def _rules_for(profile: TargetProfile):
    """Load rule configs, build enabled instances, and apply the profile filter."""
    passive, active, upload, standalone = build_rules(load_rule_configs())
    enabled = set(profile.rules)
    passive = [r for r in passive if r.meta.rule_id in enabled]
    active = [r for r in active if r.meta.rule_id in enabled]
    upload = [r for r in upload if r.meta.rule_id in enabled]
    standalone = [r for r in standalone if r.meta.rule_id in enabled]
    return passive, active, upload, standalone


def _extract_token(response, field: str):
    import json as _json

    try:
        data = _json.loads(response.body)
    except Exception:
        return None
    node = data
    for part in str(field or "token").split("."):
        if isinstance(node, dict) and part in node:
            node = node[part]
        else:
            return None
    return node if isinstance(node, str) else None


def _authenticate(http: HttpClient, profile: TargetProfile) -> None:
    """Log in via ``profile.auth`` and inject the token into the shared client.

    The token lives only in the in-memory HTTP client; it is never written to a
    report, log, or the audit trace (which records no headers).
    """
    auth = profile.auth or {}
    method = str(auth.get("login_method", "POST")).upper()
    path = str(auth.get("login_path", "")).strip()
    if not method or not path:
        return
    url = (
        path
        if path.startswith("http")
        else profile.base_url.rstrip("/") + (path if path.startswith("/") else "/" + path)
    )
    body = auth.get("login_json") or {}
    try:
        response = http.request(RequestSpec(method=method, url=url, json=body))
    except HttpError:
        log.warning("auth login failed: %s %s", method, url)
        return
    token = _extract_token(response, auth.get("token_field", "token"))
    if token:
        prefix = str(auth.get("header_prefix", "Bearer") or "Bearer")
        http._default_headers["Authorization"] = f"{prefix} {token}"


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
    upload_points = upload_points + build_declared_upload_points(profile)
    _authenticate(http, profile)
    json_points = build_json_points(profile)
    passive_rules, active_rules, upload_rules, standalone_rules = _rules_for(profile)

    raw_findings: list[Finding] = []
    tested_counts: dict[str, int] = {}
    no_signal_counts: dict[str, int] = {}
    status = "completed"
    if http.limit_reached:
        # The crawl already exhausted the budget: report what we have.
        status = "canceled"

    # Passive rules run once per crawled response.
    for page in pages:
        for rule in passive_rules:
            rid = rule.meta.rule_id
            tested_counts[rid] = tested_counts.get(rid, 0) + 1
            found = rule.evaluate(page.response, profile)
            raw_findings.extend(found)
            if not found:
                no_signal_counts[rid] = no_signal_counts.get(rid, 0) + 1

    # Active rules run once per parameter point (HTML + declared JSON endpoints).
    if status != "canceled":
        for point in points + json_points:
            for rule in active_rules:
                rid = rule.meta.rule_id
                http.rule_context = rid
                start_index = len(http.trace)
                ctx = ScanContext(profile=profile, http=http, point=point)
                try:
                    findings = rule.detect(ctx)
                except RequestLimitReached:
                    log.warning("request budget reached; stopping active scan")
                    status = "canceled"
                    break
                tested_counts[rid] = tested_counts.get(rid, 0) + 1
                raw_findings.extend(findings)
                no_sig = sum(1 for f in findings if f.verdict == "no_signal")
                if no_sig:
                    no_signal_counts[rid] = no_signal_counts.get(rid, 0) + no_sig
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
                rid = rule.meta.rule_id
                http.rule_context = rid
                start_index = len(http.trace)
                uctx = UploadContext(profile=profile, http=http, point=upoint)
                try:
                    findings = rule.detect(uctx)
                except RequestLimitReached:
                    log.warning("request budget reached; stopping upload scan")
                    status = "canceled"
                    break
                tested_counts[rid] = tested_counts.get(rid, 0) + 1
                raw_findings.extend(findings)
                no_sig = sum(1 for f in findings if f.verdict == "no_signal")
                if no_sig:
                    no_signal_counts[rid] = no_signal_counts.get(rid, 0) + no_sig
                verdict = findings[0].verdict if findings else "no_signal"
                for trace in http.trace[start_index:]:
                    trace["verdict"] = verdict
            http.rule_context = "crawler"
            if status == "canceled":
                break

    # Standalone rules run once per scan (target-aware checks).
    if status != "canceled":
        for rule in standalone_rules:
            rid = rule.meta.rule_id
            http.rule_context = rid
            start_index = len(http.trace)
            sctx = StandaloneContext(profile=profile, http=http)
            try:
                findings = rule.detect(sctx)
            except RequestLimitReached:
                log.warning("request budget reached; stopping standalone scan")
                status = "canceled"
                break
            tested_counts[rid] = tested_counts.get(rid, 0) + 1
            raw_findings.extend(findings)
            no_sig = sum(1 for f in findings if f.verdict == "no_signal")
            if no_sig:
                no_signal_counts[rid] = no_signal_counts.get(rid, 0) + no_sig
            verdict = findings[0].verdict if findings else "no_signal"
            for trace in http.trace[start_index:]:
                trace["verdict"] = verdict
        http.rule_context = "crawler"

    no_signal_count = sum(1 for f in raw_findings if f.verdict == "no_signal")
    findings = [f for f in raw_findings if f.verdict != "no_signal"]
    findings = deduplicate(findings)
    stats = {
        "pages": len(pages),
        "params": len(points),
        "json_params": len(json_points),
        "uploads": len(upload_points),
        "requests": http.request_count,
        "findings": len(findings),
        "no_signal": no_signal_count,
    }
    result_findings = [f.to_dict() for f in findings]
    rule_summary = _build_rule_summary(
        passive_rules + active_rules + upload_rules + standalone_rules,
        tested_counts,
        no_signal_counts,
        result_findings,
        len(pages),
        len(points) + len(json_points),
        len(upload_points),
        status,
    )
    return ScanResult(
        tool={"name": "webscan", "version": __version__},
        target=profile.base_url,
        started_at=started,
        finished_at=now_iso(),
        status=status,
        stats=stats,
        findings=result_findings,
        rule_summary=rule_summary,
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
