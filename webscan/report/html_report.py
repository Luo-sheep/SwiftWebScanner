"""HTML report writer (Jinja2 template, self-contained offline charts)."""

from __future__ import annotations

from pathlib import Path

from jinja2 import Environment, FileSystemLoader

from ..models import ScanResult

_TEMPLATE_DIR = Path(__file__).resolve().parent / "templates"
_RISK_LABELS = {
    "high": "高危",
    "medium": "中危",
    "low": "低危",
    "informational": "提示",
}
_RISK_CSS = {
    "high": "high",
    "medium": "medium",
    "low": "low",
    "informational": "informational",
}


def _distribution(findings: list[dict], key: str) -> list[dict]:
    counts: dict[str, int] = {}
    for finding in findings:
        value = finding.get(key, "unknown") or "unknown"
        counts[value] = counts.get(value, 0) + 1
    total = sum(counts.values()) or 1
    ordered = sorted(counts.items(), key=lambda kv: -kv[1])
    return [
        {
            "label": label,
            "count": count,
            "pct": round(count * 100 / total),
        }
        for label, count in ordered
    ]


def _risk_distribution(findings: list[dict]) -> list[dict]:
    dist = _distribution(findings, "risk")
    for item in dist:
        item["css"] = _RISK_CSS.get(item["label"], "info")
        item["label"] = _RISK_LABELS.get(item["label"], item["label"])
    return dist


def _type_distribution(findings: list[dict]) -> list[dict]:
    return _distribution(findings, "vuln_type")


def render_html(result: ScanResult) -> str:
    env = Environment(loader=FileSystemLoader(str(_TEMPLATE_DIR)), autoescape=False)
    template = env.get_template("report.html.j2")
    return template.render(
        target=result.target,
        status=result.status,
        tool_version=result.tool.get("version", ""),
        started_at=result.started_at,
        finished_at=result.finished_at,
        stats=result.stats,
        risk_dist=_risk_distribution(result.findings),
        type_dist=_type_distribution(result.findings),
        rule_summary=result.rule_summary,
        findings=result.findings,
    )


def write_html(result: ScanResult, path: str) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(render_html(result))
