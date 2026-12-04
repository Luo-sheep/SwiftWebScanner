"""Markdown report writer, for embedding directly into a course lab report."""

from __future__ import annotations

from ..models import ScanResult

_RISK_LABELS = {
    "high": "高危",
    "medium": "中危",
    "low": "低危",
    "informational": "提示",
}


def render_markdown(result: ScanResult) -> str:
    lines: list[str] = []
    lines.append(f"# webscan 扫描报告")
    lines.append("")
    lines.append(
        f"- **目标**：`{result.target}`\n"
        f"- **状态**：`{result.status}`\n"
        f"- **工具版本**：`{result.tool.get('version', '')}`\n"
        f"- **开始时间**：{result.started_at}\n"
        f"- **结束时间**：{result.finished_at}"
    )
    lines.append("")

    stats = result.stats
    lines.append("## 概览")
    lines.append("")
    lines.append(
        f"| 页面 | 参数 | 上传点 | 请求数 | 发现 | 已测未命中 |\n"
        f"| ---: | ---: | ---: | ---: | ---: | ---: |\n"
        f"| {stats.get('pages', 0)} | {stats.get('params', 0)} | "
        f"{stats.get('uploads', 0)} | {stats.get('requests', 0)} | "
        f"{stats.get('findings', 0)} | {stats.get('no_signal', 0)} |"
    )
    lines.append("")

    if result.rule_summary:
        lines.append("## 检测覆盖矩阵")
        lines.append("")
        lines.append(
            "| 规则 | 名称 | 类别 | 实测点位 | 疑似命中 | 状态 / 说明 |\n"
            "| --- | --- | --- | ---: | ---: | --- |"
        )
        for item in result.rule_summary:
            status_text = item.get("status", "")
            if item.get("skip_reason"):
                status_text = f"{status_text}（{item['skip_reason']}）"
            lines.append(
                f"| {item.get('rule_id', '')} | {_md_escape(item.get('name', ''))} | "
                f"{item.get('category', '')} | {item.get('tested', 0)} | "
                f"{item.get('suspected', 0)} | {_md_escape(status_text)} |"
            )
        lines.append("")

    findings = result.findings
    if not findings:
        lines.append("本次扫描未发现疑似问题。")
        lines.append("")
        return "\n".join(lines)

    lines.append("## 发现清单")
    lines.append("")
    lines.append(
        "| ID | 规则 | 类型 | 风险 | 置信度 | 方法/参数 | 判定 | 原因 |\n"
        "| --- | --- | --- | --- | --- | --- | --- | --- |"
    )
    for f in findings:
        param = f"{f.get('method', '')} {f.get('param') or ''}".strip()
        risk = _RISK_LABELS.get(f.get("risk", ""), f.get("risk", ""))
        lines.append(
            f"| {f.get('id', '')} | {f.get('rule_id', '')} | "
            f"{f.get('vuln_type', '')} | {risk} | {f.get('confidence', '')} | "
            f"`{param}` | {f.get('verdict', '')} | {_md_escape(f.get('reason', ''))} |"
        )
    lines.append("")

    lines.append("## 详情与修复建议")
    lines.append("")
    for f in findings:
        lines.append(f"### {f.get('id', '')} · {f.get('rule_id', '')} — {f.get('vuln_type', '')}")
        lines.append("")
        lines.append(f"- **URL**：`{f.get('url', '')}`")
        lines.append(f"- **参数**：`{f.get('param', '')}`（{f.get('location', '')}）")
        lines.append(f"- **Payload**：`{_md_escape(f.get('payload', ''))}`")
        lines.append(f"- **判定**：`{f.get('verdict', '')}`（置信度 {f.get('confidence', '')}）")
        lines.append(f"- **证据**：{_md_escape(str(f.get('evidence', {})))}")
        lines.append(f"- **修复建议**：{_md_escape(f.get('remediation', ''))}")
        lines.append("")

    return "\n".join(lines)


def write_markdown(result: ScanResult, path: str) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(render_markdown(result))


def _md_escape(text: str) -> str:
    # Keep tables intact: escape pipes and strip newlines in single-line fields.
    return (text or "").replace("|", "\\|").replace("\n", " ")
