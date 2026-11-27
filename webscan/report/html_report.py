"""HTML report writer. No external assets or JavaScript; self-contained."""

from __future__ import annotations

from html import escape

from ..models import ScanResult

_RISK_COLOR = {
    "high": "#b3261e",
    "medium": "#8a5a00",
    "low": "#116d5d",
    "informational": "#465d66",
}


def write_html(result: ScanResult, path: str) -> None:
    findings = result.findings
    rows = []
    for finding in findings:
        risk = finding.get("risk", "")
        rows.append(
            "<tr>"
            f"<td>{escape(finding.get('id', ''))}</td>"
            f"<td>{escape(finding.get('vuln_type', ''))}</td>"
            f"<td style='color:{_RISK_COLOR.get(risk, '#000')};font-weight:600'>{escape(risk)}</td>"
            f"<td>{escape(finding.get('confidence', ''))}</td>"
            f"<td>{escape(finding.get('method', ''))} {escape(finding.get('param', '') or '')}</td>"
            f"<td><code>{escape(_short(finding.get('url', '')))}</code></td>"
            f"<td><code>{escape(_short(str(finding.get('payload', ''))))}</code></td>"
            f"<td>{escape(finding.get('verdict', ''))}</td>"
            f"<td>{escape(finding.get('reason', ''))}</td>"
            "</tr>"
        )

    stats = result.stats
    html = f"""<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<title>webscan 报告</title>
<style>
  body {{ font-family: -apple-system, "PingFang SC", "Hiragino Sans GB", "Microsoft YaHei", sans-serif; margin: 24px; color: #14252d; }}
  h1 {{ font-size: 22px; margin: 0 0 4px; }}
  .meta {{ color: #465d66; font-size: 13px; margin-bottom: 16px; }}
  .stats {{ display: flex; gap: 16px; margin-bottom: 20px; }}
  .stat {{ background: #f2f6f4; border: 1px solid #dde6e3; border-radius: 8px; padding: 10px 16px; }}
  .stat b {{ display: block; font-size: 22px; color: #116d5d; }}
  table {{ border-collapse: collapse; width: 100%; font-size: 13px; }}
  th, td {{ border: 1px solid #dde6e3; padding: 6px 8px; text-align: left; vertical-align: top; }}
  th {{ background: #122b31; color: #fff; }}
  code {{ background: #f2f6f4; padding: 1px 4px; border-radius: 3px; }}
  tr:nth-child(even) td {{ background: #fafcfb; }}
</style>
</head>
<body>
<h1>webscan 扫描报告</h1>
<div class="meta">目标：{escape(result.target)} · 状态：{escape(result.status)} · 工具版本 {escape(result.tool.get('version', ''))}</div>
<div class="stats">
  <div class="stat"><b>{stats.get('pages', 0)}</b>页面</div>
  <div class="stat"><b>{stats.get('params', 0)}</b>参数</div>
  <div class="stat"><b>{stats.get('requests', 0)}</b>请求</div>
  <div class="stat"><b>{stats.get('findings', 0)}</b>发现</div>
</div>
<table>
<thead><tr><th>ID</th><th>类型</th><th>风险</th><th>置信度</th><th>参数</th><th>URL</th><th>Payload</th><th>判定</th><th>原因</th></tr></thead>
<tbody>{''.join(rows)}</tbody>
</table>
</body>
</html>"""
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(html)


def _short(text: str, limit: int = 80) -> str:
    text = text or ""
    return text if len(text) <= limit else text[: limit - 1] + "…"
