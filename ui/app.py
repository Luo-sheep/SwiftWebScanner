"""webscan 轻量级 Web 控制台（Streamlit）。

运行：``streamlit run scanner/ui/app.py``

这是一个单文件原型，刻意不引入前后端分离或数据库：侧边栏配置目标，
主界面一键预览执行计划、运行扫描、查看图表并下载 JSON/HTML/Markdown 报告。
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

# Make the ``webscan`` package importable regardless of the launch directory.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import streamlit as st

from webscan.config import ConfigError, load_profile
from webscan.engine import plan_scan, run_scan
from webscan.report.html_report import render_html
from webscan.report.markdown_report import render_markdown
from webscan.ruleconfig import load_rule_configs
from webscan.scope import ScopeError, validate_base

PROFILE_DIR = Path(__file__).resolve().parent.parent / "profiles"
RISK_CN = {"high": "高危", "medium": "中危", "low": "低危", "informational": "提示"}


@st.cache_data(show_spinner=False)
def _profile_files() -> list[str]:
    return sorted(p.name for p in PROFILE_DIR.glob("*.json"))


def _standard_rules() -> list[str]:
    return [c.rule_id for c in load_rule_configs() if c.enabled]


def _load_profile(name: str):
    return load_profile(str(PROFILE_DIR / name))


def _sidebar_config():
    st.sidebar.header("目标配置")
    profile_names = _profile_files()
    if not profile_names:
        st.sidebar.error("profiles/ 目录下没有 JSON profile")
        st.stop()
    selected = st.sidebar.selectbox("Target Profile", profile_names)
    profile = _load_profile(selected)

    base_url = st.sidebar.text_input(
        "基础 URL（默认本机；远程/LAN 靶机需勾选授权）", value=profile.base_url
    )
    confirm = st.sidebar.checkbox(
        "我拥有该目标且已获授权（远程/LAN 靶机必选）", value=False
    )
    max_depth = st.sidebar.number_input(
        "最大深度", min_value=0, max_value=5, value=profile.max_depth
    )
    rate_per_sec = st.sidebar.number_input(
        "速率限制 (req/s)", min_value=0.0, max_value=50.0, value=float(profile.rate_per_sec)
    )
    max_requests = st.sidebar.number_input(
        "请求预算上限", min_value=1, max_value=100000, value=profile.max_requests
    )

    tier = st.sidebar.selectbox("规则档位", ["standard", "passive"])
    rules = ["HDR-01"] if tier == "passive" else _standard_rules()

    profile.base_url = base_url.strip()
    profile.max_depth = int(max_depth)
    profile.rate_per_sec = float(rate_per_sec)
    profile.max_requests = int(max_requests)
    profile.rules = rules
    hostname = _hostname(profile.base_url)
    if hostname:
        profile.allowed_hosts = [hostname]
    st.session_state["confirm_authorized"] = confirm
    return profile


def _hostname(url: str) -> str:
    from urllib.parse import urlsplit

    return (urlsplit(url).hostname or "").lower()


_LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1"}


def _check_authorization(profile) -> bool:
    hostname = _hostname(profile.base_url)
    if hostname in _LOCAL_HOSTS:
        return True
    if st.session_state.get("confirm_authorized") is not True:
        st.error("远程/LAN 靶机需先勾选「我拥有该目标且已获授权」。")
        return False
    return True


def _show_metrics(result):
    stats = result.stats
    cols = st.columns(5)
    cols[0].metric("页面", stats.get("pages", 0))
    cols[1].metric("参数", stats.get("params", 0))
    cols[2].metric("请求数", stats.get("requests", 0))
    cols[3].metric("发现", stats.get("findings", 0))
    cols[4].metric("已测未命中", stats.get("no_signal", 0))


def _show_charts(result):
    import pandas as pd

    risk_counts: dict[str, int] = {}
    for f in result.findings:
        risk = f.get("risk", "informational")
        risk_counts[risk] = risk_counts.get(risk, 0) + 1
    if risk_counts:
        data = pd.DataFrame(
            {"风险等级": [RISK_CN.get(k, k) for k in risk_counts],
             "数量": list(risk_counts.values())}
        ).set_index("风险等级")
        st.subheader("风险等级分布")
        st.bar_chart(data)


def _show_findings(result):
    st.subheader("结果明细")
    if not result.findings:
        st.info("本次扫描未发现疑似问题。")
        return
    for f in result.findings:
        title = (
            f"{f.get('id', '')} · {f.get('rule_id', '')} · "
            f"{RISK_CN.get(f.get('risk', ''), f.get('risk', ''))} · "
            f"{f.get('verdict', '')}"
        )
        with st.expander(title):
            st.markdown(f"**URL**：`{f.get('url', '')}`")
            st.markdown(f"**参数**：`{f.get('param', '')}`（{f.get('location', '')}）")
            st.markdown(f"**Payload**：`{f.get('payload', '')}`")
            st.markdown(f"**证据摘要**：{f.get('reason', '')}")
            st.markdown(f"**修复建议**：{f.get('remediation', '')}")


def _downloads(result):
    st.subheader("报告导出")
    payload_json = json.dumps(result.to_dict(), ensure_ascii=False, indent=2)
    html = render_html(result)
    markdown = render_markdown(result)
    c1, c2, c3 = st.columns(3)
    c1.download_button("下载 JSON", payload_json, "report.json", "application/json")
    c2.download_button("下载 HTML", html, "report.html", "text/html")
    c3.download_button("下载 Markdown", markdown, "report.md", "text/markdown")


def _run_dry(profile):
    try:
        validate_base(profile)
    except (ConfigError, ScopeError) as exc:
        st.error(f"目标配置不合法：{exc}")
        return
    if not _check_authorization(profile):
        return
    with st.spinner("正在爬取并分析目标…"):
        http, pages, points, upload_points = plan_scan(profile)
    st.subheader("执行计划预览")
    st.markdown(f"**目标**：`{profile.base_url}`")
    st.markdown(f"**启用规则**：{', '.join(profile.rules)}")
    st.markdown(
        f"**爬取页面**：{len(pages)}　**参数**：{len(points)}　"
        f"**上传字段**：{len(upload_points)}"
    )
    if points:
        st.table(
            [
                {"方法": p.method, "位置": p.location, "参数": p.param, "URL": p.url}
                for p in points
            ]
        )


def _run_scan(profile):
    try:
        validate_base(profile)
    except (ConfigError, ScopeError) as exc:
        st.error(f"目标配置不合法：{exc}")
        return
    if not _check_authorization(profile):
        return
    with st.spinner("正在扫描（含主动规则，可能需要数十秒）…"):
        result = run_scan(profile)
    st.session_state["result"] = result


def main():
    st.set_page_config(page_title="webscan 控制台", layout="wide")
    st.title("webscan 漏洞扫描控制台")
    st.caption("课程演示原型：默认本机；远程/LAN 靶机需勾选授权")

    profile = _sidebar_config()

    col_preview, col_run = st.columns(2)
    if col_preview.button("预览执行计划 (Dry-Run)"):
        _run_dry(profile)
    if col_run.button("开始扫描", type="primary"):
        _run_scan(profile)

    result = st.session_state.get("result")
    if result is not None:
        st.divider()
        st.markdown(f"**扫描状态**：`{result.status}`")
        _show_metrics(result)
        _show_charts(result)
        _show_findings(result)
        _downloads(result)


if __name__ == "__main__":
    main()
