# webscan

课程用最小化 Web 漏洞扫描器。第一版刻意控制功能范围：**一个同域爬虫、四条规则、三种判定、JSON/HTML 两种报告**，不包含数据库、Web 界面、用户系统或自动登录。

> 仅供在本人有授权的靶场/网站上使用。请先阅读「安全与合规」。

## 功能范围

- **目标输入**：URL 或 JSON profile，仅访问 `allowed_hosts` 明确列出的主机。
- **同域爬虫**：解析 HTML 链接和表单，深度 ≤ 2、页面 ≤ 100，不执行 JavaScript。
- **参数发现**：URL query 参数 + 表单字段（GET / POST urlencoded）。
- **四条规则**：
  - `HDR-01` 缺失安全响应头（被动）
  - `SQLI-01` 报错型 SQL 注入（主动）
  - `SQLI-02` 布尔盲注（主动，多轮真/假对照）
  - `XSS-01` 反射型 XSS（主动，唯一标记，不执行脚本）
- **判定**：疑似命中 / 未观察到信号 / 无法判定。
- **报告**：`report.json` + `report.html`（含证据与修复建议）。
- **安全约束**：限速、超时、请求上限、禁止跨目标重定向、Cookie 不落盘。

## 安装

需要 Python 3.10+（推荐 3.11）。

```bash
cd scanner
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
# 开发/运行测试
pip install -r requirements-dev.txt
```

## 使用

```bash
# 先准备一个 profile（见 profiles/dvwa.json），替换 Cookie
python -m webscan scan --profile profiles/dvwa.json --out reports/dvwa

# 只爬取并列出参数，不跑主动规则
python -m webscan scan --profile profiles/dvwa.json --dry-run

# 覆盖 base_url
python -m webscan scan --profile profiles/example.json --url http://127.0.0.1:8080
```

扫描结束后在 `reports/` 下得到 `report.json` 和 `report.html`。

## profile 说明

```json
{
  "base_url": "http://127.0.0.1:4280",
  "allowed_hosts": ["127.0.0.1"],
  "allowed_schemes": ["http"],
  "allowed_paths": ["/"],
  "max_depth": 2,
  "max_pages": 100,
  "max_requests": 500,
  "rate_per_sec": 5,
  "timeout": 10,
  "headers": { "User-Agent": "webscan/0.1.0 (course lab)" },
  "cookies": { "PHPSESSID": "你的会话ID", "security": "low" },
  "rules": ["HDR-01", "SQLI-01", "SQLI-02", "XSS-01"]
}
```

- `allowed_hosts` 必须非空：扫描要求操作者显式写出授权范围。
- `cookies` 用于登录后的靶场；值只在内存中使用，不会写入报告。

## 项目结构

```text
webscan/
  cli.py            命令行入口
  config.py         profile 读取与校验
  models.py         数据模型
  scope.py          范围校验
  http.py           唯一发请求的模块（限速/超时/重试/重定向控制）
  crawler.py        同域 HTML 爬虫
  params.py         参数清单
  analyzer.py       归一化/比较/判定
  engine.py         编排、去重、统计
  rules/            四条规则（base + 4 个实现）
  report/           JSON/HTML 报告
tests/              mock 靶场 + 单元/集成/E2E
profiles/           dvwa.json、example.json
```

## 测试

```bash
source .venv/bin/activate
python -m pytest -q
```

测试自带一个本地 mock 靶场（`tests/mock_server.py`），不依赖外部网络，覆盖：范围校验、爬虫、参数提取、归一化、四条规则、CLI 端到端。

## 安全与合规

- 只扫描你有授权的目标；`allowed_hosts` 是强制的。
- 默认串行、限速 5 req/s、单次 ≤ 500 请求；可调但不能无上限。
- 不跟随跨主机重定向；不发送 PUT/DELETE/TRACE；不做文件上传。
- 报告只保留 Cookie 名，不保存 Cookie 值；证据只截取片段。

## 已知限制与后续计划

见 [ROADMAP.md](ROADMAP.md)。
