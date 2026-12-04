# webscan

课程用最小化 Web 漏洞扫描器。功能范围刻意收敛：**一个同域爬虫、十二条规则、三种判定、四种输出（JSON / HTML / Markdown / JSONL 审计日志）**，外加一个轻量级 Web 演示控制台（`ui/server.py`）与 Streamlit 控制台；不包含数据库、用户系统或自动登录。

> 仅供在本人有授权的靶场/网站上使用。请先阅读「安全与合规」。

## 功能范围

- **目标输入**：URL 或 JSON profile，仅访问 `allowed_hosts` 明确列出的主机（含端口级白名单）。
- **同域爬虫**：BeautifulSoup4 解析 HTML 链接与表单（含 `<textarea>`、`<select>`、`<base href>`），深度 ≤ 2、页面 ≤ 100，不执行 JavaScript。
- **参数发现**：URL query 参数 + 表单字段（GET / POST urlencoded）；隐藏字段与具名 submit 按钮随请求提交，但不作为变异参数。
- **JSON API 支持**：profile 可声明 `api_endpoints`（JSON 接口模板 + 待测字段）与 `auth`（登录接口 + JWT token 提取），扫描器先登录取 token 再对 JSON body 字段执行主动规则（token 仅驻留内存）。
- **规则**（元数据由 `rules_config/*.yaml` 配置驱动，可单独启用/禁用）：
  - `HDR-01` 缺失安全响应头（被动）
  - `CSRF-01` 状态变更表单缺少 CSRF 令牌（被动）
  - `SQLI-01` 报错型 SQL 注入（主动）
  - `SQLI-02` 布尔盲注（主动，多轮真/假对照 + 状态码 + 局部 Diff）
  - `SQLI-03` 时间盲注（主动，响应时长差异）
  - `XSS-01` 反射型 XSS（主动，唯一标记，不执行脚本）
  - `XSS-02` 存储型 XSS（主动，写入后回读检测回显）
  - `SSRF-01` 服务端请求伪造（主动，内网 canary 探测）
  - `FILE-01` 不安全文件上传（upload，非白名单类型探测）
  - `IDOR-01` 水平越权 / 访问控制（standalone，双角色资源归属探测）
  - `RATE-01` 登录失败限流失效（standalone，连续失败观察 429）
- **判定**：疑似命中 / 未观察到信号 / 无法判定（`no_signal` 计入统计但不进报告）。
- **报告**：`report.json` + `report.html`（内嵌离线图表）+ `report.md` + `audit.jsonl`（脱敏请求审计）。
- **安全约束**：限速、超时、请求上限、HTTP 方法白名单、禁止跨目标/跨端口重定向、Cookie 不落盘、审计日志脱敏。

## 安装

需要 Python 3.10+（推荐 3.11；本机开发环境为 3.9.6）。

```bash
cd scanner
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt        # requests/bs4/yaml/jinja2/streamlit
pip install -r requirements-dev.txt    # + pytest
```

## 使用

```bash
# 先准备 profile（见 profiles/dvwa.json），替换 Cookie
python -m webscan scan --profile profiles/dvwa.json --out reports/dvwa

# 只爬取并列出参数，不跑主动规则
python -m webscan scan --profile profiles/dvwa.json --dry-run

# 覆盖 base_url
python -m webscan scan --profile profiles/example.json --url http://127.0.0.1:8080

# 生成一份本地 mock 演示报告样本（reports/demo/）
python scripts/demo_scan.py

# 量化基准测试（打印数据表）
python scripts/benchmark.py

# 轻量 Web 演示控制台（推荐，内置演示靶场 8766）
python ui/server.py --port 8765

# Streamlit 控制台
streamlit run ui/app.py
```

扫描结束后在 `--out` 目录得到 `report.json`、`report.html`、`report.md`、`audit.jsonl`。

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

- `allowed_hosts` 必须非空；扫描要求操作者显式写出授权范围。
- `cookies` 用于登录后的靶场；值只在内存中使用，不会写入任何报告/日志。

## 规则配置

规则元数据在 `rules_config/*.yaml`，字段：`rule_id`、`name`、`kind`、`enabled`、`severity`、`priority`、`description`、`remediation`、`match_patterns`。改 `enabled` 可启停规则，改 `match_patterns` 可增删检测特征（如 DBMS 错误签名、要检查的安全头），无需改 `engine.py`。

## 项目结构

```text
webscan/
  cli.py            命令行入口
  config.py         profile 读取与校验（未知 rule_id / 非法 scheme / path）
  ruleconfig.py     rules_config 加载与校验（priority 排序、enabled 过滤）
  models.py         数据模型
  scope.py          范围校验（主机/端口/路径）
  http.py           唯一发请求的模块（限速/超时/重试/方法白名单/重定向/审计 trace）
  crawler.py        BeautifulSoup4 同域爬虫
  params.py         参数清单
  analyzer.py       归一化/状态码+局部 Diff 判定
  engine.py         编排、去重、统计、审计
  audit.py          脱敏 JSONL 审计
  rules/            规则基类 + 12 个实现（类自动注册）
  report/           JSON/HTML(Jinja2)/Markdown 报告
rules_config/       十二条规则的 YAML 元数据
ui/app.py           Streamlit 控制台
scripts/            demo_scan.py、benchmark.py
docs/               architecture_decisions.md、quantitative_results.md
tests/              mock 靶场 + 单元/集成/E2E
profiles/           dvwa.json、example.json
```

## 测试

```bash
source .venv/bin/activate
python -m pytest -q
```

测试自带本地 mock 靶场（`tests/mock_server.py`），不依赖外部网络，覆盖：范围校验（含端口）、爬虫（含 submit 保留、预算中止）、参数提取、归一化/登录识别、十二条规则、HTTP 客户端（方法白名单、重试、307）、规则配置加载、CLI 端到端。

## 安全与合规

- 只扫描你有授权的目标；`allowed_hosts` 与端口级校验是强制的。
- 默认串行、限速 5 req/s、单次 ≤ 500 请求；可调但不能无上限。
- 底层 HTTP 方法白名单只允许 GET/POST/HEAD；不跟随跨主机/跨端口重定向。
- 报告只保留 Cookie 名，不保存 Cookie 值；审计日志对 URL 中的 token/session/password 等做脱敏。

## 已知限制与后续计划

见 [ROADMAP.md](ROADMAP.md)；方案对比见 [docs/architecture_decisions.md](docs/architecture_decisions.md)；量化数据见 [docs/quantitative_results.md](docs/quantitative_results.md)。
