# webscan 当前阶段总结与改进计划

> 截至 commit `7e904cb`（`main` 分支，已推送 GitHub）。本文回答两个问题：**现在做到了什么**、**还需要改进什么**。

## 一、当前阶段已完成的工作

### 1. 检测能力：12 条规则 / 8 大类别

| 规则 | 类别 | 检测方式 | 对应云靶场漏洞 |
| --- | --- | --- | --- |
| `HDR-01` | security_misconfiguration | 缺失安全响应头（被动，按头分级风险） | — |
| `CSRF-01` | csrf | POST 表单缺 CSRF token（被动） | — |
| `SQLI-01` | sql_injection | 报错注入（主动） | — |
| `SQLI-02` | sql_injection | 布尔盲注（主动，状态码+局部 Diff） | — |
| `SQLI-03` | sql_injection | 时间盲注（主动，响应时长差异） | — |
| `SQLI-04` | sql_injection | 登录认证绕过（主动，失败→成功翻转） | **VULN-01** |
| `XSS-01` | xss | 反射型 XSS（唯一标记） | — |
| `XSS-02` | xss | 存储型 XSS（写入后回读回显） | **VULN-02** |
| `SSRF-01` | ssrf | 服务端请求伪造（内网 canary） | — |
| `FILE-01` | file_upload | 不安全文件上传（非白名单类型探测） | **VULN-04** |
| `IDOR-01` | access_control | 水平越权（声明式访问他人资源） | **VULN-03** |
| `RATE-01` | broken_authentication | 登录限流失效（连续失败观察 429） | **VULN-05** |

### 2. 多靶机授权（M0）

- 解除 localhost 硬限制：本机照放行；任意远程/LAN 主机需显式 `allowed_hosts` + UI 勾选「我拥有该目标且已获授权」。
- 授权清单 `scanner/authorized_targets.json`（Web UI 动态渲染为快捷芯片）。
- 远程默认限速 5 req/s；Web UI 服务本身仍只绑定 127.0.0.1。

### 3. JSON API + JWT（M1）

- profile 声明 `api_endpoints`（JSON 接口模板+待测字段）、`upload_endpoints`（multipart 上传接口）、`auth`（登录接口+token 提取）。
- 扫描前登录取 JWT，**仅存内存**注入 `Authorization`，不写报告/日志/配置。

### 4. 报告与 UI

- 四格式输出：`report.json` / `report.html`（离线图表）/ `report.md` / `audit.jsonl`（脱敏审计）。
- `rule_summary` 始终展示**全部 8 大类别**与每规则执行状态（detected/clean/inconclusive/skipped+skip_reason）。
- Web UI（`ui/server.py` + `ui/web`）与 Streamlit（`ui/app.py`）双入口。

### 5. 质量

- 80 个测试全通过；`reports/demo` 已重生成（14 发现，12 规则/8 类全覆盖）。

## 二、还需要改进的地方（按优先级）

### P0 —— 验收前必须完成（需你操作/确认）

1. **云靶场真实扫描**：`profiles/course-sec-lab-cloud.json` 已就绪（auth/api_endpoints/upload_endpoints/access_control_tests/rate_limit_tests），需你授权并填入演示密码后跑一次真实扫描（我未擅自扫描公网 IP）。
2. **重启本地旧进程**：8765/8766 端口仍跑旧版 Web UI/演示靶场，需 `lsof -ti:8765,8766 | xargs kill` 后重新 `python scanner/ui/server.py`。
3. **补充其他靶机清单**：提供「名称/主机:端口/类型」，写入 `authorized_targets.json` 与各自 profile。
4. **类别数确认**：当前为 8 类（新增 access_control、broken_authentication）。若需保持 6 类，可回退（需同步 AGENTS.md/报告/UI）。

### P1 —— 能力补强

5. **SPA/JS 渲染**：爬虫不执行 JS，未接 Playwright；SPA 页面只能靠 profile 声明 `api_endpoints`。
6. **JSON 端点自动发现**：当前 JSON 接口靠手动声明；可解析 `GET /api/v1` 索引或前端 JS bundle 自动枚举。
7. **更多规则**：目录遍历、敏感文件/备份、服务器 banner 泄露、命令执行等（见 ROADMAP）。
8. **IDOR/RATE 的自动发现**：现依赖声明式 `access_control_tests`/`rate_limit_tests`，非黑盒自动发现（双角色 token 自动对比未做）。
9. **SSRF 无 OOB 回调通道**：canary 依赖目标自身存在 `/ssrf-canary`，真实靶场多为 no_signal；可加协作服务器（受限）。

### P2 —— 工程化

10. **CI**：GitHub Actions 自动跑 pytest。
11. **lint/type check**：ruff/black + mypy。
12. **并发/线程池**：当前串行，严格限速下可加有限并发。
13. **多参数组合测试**：当前逐参数，登录表单 user+pass 联动未做。

### 验收补充（来自 ROADMAP）

14. DVWA Low/Impossible 各跑一次，对比 SQLI 命中与 no_signal。
15. 第二个靶场（bWAPP/XVWA）只换 profile 不改代码。
16. 正常站点误报率验证（预期安全站点 0 命中）。

## 三、关键产物位置

- 规则实现：`scanner/webscan/rules/*.py`
- 规则配置：`scanner/rules_config/*.yaml`
- 多靶机清单：`scanner/authorized_targets.json`
- 云靶场 profile：`scanner/profiles/course-sec-lab-cloud.json`
- 计划文档：`webscan-多靶机扫描-升级计划.md`（工作区根目录）
- 方案对比：`scanner/docs/architecture_decisions.md`；量化数据：`scanner/docs/quantitative_results.md`
