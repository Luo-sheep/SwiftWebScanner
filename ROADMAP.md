# ROADMAP：初版之后需要修改/补充的地方

> 更新于工程化收尾后。已完成项打勾；未完成项继续按优先级推进。每条改动配一个 issue，标题用 `[P0]/[P1]/[P2]` 前缀，功能必须带测试。

## P0 之内：已完成（工程化收尾）

- [x] **HTML 解析健壮性**：已改用 `beautifulsoup4`，处理 `<base href>`、`<textarea>`、`<select>/<option>`、未闭合标签。
- [x] **具名 submit 按钮**：保留在 `Form.fixed` 中，随请求提交但不作为变异参数。
- [x] **URL 归一化**：统一小写 host、去默认端口、去 fragment。
- [x] **重定向处理**：307/308 保留原始方法与 body；重定向最终 `response.url` 记为已访问，避免重复抓取。
- [x] **预算中止**：捕获 `RequestLimitReached` 后立即 `break` 并通过 `http.limit_reached` 回传，扫描以 `canceled` 收尾。
- [x] **端口级白名单**：`scope.py` 按 `base_url` 端口校验，防同主机跨端口越界。
- [x] **HTTP 方法白名单**：底层仅允许 GET/POST/HEAD。
- [x] **登录识别**：改为 401 / 302+login Location / 登录表单结构（密码框+auth action），不再把 403 或全文"login"当登录。
- [x] **基线一致性与 Diff 框架**：无默认值字段基线统一；`classify_boolean` 结合状态码 + 局部正文 Diff。
- [x] **no_signal 统计**：`stats` 增加 `no_signal` 计数。
- [x] **报告模板化**：HTML 改用 Jinja2，含内嵌离线图表；新增 Markdown 报告与脱敏 JSONL 审计日志。
- [x] **规则配置化/插件化**：`rules_config/*.yaml` + `Rule.__init_subclass__` 自动注册 + `build_rules` 工厂。
- [x] **启动前配置校验**：`config.py` 校验未知 `rule_id`、非法 `allowed_schemes`/`allowed_paths`。

## P1：下一个版本再做

- [x] **POST/JSON 参数**：已支持 profile 声明 `api_endpoints`（JSON body 字段）+ `auth`（JWT 登录），详见 `profiles/course-sec-lab-cloud.json`。
- [ ] **自动登录 / CSRF token 刷新**：目前只能手动 Cookie；需要 form 登录、会话保持、token 提取与刷新（CSRF *检测* 已实现，token 自动获取未实现）。
- [ ] **SPA / JavaScript 渲染**：爬虫不执行 JS；接入 Playwright 抓取渲染后的 DOM。
- [x] **扩展规则**：时间型 SQLi（`SQLI-03`）、存储型 XSS（`XSS-02`）、SSRF（`SSRF-01`）、CSRF（`CSRF-01`）、文件上传（`FILE-01`）、登录绕过（`SQLI-04`）、水平越权（`IDOR-01`）、限流失效（`RATE-01`）已实现；目录遍历、敏感文件/备份、服务器 banner 泄露待补充。
- [ ] **多参数组合测试**：目前逐参数测试；需要支持同请求多参数联动（如登录表单的 user+pass）。
- [ ] **断点续跑**：请求中途中断后保存进度，下次继续。
- [ ] **并发/线程池**：目前串行；在严格限速下加有限并发。
- [ ] **表单字段类型细化**：`<select>` 多选、`<input type=radio/checkbox>` 多值场景仍只取默认值。

## P2 / 明确不做（除非有明确需求）

- [ ] 用户系统、Web 管理界面、数据库。
- [ ] 越权/业务逻辑、存储型/DOM XSS 的完整检测。
- [ ] 漏洞利用、拖库、shell、WAF 绕过。
- [ ] 分布式扫描、任务队列、历史趋势对比。

## 架构层面的改进建议（不改变功能）

- [x] 把 `Rule` 做成可发现/可注册的插件（已完成，见 `rules/base.py`）。
- [ ] 增加「扫描策略」概念（被动/主动/验证三档），把攻击强度、阈值抽到 profile（UI 已提供 passive/standard 两档，待下放 profile）。
- [ ] 把 `Finding` 的 `confidence` 分级规则统一（当前各规则各自设，缺说明文档）。
- [ ] 引入 ruff/black + type check（mypy），并加 CI 跑测试。
- [ ] 记录每个请求的 trace（请求序号、URL、方法、状态）——已实现 `audit.jsonl`，待补请求序号字段。

## 验收补充

- [ ] 在 DVWA Low/Impossible 各跑一次，对比 `SQLI-01/02` 的命中与 `no_signal`。
- [ ] 在第二个靶场（bWAPP/XVWA 或本地 mock）跑同一套规则，确认只换 profile、不改代码。
- [ ] 对「正常站点」跑一次，确认误报率（预期：安全站点 0 命中）。
- [ ] 报告不含 Cookie 值、不含完整响应体；HTML 可正常打开（本地 mock 已验证）。

## 约定

- 每条改动配一个 issue，标题用 `[P0]/[P1]/[P2]` 前缀。
- 每个功能必须带测试；没有测试的 PR 不合并。
- 范围变更（新增规则/新模块）先改 README 和本文件，再写代码。
