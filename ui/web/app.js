const RISK_META = {
  high: { label: "高危", color: "#f43f5e" },
  medium: { label: "中危", color: "#f59e0b" },
  low: { label: "低危", color: "#3b82f6" },
  informational: { label: "提示", color: "#64748b" },
};

const VULN_TYPE_CN = {
  sql_injection: "SQL 注入",
  xss: "跨站脚本 (XSS)",
  xss_reflected: "反射型 XSS",
  csrf: "跨站请求伪造 (CSRF)",
  ssrf: "服务端请求伪造 (SSRF)",
  file_upload: "不安全文件上传",
  security_misconfiguration: "安全响应头缺失",
};

const TECHNIQUE_CN = {
  "error-based": "报错注入",
  "boolean-blind": "布尔盲注",
  "time-based": "时间盲注",
  reflected: "反射型",
  stored: "存储型",
  passive: "被动检测",
  "canary-probe": "回调探测",
  upload: "文件上传",
  "multipart-upload": "文件上传",
};

const VERDICT_CN = {
  suspected: "疑似命中",
  no_signal: "未观察到信号",
  undetermined: "无法判定",
};

function effectiveRisk(finding) {
  if (finding?.verdict === "undetermined") return "informational";
  return RISK_META[finding?.risk] ? finding.risk : "informational";
}

const CATEGORY_CARDS = [
  { key: "sql_injection", title: "SQL 注入", rules: ["SQLI-01", "SQLI-02", "SQLI-03", "SQLI-04"] },
  { key: "xss", title: "XSS 跨站脚本", rules: ["XSS-01", "XSS-02"] },
  { key: "csrf", title: "CSRF 跨站请求伪造", rules: ["CSRF-01"] },
  { key: "file_upload", title: "文件上传漏洞", rules: ["FILE-01"] },
  { key: "ssrf", title: "SSRF 服务端请求伪造", rules: ["SSRF-01"] },
  { key: "security_misconfiguration", title: "安全响应头配置", rules: ["HDR-01"] },
  { key: "access_control", title: "越权 / 访问控制", rules: ["IDOR-01"] },
  { key: "broken_authentication", title: "认证失效 / 限流", rules: ["RATE-01"] },
];

const RULE_TO_CATEGORY = {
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
};

const state = {
  meta: { rules: [], profiles: [], reports: [] },
  source: "",
  report: null,
  audit: [],
  riskFilter: "all",
  categoryFilter: "all",
  findingQuery: "",
  auditQuery: "",
  activeTab: "findings",
};

const $ = (id) => document.getElementById(id);

function esc(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function setBanner(type, message) {
  const el = $("status-banner");
  if (!message) {
    el.className = "banner hidden";
    el.textContent = "";
    return;
  }
  el.className = `banner ${type}`;
  el.textContent = message;
}

function setBusy(busy, label = "") {
  $("btn-plan").disabled = busy;
  $("btn-scan").disabled = busy;
  $("btn-scan").textContent = busy ? label || "运行中…" : "开始检测";
}

function initTheme() {
  const saved = localStorage.getItem("webscan_theme") || "dark";
  applyTheme(saved);
  $("theme-toggle").addEventListener("click", () => {
    const next = document.documentElement.getAttribute("data-theme") === "dark" ? "light" : "dark";
    applyTheme(next);
  });
}

function applyTheme(theme) {
  document.documentElement.setAttribute("data-theme", theme);
  localStorage.setItem("webscan_theme", theme);
  $("theme-label").textContent = theme === "dark" ? "切换浅色模式" : "切换深色模式";
}

function selectedRules() {
  return Array.from(document.querySelectorAll('#rules-checkboxes input[type="checkbox"]:checked')).map(
    (cb) => cb.value
  );
}

function targetHostname(url) {
  try {
    const u = new URL(url.includes("://") ? url : `http://${url}`);
    return u.hostname || "";
  } catch {
    return "";
  }
}

function collectPayload() {
  const baseUrl = $("base-url").value.trim();
  return {
    base_url: baseUrl,
    max_depth: Number($("max-depth").value || 2),
    rate_per_sec: Number($("rate-per-sec").value || 5),
    max_requests: Number($("max-requests").value || 500),
    cookies: $("cookies-input").value.trim(),
    rules: selectedRules(),
    allowed_hosts: [targetHostname(baseUrl)].filter(Boolean),
    confirm_authorized: $("confirm-authorized").checked,
  };
}

function renderTargetChips(targets) {
  const box = $("target-chips");
  if (!targets || !targets.length) {
    box.innerHTML = '<span class="muted-hint">无授权靶机清单（可在 authorized_targets.json 中添加）</span>';
    return;
  }
  box.innerHTML = targets
    .map((t) => {
      const name = t.name || t.base_url || "";
      const url = t.base_url || "";
      const remote = !["127.0.0.1", "localhost", "::1"].includes(targetHostname(url));
      return `<button class="chip target-chip" type="button" data-url="${esc(url)}" data-name="${esc(name)}">${esc(name)}${remote ? " · 远程" : ""}</button>`;
    })
    .join("");
  box.querySelectorAll(".target-chip").forEach((chip) => {
    chip.addEventListener("click", () => {
      $("base-url").value = chip.dataset.url || "";
      $("confirm-authorized").checked = !["127.0.0.1", "localhost", "::1"].includes(
        targetHostname(chip.dataset.url || "")
      );
    });
  });
}

function applyProfilePreset(name) {
  const p = state.meta.profiles.find((item) => item.name === name);
  if (!p) return;
  $("base-url").value = p.base_url || "";
  $("max-depth").value = p.max_depth ?? 2;
  $("rate-per-sec").value = p.rate_per_sec ?? 5;
  $("max-requests").value = p.max_requests ?? 500;
  const enabled = new Set(p.rules || []);
  document.querySelectorAll('#rules-checkboxes input[type="checkbox"]').forEach((cb) => {
    cb.checked = enabled.has(cb.value);
  });
}

async function loadMeta() {
  try {
    const res = await fetch("/api/meta");
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    state.meta = data;
    renderTargetChips(data.authorized_targets || []);

    const select = $("profile-select");
    select.innerHTML = '<option value="">-- 自定义配置 --</option>';
    (data.profiles || []).forEach((p) => {
      const opt = document.createElement("option");
      opt.value = p.name;
      opt.textContent = `${p.name} (${p.base_url})`;
      select.appendChild(opt);
    });

    const rulesBox = $("rules-checkboxes");
    rulesBox.innerHTML = "";
    (data.rules || []).forEach((r) => {
      const label = document.createElement("label");
      label.className = "rule-check";
      label.title = r.description || "";
      label.innerHTML = `<input type="checkbox" value="${esc(r.rule_id)}" ${
        r.enabled ? "checked" : ""
      }> <span>${esc(r.rule_id)} · ${esc(r.name)}</span>`;
      rulesBox.appendChild(label);
    });

    const reportsGroup = $("saved-reports-group");
    reportsGroup.innerHTML = '<span class="group-label">历史报告回放</span>';
    if (!data.reports || !data.reports.length) {
      const span = document.createElement("span");
      span.className = "muted-hint";
      span.textContent = "暂无已归档报告";
      reportsGroup.appendChild(span);
    } else {
      data.reports.forEach((rep) => {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "chip report-chip";
        btn.textContent = `${rep.name} (${rep.stats?.findings ?? 0})`;
        btn.addEventListener("click", () => loadSavedReport(rep.name, btn));
        reportsGroup.appendChild(btn);
      });
    }
  } catch (err) {
    setBanner("error", `初始化元数据失败：${err.message}`);
  }
}

async function loadSavedReport(name, clickedBtn) {
  setBanner("info", `正在加载历史报告 ${name}…`);
  try {
    const res = await fetch(`/api/reports/${encodeURIComponent(name)}`);
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    document.querySelectorAll(".report-chip").forEach((c) => c.classList.remove("active"));
    if (clickedBtn) clickedBtn.classList.add("active");
    if (data.report?.target) $("base-url").value = data.report.target;
    $("plan-panel").classList.add("hidden");
    renderResult(data.source, data.report, data.audit || []);
    setBanner("", "");
  } catch (err) {
    setBanner("error", `加载报告失败：${err.message}`);
  }
}

async function runDryPlan() {
  setBanner("info", "正在执行 Dry-Run 爬取与参数发现…");
  setBusy(true, "规划中…");
  try {
    const res = await fetch("/api/plan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(collectPayload()),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    $("plan-panel").classList.remove("hidden");
    $("empty-state").classList.add("hidden");
    const uploadPoints = data.upload_points || [];
    const jsonPoints = data.json_points || [];
    $("plan-summary").textContent = `目标 ${data.target} · 发现 ${data.pages.length} 个页面、${data.points.length} 个参数点、${jsonPoints.length} 个 JSON 点、${uploadPoints.length} 个上传点（消耗 ${data.requests} 次请求）`;
    const rowsHtml = [
      ...data.points.map(
        (pt) => `<tr>
          <td><code>${esc(pt.method)}</code></td>
          <td>${esc(pt.location)}</td>
          <td><code>${esc(pt.param)}</code></td>
          <td class="mono-cell">${esc(pt.url)}</td>
        </tr>`
      ),
      ...jsonPoints.map(
        (jp) => `<tr>
          <td><code>${esc(jp.method)}</code></td>
          <td>${esc(jp.location)}</td>
          <td><code>${esc(jp.param)}</code></td>
          <td class="mono-cell">${esc(jp.url)}</td>
        </tr>`
      ),
      ...uploadPoints.map(
        (up) => `<tr>
          <td><code>${esc(up.method)}</code></td>
          <td>file-upload</td>
          <td><code>${esc(up.field)}</code></td>
          <td class="mono-cell">${esc(up.url)}</td>
        </tr>`
      ),
    ].join("");
    const tbody = $("plan-tbody");
    tbody.innerHTML =
      rowsHtml ||
      '<tr><td colspan="4" class="muted-hint">未发现可测试参数点（仍可执行被动安全头检测）。</td></tr>';
    setBanner("", "");
  } catch (err) {
    setBanner("error", err.message);
  } finally {
    setBusy(false);
  }
}

async function runLiveScan(event) {
  event.preventDefault();
  const startedAt = Date.now();
  setBanner("info", "正在对授权目标执行安全检测（已耗时 0s）…");
  setBusy(true, "检测中 (0s)…");
  const timer = setInterval(() => {
    const sec = Math.floor((Date.now() - startedAt) / 1000);
    setBanner("info", `正在对授权目标执行安全检测（已耗时 ${sec}s）…`);
    $("btn-scan").textContent = `检测中 (${sec}s)…`;
  }, 500);
  document.querySelectorAll(".report-chip").forEach((c) => c.classList.remove("active"));
  try {
    const res = await fetch("/api/scan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(collectPayload()),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    $("plan-panel").classList.add("hidden");
    renderResult(data.source, data.report, data.audit || []);
    setBanner("", "");
  } catch (err) {
    setBanner("error", err.message);
  } finally {
    clearInterval(timer);
    setBusy(false);
  }
}

function renderResult(source, report, audit) {
  state.source = source;
  state.report = report;
  state.audit = audit;

  $("empty-state").classList.add("hidden");
  $("dashboard").classList.remove("hidden");

  const pill = $("mode-pill");
  pill.classList.remove("hidden", "live", "replay");
  if (source.startsWith("live:")) {
    pill.textContent = "实时检测";
    pill.classList.add("live");
  } else {
    pill.textContent = `历史回放 · ${source.replace(/^report:/, "")}`;
    pill.classList.add("replay");
  }

  const badge = $("run-status-badge");
  badge.textContent = report.status || "completed";
  badge.className = `status-badge ${report.status === "canceled" ? "canceled" : ""}`;
  $("run-target").textContent = report.target || "";
  $("run-time").textContent = `${report.started_at || ""} → ${report.finished_at || ""}`;

  const qSource = encodeURIComponent(source);
  $("export-json").href = `/api/export?source=${qSource}&fmt=json`;
  $("export-html").href = `/api/export?source=${qSource}&fmt=html`;
  $("export-md").href = `/api/export?source=${qSource}&fmt=md`;

  const stats = report.stats || {};
  $("kpi-pages").textContent = stats.pages ?? 0;
  $("kpi-params").textContent = stats.params ?? 0;
  $("kpi-uploads").textContent = stats.uploads ?? 0;
  $("kpi-requests").textContent = stats.requests ?? 0;
  $("kpi-findings").textContent = stats.findings ?? 0;
  $("kpi-nosignal").textContent = stats.no_signal ?? 0;

  const findings = report.findings || [];
  state.categoryFilter = "all";
  $("tab-findings-count").textContent = findings.length;
  $("tab-audit-count").textContent = audit.length;

  renderCoverageGrid(report);
  renderCharts(findings, report.rule_summary || []);
  renderFindingsList();
  renderAuditTable();
}

function _fallbackRuleSummary(report) {
  const stats = report.stats || {};
  const findings = report.findings || [];
  const byRule = {};
  findings.forEach((f) => {
    const rid = f.rule_id || "";
    if (!byRule[rid]) byRule[rid] = { suspected: 0, undetermined: 0 };
    if (f.verdict === "undetermined") byRule[rid].undetermined += 1;
    else byRule[rid].suspected += 1;
  });
  return (state.meta.rules || []).map((r) => {
    const rid = r.rule_id;
    const hit = byRule[rid] || { suspected: 0, undetermined: 0 };
    const tested =
      r.kind === "passive"
        ? stats.pages ?? 0
        : r.kind === "upload"
        ? stats.uploads ?? 0
        : stats.params ?? 0;
    let status = "skipped";
    let skip_reason = "";
    if (hit.suspected > 0) status = "detected";
    else if (hit.undetermined > 0) status = "inconclusive";
    else if (tested > 0) status = "clean";
    else skip_reason = r.kind === "upload" ? "未发现文件上传表单" : "未发现可测入口点";
    return {
      rule_id: rid,
      name: r.name,
      kind: r.kind,
      category: RULE_TO_CATEGORY[rid] || "other",
      tested,
      suspected: hit.suspected,
      undetermined: hit.undetermined,
      no_signal: 0,
      status,
      skip_reason,
    };
  });
}

function renderCoverageGrid(report) {
  const summary =
    Array.isArray(report.rule_summary) && report.rule_summary.length
      ? report.rule_summary
      : _fallbackRuleSummary(report);
  const byRule = {};
  summary.forEach((item) => {
    byRule[item.rule_id] = item;
  });

  $("clear-cat-filter").classList.toggle("hidden", state.categoryFilter === "all");

  $("coverage-grid").innerHTML = CATEGORY_CARDS.map((card) => {
    const items = card.rules.map((rid) => byRule[rid]).filter(Boolean);
    const suspected = items.reduce((acc, it) => acc + (it.suspected || 0), 0);
    const undetermined = items.reduce((acc, it) => acc + (it.undetermined || 0), 0);
    const tested = items.reduce((acc, it) => acc + (it.tested || 0), 0);
    const skipReason = items.find((it) => it.skip_reason)?.skip_reason || "未启用该类规则";

    let badgeClass = "skipped";
    let badgeText = "无匹配入口";
    let noteText = skipReason;
    if (suspected > 0) {
      badgeClass = "detected";
      badgeText = `检出 ${suspected} 项`;
      noteText = `已实测 ${tested} 点位`;
    } else if (undetermined > 0) {
      badgeClass = "inconclusive";
      badgeText = `无法判定 ${undetermined}`;
      noteText = `已实测 ${tested} 点位`;
    } else if (tested > 0) {
      badgeClass = "clean";
      badgeText = "已测安全";
      noteText = `已实测 ${tested} 点位，未发现风险`;
    }

    const activeClass = state.categoryFilter === card.key ? "active" : "";
    return `<button type="button" class="cov-card ${activeClass}" data-category="${esc(card.key)}">
      <div class="cov-top">
        <span class="cov-title">${esc(card.title)}</span>
        <span class="cov-badge ${badgeClass}">${esc(badgeText)}</span>
      </div>
      <div class="cov-rules">${esc(card.rules.join(" · "))}</div>
      <div class="cov-note">${esc(noteText)}</div>
    </button>`;
  }).join("");

  document.querySelectorAll("#coverage-grid .cov-card").forEach((btn) => {
    btn.addEventListener("click", () => {
      const cat = btn.dataset.category || "all";
      state.categoryFilter = state.categoryFilter === cat ? "all" : cat;
      renderCoverageGrid(state.report);
      renderFindingsList();
    });
  });
}

function renderCharts(findings, ruleSummary = []) {
  const counts = { high: 0, medium: 0, low: 0, informational: 0 };
  const ruleCounts = {};
  findings.forEach((f) => {
    const r = effectiveRisk(f);
    counts[r] += 1;
    const rid = f.rule_id || "OTHER";
    ruleCounts[rid] = (ruleCounts[rid] || 0) + 1;
  });

  const total = findings.length;
  const svg = $("risk-donut");
  const r = 64;
  const c = 2 * Math.PI * r;
  let offset = 0;
  const circles = [];
  if (total === 0) {
    circles.push(
      `<circle cx="90" cy="90" r="${r}" fill="none" stroke="var(--bg-muted)" stroke-width="20"></circle>`
    );
  } else {
    Object.entries(RISK_META).forEach(([key, meta]) => {
      const val = counts[key];
      if (!val) return;
      const dash = (val / total) * c;
      circles.push(
        `<circle cx="90" cy="90" r="${r}" fill="none" stroke="${meta.color}" stroke-width="20" stroke-dasharray="${dash.toFixed(
          2
        )} ${(c - dash).toFixed(2)}" stroke-dashoffset="${(-offset).toFixed(
          2
        )}" transform="rotate(-90 90 90)"></circle>`
      );
      offset += dash;
    });
  }
  circles.push(
    `<text x="90" y="86" text-anchor="middle" fill="var(--text)" font-size="24" font-weight="700">${total}</text>`,
    `<text x="90" y="106" text-anchor="middle" fill="var(--text-muted)" font-size="11">疑似发现</text>`
  );
  svg.innerHTML = circles.join("");

  $("risk-legend").innerHTML = Object.entries(RISK_META)
    .map(
      ([key, meta]) => `<div class="legend-row">
        <span class="legend-left"><span class="dot" style="background:${meta.color}"></span>${meta.label}</span>
        <strong>${counts[key]}</strong>
      </div>`
    )
    .join("");

  const barsEl = $("rule-bars");
  const summaryList =
    Array.isArray(ruleSummary) && ruleSummary.length
      ? ruleSummary
      : _fallbackRuleSummary(state.report || {});
  if (summaryList.length) {
    const maxVal = Math.max(1, ...summaryList.map((s) => s.suspected || 0));
    barsEl.innerHTML = summaryList
      .map((s) => {
        const hit = s.suspected || 0;
        if (hit > 0) {
          return `<div class="bar-item">
            <code>${esc(s.rule_id)}</code>
            <div class="bar-track"><div class="bar-fill" style="width:${(hit / maxVal) * 100}%"></div></div>
            <span class="bar-val">${hit} 项</span>
          </div>`;
        }
        if (s.status === "clean") {
          return `<div class="bar-item">
            <code>${esc(s.rule_id)}</code>
            <div class="bar-track"><div class="bar-fill clean" style="width:100%"></div></div>
            <span class="bar-val">已测安全</span>
          </div>`;
        }
        return `<div class="bar-item">
          <code>${esc(s.rule_id)}</code>
          <div class="bar-track"><div class="bar-fill skipped" style="width:100%"></div></div>
          <span class="bar-val">无入口</span>
        </div>`;
      })
      .join("");
    return;
  }

  const entries = Object.entries(ruleCounts).sort((a, b) => b[1] - a[1]);
  if (!entries.length) {
    barsEl.innerHTML = '<p class="muted-hint">本次未命中任何规则。</p>';
    return;
  }
  const maxVal = entries[0][1] || 1;
  barsEl.innerHTML = entries
    .map(
      ([rid, val]) => `<div class="bar-item">
        <code>${esc(rid)}</code>
        <div class="bar-track"><div class="bar-fill" style="width:${(val / maxVal) * 100}%"></div></div>
        <span class="bar-val">${val}</span>
      </div>`
    )
    .join("");
}

function renderFindingsList() {
  const listEl = $("findings-list");
  const findings = (state.report?.findings || []).filter((f) => {
    if (state.riskFilter !== "all" && effectiveRisk(f) !== state.riskFilter) return false;
    if (
      state.categoryFilter !== "all" &&
      RULE_TO_CATEGORY[f.rule_id] !== state.categoryFilter
    ) {
      return false;
    }
    if (!state.findingQuery) return true;
    const q = state.findingQuery.toLowerCase();
    return [f.id, f.rule_id, f.vuln_type, f.url, f.param, f.reason]
      .join(" ")
      .toLowerCase()
      .includes(q);
  });

  if (!findings.length) {
    listEl.innerHTML = '<p class="muted-hint">当前筛选条件下无匹配结果。</p>';
    return;
  }

  listEl.innerHTML = findings
    .map((f) => {
      const riskKey = effectiveRisk(f);
      const meta = RISK_META[riskKey] || RISK_META.informational;
      const riskLabel = f.verdict === "undetermined" ? "无法判定" : meta.label;
      const vulnLabel = VULN_TYPE_CN[f.vuln_type] || f.vuln_type || "";
      const techLabel = TECHNIQUE_CN[f.technique] || f.technique || "";
      const techBadge = techLabel ? `<span class="tech-tag">${esc(techLabel)}</span>` : "";
      const verdictLabel = VERDICT_CN[f.verdict] || f.verdict || "-";
      const evidenceText =
        typeof f.evidence === "string"
          ? f.evidence
          : JSON.stringify(f.evidence || {}, null, 2);
      const roundsHtml =
        Array.isArray(f.rounds) && f.rounds.length
          ? `<div><strong>探测轮次</strong><table class="data-table"><thead><tr><th>类型</th><th>状态</th><th>长度</th><th>URL</th></tr></thead><tbody>${f.rounds
              .map(
                (rd) =>
                  `<tr><td>${esc(rd.kind)}</td><td>${esc(rd.status)}</td><td>${esc(
                    rd.length
                  )}</td><td class="mono-cell">${esc(rd.url)}</td></tr>`
              )
              .join("")}</tbody></table></div>`
          : "";

      return `<details class="finding-card">
        <summary>
          <div class="finding-title">
            <span class="risk-tag risk-${esc(riskKey)}">${esc(riskLabel)}</span>
            <code>${esc(f.id || "")}</code>
            <span>${esc(f.rule_id || "")}</span>
            <span>${esc(vulnLabel)}</span>
            ${techBadge}
          </div>
          <span class="finding-url">${esc(f.method || "")} ${esc(f.url || "(站点级)")}</span>
        </summary>
        <div class="finding-body">
          <div class="kv-grid">
            <div><strong>参数：</strong><code>${esc(f.param || "-")}</code> (${esc(f.location || "-")})</div>
            <div><strong>置信度 / 判定：</strong>${esc(f.confidence || "-")} / <code>${esc(verdictLabel)}</code></div>
            <div><strong>Payload：</strong><code>${esc(f.payload || "(无)")}</code></div>
          </div>
          <div><strong>判定原因：</strong>${esc(f.reason || "")}</div>
          <div><strong>证据摘要：</strong><pre class="evidence-box">${esc(evidenceText)}</pre></div>
          ${roundsHtml}
          <div class="remediation-box"><strong>修复建议：</strong>${esc(f.remediation || "")}</div>
        </div>
      </details>`;
    })
    .join("");
}

function renderAuditTable() {
  const tbody = $("audit-tbody");
  const q = state.auditQuery.toLowerCase();
  const rows = (state.audit || []).filter((item) => {
    if (!q) return true;
    return [item.method, item.status_code, item.rule_id, item.verdict, item.url]
      .join(" ")
      .toLowerCase()
      .includes(q);
  });

  if (!rows.length) {
    tbody.innerHTML = '<tr><td colspan="7" class="muted-hint">暂无审计日志记录。</td></tr>';
    return;
  }

  tbody.innerHTML = rows
    .slice(0, 300)
    .map(
      (r) => `<tr>
        <td>${esc(r.timestamp || "")}</td>
        <td><code>${esc(r.method || "")}</code></td>
        <td>${esc(r.status_code ?? "")}</td>
        <td><code>${esc(r.rule_id || "")}</code></td>
        <td>${esc(r.elapsed_ms ?? "")}</td>
        <td>${esc(r.verdict || "-")}</td>
        <td class="mono-cell">${esc(r.url || "")}</td>
      </tr>`
    )
    .join("");
}

function bindEvents() {
  $("scan-form").addEventListener("submit", runLiveScan);
  $("btn-plan").addEventListener("click", runDryPlan);
  $("close-plan").addEventListener("click", () => $("plan-panel").classList.add("hidden"));
  $("profile-select").addEventListener("change", (e) => applyProfilePreset(e.target.value));

  $("clear-cat-filter").addEventListener("click", () => {
    state.categoryFilter = "all";
    renderCoverageGrid(state.report);
    renderFindingsList();
  });

  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const tab = btn.dataset.tab;
      state.activeTab = tab;
      document.querySelectorAll(".tab-btn").forEach((b) => b.classList.toggle("active", b === btn));
      $("tab-findings").classList.toggle("hidden", tab !== "findings");
      $("tab-audit").classList.toggle("hidden", tab !== "audit");
      $("findings-filters").classList.toggle("hidden", tab !== "findings");
      $("audit-filters").classList.toggle("hidden", tab !== "audit");
    });
  });

  document.querySelectorAll("#risk-filter-pills .pill").forEach((pill) => {
    pill.addEventListener("click", () => {
      state.riskFilter = pill.dataset.risk || "all";
      document.querySelectorAll("#risk-filter-pills .pill").forEach((p) => p.classList.toggle("active", p === pill));
      renderFindingsList();
    });
  });

  $("finding-search").addEventListener("input", (e) => {
    state.findingQuery = e.target.value;
    renderFindingsList();
  });

  $("audit-search").addEventListener("input", (e) => {
    state.auditQuery = e.target.value;
    renderAuditTable();
  });

  $("rules-select-all").addEventListener("click", () => {
    document.querySelectorAll('#rules-checkboxes input[type="checkbox"]').forEach((cb) => {
      cb.checked = true;
    });
  });

  $("rules-select-passive").addEventListener("click", () => {
    const passiveIds = new Set(
      (state.meta.rules || []).filter((r) => r.kind === "passive").map((r) => r.rule_id)
    );
    document.querySelectorAll('#rules-checkboxes input[type="checkbox"]').forEach((cb) => {
      cb.checked = passiveIds.has(cb.value);
    });
  });
}

initTheme();
bindEvents();
loadMeta();
