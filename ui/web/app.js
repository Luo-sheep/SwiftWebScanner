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

const state = {
  meta: { rules: [], profiles: [], reports: [] },
  source: "",
  report: null,
  audit: [],
  riskFilter: "all",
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

function collectPayload() {
  return {
    base_url: $("base-url").value.trim(),
    max_depth: Number($("max-depth").value || 2),
    rate_per_sec: Number($("rate-per-sec").value || 5),
    max_requests: Number($("max-requests").value || 500),
    cookies: $("cookies-input").value.trim(),
    rules: selectedRules(),
  };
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
    $("plan-summary").textContent = `目标 ${data.target} · 发现 ${data.pages.length} 个页面、${data.points.length} 个参数点、${uploadPoints.length} 个上传点（消耗 ${data.requests} 次请求）`;
    const rowsHtml = [
      ...data.points.map(
        (pt) => `<tr>
          <td><code>${esc(pt.method)}</code></td>
          <td>${esc(pt.location)}</td>
          <td><code>${esc(pt.param)}</code></td>
          <td class="mono-cell">${esc(pt.url)}</td>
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
  setBanner("info", "正在对本机授权目标执行安全检测，请稍候…");
  setBusy(true, "检测中…");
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
  $("tab-findings-count").textContent = findings.length;
  $("tab-audit-count").textContent = audit.length;

  renderCharts(findings);
  renderFindingsList();
  renderAuditTable();
}

function renderCharts(findings) {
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
        <strong>${val}</strong>
      </div>`
    )
    .join("");
}

function renderFindingsList() {
  const listEl = $("findings-list");
  const findings = (state.report?.findings || []).filter((f) => {
    if (state.riskFilter !== "all" && effectiveRisk(f) !== state.riskFilter) return false;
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

  document.querySelectorAll(".target-chip").forEach((chip) => {
    chip.addEventListener("click", () => {
      $("base-url").value = chip.dataset.url || "";
    });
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
