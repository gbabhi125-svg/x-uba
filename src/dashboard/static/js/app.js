/* X-UBA Identity Risk Intelligence dashboard - MCA Major Project.
 * Every number comes from the Flask JSON API (src/dashboard/app.py). */
"use strict";

const RISK_ORDER = ["LOW", "MEDIUM", "HIGH", "CRITICAL"];
const RISK_COLORS = { CRITICAL: "#f43f5e", HIGH: "#f59e0b", MEDIUM: "#3b82f6", LOW: "#10d97a" };
const SENS_COLORS = { critical: "#f43f5e", high: "#f59e0b", medium: "#3b82f6", low: "#10d97a" };
const GRAPH_ACTIONS = ["DOWNGRADE_PRIVILEGE", "REDUCE_SYSTEM_FOOTPRINT"];

/* ── helpers ── */
const $ = (id) => document.getElementById(id);
const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) =>
  ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const fmt = (v, d = 1) => {
  if (v === null || v === undefined || Number.isNaN(+v)) return "—";
  const s = (+v).toFixed(d);
  return /^-0(\.0+)?$/.test(s) ? s.slice(1) : s;   // never show "-0.0"
};
const int = (v) => (v === null || v === undefined) ? "—" : Math.round(+v).toLocaleString();
const pct = (v, d = 1) => (v === null || v === undefined) ? "—" : (+v * 100).toFixed(d) + "%";
const badge = (v) => v ? `<span class="badge ${esc(v)}">${esc(String(v).replace(/_/g, " "))}</span>` : "—";
const spinner = (msg = "Loading...") => `<div class="loading"><div class="spinner"></div>${esc(msg)}</div>`;
const nice = (s) => String(s).replace(/_/g, " ");

async function api(url, opts) {
  const res = await fetch(url, opts);
  let data = null;
  try { data = await res.json(); } catch (e) { /* non-JSON */ }
  if (!res.ok) throw new Error((data && data.error) || `Request failed (${res.status})`);
  return data;
}
const post = (url, body) => api(url, { method: "POST", headers: { "Content-Type": "application/json" },
  body: JSON.stringify(body || {}) });

function fail(el, err) { el.innerHTML = `<div class="loading error">${esc(err.message || err)}</div>`; }

function barRows(entries, { color = "linear-gradient(90deg,#6366f1,#a855f7)", digits = 0, max = null, label = nice } = {}) {
  if (!entries.length) return `<div class="empty">None</div>`;
  const m = max ?? Math.max(...entries.map(([, v]) => Math.abs(v)), 1e-9);
  return entries.map(([k, v]) => `<div class="bar-row"><div class="bar-label" title="${esc(k)}">${esc(label(k))}</div>
    <div class="bar-track"><div class="bar-fill" style="width:${Math.min(100, Math.abs(v) / m * 100)}%;background:${
      typeof color === "function" ? color(k, v) : color}"></div></div>
    <div class="bar-value">${digits ? fmt(v, digits) : int(v)}</div></div>`).join("");
}

/* ── charts ── */
const charts = {};
if (window.Chart) {
  Chart.defaults.font.family = "-apple-system, 'Segoe UI', system-ui, sans-serif";
  Chart.defaults.color = "#8a93a6";
  Chart.defaults.maintainAspectRatio = false;
  Chart.defaults.plugins.legend.labels.usePointStyle = true;
  Chart.defaults.plugins.legend.labels.boxWidth = 8;
}
const GRID = { color: "rgba(255,255,255,.05)" };
function chart(id, config) {
  const el = $(id);
  if (!el) return;
  if (!window.Chart) {
    el.parentElement.innerHTML = `<div class="loading error">Chart library missing: src/dashboard/static/js/chart.umd.min.js</div>`;
    return;
  }
  if (charts[id]) charts[id].destroy();
  charts[id] = new Chart(el, config);
}
const axes = (extra = {}) => ({ x: { grid: GRID, ...(extra.x || {}) }, y: { grid: GRID, ...(extra.y || {}) } });

/* ── tabs ── */
const loaded = {};
function positionIndicator(tab) {
  const ind = $("tab-indicator");
  ind.style.left = tab.offsetLeft + "px";
  ind.style.width = tab.offsetWidth + "px";
}
function showPage(page) {
  document.querySelectorAll(".tab").forEach((t) => t.classList.toggle("active", t.dataset.page === page));
  document.querySelectorAll(".page").forEach((p) => p.classList.toggle("active", p.id === "page-" + page));
  positionIndicator(document.querySelector(`.tab[data-page="${page}"]`));
  if (!loaded[page] && LOADERS[page]) { loaded[page] = true; LOADERS[page](); }
  try { history.replaceState(null, "", "#" + page); } catch (e) { /* file:// etc. */ }
}
document.querySelectorAll(".tab").forEach((t) => t.addEventListener("click", () => showPage(t.dataset.page)));
document.querySelectorAll("[data-page]:not(.tab)").forEach((t) => t.addEventListener("click", () => showPage(t.dataset.page)));
window.addEventListener("resize", () => positionIndicator(document.querySelector(".tab.active")));

function animateCount(el, target, decimals = 0, suffix = "") {
  const t0 = performance.now(), dur = 700;
  const step = (t) => {
    const p = Math.min((t - t0) / dur, 1), e = 1 - Math.pow(1 - p, 3);
    el.textContent = (decimals ? (target * e).toFixed(decimals) : Math.round(target * e).toLocaleString()) + suffix;
    if (p < 1) requestAnimationFrame(step);
  };
  requestAnimationFrame(step);
}
function kpi(cls, label, value, sub, decimals = 0, suffix = "") {
  return { html: `<div class="card kpi ${cls}"><div class="label">${esc(label)}</div>
    <div class="value" data-v="${+value || 0}" data-d="${decimals}" data-s="${esc(suffix)}">0</div><div class="delta">${sub}</div></div>` };
}
function renderKpis(el, items) {
  el.innerHTML = items.map((k) => k.html).join("");
  el.querySelectorAll(".value[data-v]").forEach((v) => animateCount(v, +v.dataset.v, +v.dataset.d, v.dataset.s));
}

/* ═════════════ LIVE TICKER ═════════════ */
async function loadTicker() {
  try {
    const s = await api("/api/summary");
    $("ticker-text").innerHTML = `<b>${s.total_identities.toLocaleString()}</b> identities scanned &middot;
      <b style="color:#fda4af">${int(s.risk_distribution.CRITICAL)}</b> critical &middot;
      <b style="color:#d8b4fe">${int(s.quiet_risk_count)}</b> quiet-risk &middot;
      detection time <s style="color:#8a93a6">3&ndash;6 weeks</s> &rarr; <b style="color:#6ee7b7">&lt; 1 min</b>`;
  } catch (e) { /* ticker is decorative; ignore failures */ }
}

/* ═════════════ OVERVIEW ═════════════ */
async function loadOverview() {
  try {
    const s = await api("/api/summary");
    const n = s.total_identities;
    $("live-text").textContent = `${n.toLocaleString()} identities · models loaded`;

    // hero (avg risk index across identities: fused score has no per-identity avg
    // exposed in /api/summary, so we approximate the ring from the risk-level mix)
    const mix = { CRITICAL: 85, HIGH: 55, MEDIUM: 30, LOW: 10 };
    const heroAvg = RISK_ORDER.reduce((sum, k) => sum + (s.risk_distribution[k] || 0) * mix[k], 0) / n;
    animateCount($("hero-score"), heroAvg, 0);
    $("hero-arc").style.strokeDashoffset = 415 - (415 * Math.min(100, heroAvg) / 100);
    if (s.top_targets[0]) {
      $("hero-remediate-top").onclick = () => openIdentity(s.top_targets[0].identity_id);
    }

    renderKpis($("kpi-row"), [
      kpi("blue", "Identities monitored", n, "480k telemetry events"),
      kpi("red", "Predicted critical", s.risk_distribution.CRITICAL, `${pct(s.risk_distribution.CRITICAL / n)} of the estate`),
      kpi("purple", "Quiet risk", s.quiet_risk_count, "behaviourally quiet, structurally exposed"),
      kpi("orange", "SoD violators", s.sod_violation_identities, `${pct(s.sod_violation_identities / n)} of identities · ${int(s.mfa_gap_count)} without MFA`),
      kpi("green", "Avg compliance", s.avg_compliance, `${int(s.compliance_gap_identities)} identities with a gap`, 1),
      kpi("blue", "Early warnings", s.early_warnings, `avg blast radius ${fmt(s.avg_blast_radius)}/100`),
    ]);
    const labels = RISK_ORDER.filter((k) => k in s.risk_distribution);
    chart("chart-risk-dist", { type: "doughnut",
      data: { labels, datasets: [{ data: labels.map((k) => s.risk_distribution[k]),
        backgroundColor: labels.map((k) => RISK_COLORS[k]), borderColor: "#10141d", borderWidth: 3 }] },
      options: { cutout: "66%", plugins: { legend: { position: "bottom" } } } });
    const tl = Object.keys(s.threat_distribution);
    chart("chart-threat-dist", { type: "bar",
      data: { labels: tl.map(nice), datasets: [{ data: tl.map((k) => s.threat_distribution[k]),
        backgroundColor: "#6366f1", borderRadius: 6 }] },
      options: { indexAxis: "y", plugins: { legend: { display: false } }, scales: axes({ y: { grid: { display: false } } }) } });
    $("cluster-list").innerHTML = s.clusters.map((c) => `
      <div style="margin-bottom:12px"><div style="display:flex;justify-content:space-between;gap:8px;font-size:12.5px">
        <span>${esc(c.cluster_name)}</span><span class="mono">${int(c.n_identities)}</span></div>
      <div class="bar-track" style="margin-top:5px"><div class="bar-fill" style="width:${c.pct_true_anomaly}%;
        background:linear-gradient(90deg,#f59e0b,#f43f5e)"></div></div>
      <div class="note" style="margin-top:3px">${fmt(c.pct_true_anomaly)}% true anomalies · ${fmt(c.pct_admin)}% admin ·
        ${fmt(c.pct_mfa_enabled)}% MFA</div></div>`).join("");
    $("top-targets").innerHTML = s.top_targets.map((r) => `
      <tr class="click" data-id="${esc(r.identity_id)}"><td>${r.attack_rank}</td><td class="mono">${esc(r.identity_id)}</td>
      <td>${esc(r.name)}</td><td>${esc(r.department)}</td><td>${esc(r.privilege_level)}</td>
      <td class="n">${fmt(r.xgb_risk_index)}</td><td>${badge(r.xgb_risk_level_pred)}</td>
      <td class="n">${fmt(r.blast_radius_score)}</td><td class="n">${fmt(r.attack_likelihood, 3)}</td>
      <td class="n">${fmt(r.expected_attack_risk, 2)}</td></tr>`).join("");
  } catch (e) { fail($("kpi-row"), e); }
}

/* ═════════════ EXPLORER ═════════════ */
let page = 1, pages = 1;
async function loadDepartments() {
  const depts = await api("/api/departments");
  const sel = $("f-department");
  depts.forEach((d) => sel.insertAdjacentHTML("beforeend", `<option value="${esc(d)}">${esc(d)}</option>`));
}
async function loadIdentities(p = 1) {
  page = p;
  const tb = $("explorer-tbody");
  tb.innerHTML = `<tr><td colspan="13">${spinner()}</td></tr>`;
  const params = new URLSearchParams({ search: $("f-search").value, department: $("f-department").value,
    risk_level: $("f-risk").value, quadrant: $("f-quadrant").value, sort: $("f-sort").value, page, page_size: 50 });
  try {
    const d = await api("/api/identities?" + params);
    pages = d.pages;
    $("explorer-count").textContent = `${d.total.toLocaleString()} matching`;
    $("page-indicator").textContent = `Page ${d.page} of ${d.pages}`;
    $("prev-page").disabled = d.page <= 1;
    $("next-page").disabled = d.page >= d.pages;
    tb.innerHTML = d.results.length ? d.results.map((r) => `
      <tr class="click" data-id="${esc(r.identity_id)}"><td class="mono">${esc(r.identity_id)}</td><td>${esc(r.name)}</td>
      <td>${esc(r.department)}</td><td>${esc(r.privilege_level)}</td><td>${r.mfa_enabled ? "yes" : "<b style='color:#fda4af'>NO</b>"}</td>
      <td class="n">${fmt(r.xgb_risk_index)}</td><td>${badge(r.xgb_risk_level_pred)}</td><td>${esc(nice(r.xgb_threat_pred))}</td>
      <td class="n">${fmt(r.fused_risk_score)}</td><td class="n">${fmt(r.blast_radius_score)}</td><td>${badge(r.quadrant)}</td>
      <td class="n">${r.sod_violation_count}</td><td class="n">${fmt(r.compliance_score, 0)}</td></tr>`).join("")
      : `<tr><td colspan="13" class="empty">No identities match these filters.</td></tr>`;
  } catch (e) { tb.innerHTML = `<tr><td colspan="13" class="empty error">${esc(e.message)}</td></tr>`; }
}
$("explorer-form").addEventListener("submit", (e) => { e.preventDefault(); loadIdentities(1); });
$("prev-page").addEventListener("click", () => page > 1 && loadIdentities(page - 1));
$("next-page").addEventListener("click", () => page < pages && loadIdentities(page + 1));

/* ═════════════ IDENTITY DEEP-DIVE ═════════════ */
let current = null;
document.addEventListener("click", (e) => {
  const row = e.target.closest("tr.click[data-id]");
  if (row) openIdentity(row.dataset.id);
});
$("modal-close").addEventListener("click", closeModal);
$("modal").addEventListener("click", (e) => { if (e.target.id === "modal") closeModal(); });
document.addEventListener("keydown", (e) => { if (e.key === "Escape") closeModal(); });
function closeModal() { $("modal").classList.remove("show"); }

function probBars(probs) {
  return RISK_ORDER.filter((k) => k in probs).map((k) => `<div class="bar-row"><div class="bar-label">${k}</div>
    <div class="bar-track"><div class="bar-fill" style="width:${probs[k] * 100}%;background:${RISK_COLORS[k]}"></div></div>
    <div class="bar-value">${pct(probs[k], 0)}</div></div>`).join("");
}
function flashTile(id) {
  const el = $(id);
  if (!el) return;
  const card = el.closest(".tile");
  if (!card) return;
  card.classList.remove("updated");
  void card.offsetWidth; // restart animation
  card.classList.add("updated");
}

async function openIdentity(id) {
  $("modal").classList.add("show");
  $("modal-title").textContent = id;
  $("modal-sub").textContent = "";
  $("modal-body").innerHTML = spinner("Loading identity, computing live SHAP...");
  let d;
  try { d = await api("/api/identity/" + encodeURIComponent(id)); }
  catch (e) { return fail($("modal-body"), e); }
  current = d;
  $("modal-title").innerHTML = `${esc(d.name)} <span class="mono" style="color:#8a93a6">${esc(d.identity_id)}</span> ${badge(d.xgb_risk_level_pred)} ${badge(d.quadrant)}`;
  $("modal-sub").textContent = `${d.department} · ${d.job_title} · ${d.privilege_level} · MFA ${d.mfa_enabled ? "on" : "OFF"} · inactive ${d.inactive_days} days` +
    (d.is_contractor ? (d.is_contractor_expired ? " · contractor (EXPIRED)" : " · contractor") : "") + (d.is_service ? " · service account" : "");
  const smax = Math.max(...d.shap_live.map((f) => Math.abs(f.shap)), 1e-9);
  const month = d.monthly_signal;
  const belowFifty = d.xgb_risk_index < 50;
  $("modal-body").innerHTML = `
  <div class="grid grid-6" style="margin-bottom:14px">
    <div class="panel-mini tile"><div class="panel-mini-title">Risk (cross-validated)</div><div class="v" id="tile-risk-v">${fmt(d.xgb_risk_index)}</div><div class="s" id="tile-risk-s">0-100 risk index</div></div>
    <div class="panel-mini tile"><div class="panel-mini-title">Fused score</div><div class="v" id="tile-fused-v">${fmt(d.fused_risk_score)}</div><div class="s" id="tile-fused-s">4-signal fusion (pre-remediation)</div></div>
    <div class="panel-mini tile"><div class="panel-mini-title">Blast radius</div><div class="v" id="tile-blast-v">${belowFifty ? "&mdash;" : fmt(d.blast_radius_score)}</div>
      <div class="s" id="tile-blast-s">${belowFifty ? "not computed below risk 50" : `${d.reachable_resources} resources · ${d.reachable_critical} critical`}</div></div>
    <div class="panel-mini tile"><div class="panel-mini-title">Attack rank</div><div class="v" id="tile-attack-v">#${int(d.attack_rank)}</div><div class="s" id="tile-attack-s">expected risk ${fmt(d.expected_attack_risk, 2)} (pre-remediation)</div></div>
    <div class="panel-mini tile"><div class="panel-mini-title">Compliance</div><div class="v" id="tile-compliance-v">${fmt(d.compliance_score, 0)}</div><div class="s" id="tile-compliance-s">${d.gap_count} control gap(s)</div></div>
    <div class="panel-mini tile"><div class="panel-mini-title">SoD violations</div><div class="v" id="tile-sod-v">${d.sod_violation_count}</div><div class="s" id="tile-sod-s">severity ${d.sod_severity_score} (pre-remediation)</div></div>
  </div>
  <div class="grid grid-2">
    <div class="panel-mini"><div class="panel-mini-title"><span>WHY — live SHAP (deployed model, class ${esc(d.live.predicted_class)})</span></div>
      ${d.shap_live.map((f) => `<div class="bar-row"><div class="bar-label" title="${esc(f.feature)}">${esc(f.feature)} = ${esc(f.value)}</div>
        <div class="bar-track"><div class="bar-fill" style="width:${Math.abs(f.shap) / smax * 100}%;background:${f.shap > 0 ? "#f43f5e" : "#10d97a"}"></div></div>
        <div class="bar-value" style="color:${f.shap > 0 ? "#fda4af" : "#6ee7b7"}">${f.shap > 0 ? "+" : ""}${fmt(f.shap, 3)}</div></div>`).join("")}
      <div class="note">Red pushes towards <b>${esc(d.live.predicted_class)}</b>, green away from it. Predicted threat: <b>${esc(nice(d.xgb_threat_pred))}</b>.</div>
    </div>
    <div class="panel-mini"><div class="panel-mini-title"><span>Class probabilities (deployed model)</span></div>${probBars(d.live.probabilities)}
      <div class="panel-mini-title" style="margin-top:16px"><span>WHO / WHEN</span></div>
      <div class="chips" style="margin-top:0"><span class="chip">Cluster: <b>${esc(d.cluster_name)}</b></span>
        <span class="chip">Trajectory: <b>${esc(d.trajectory)}</b></span>${d.early_warning ? `<span class="chip" style="color:#fda4af">EARLY WARNING</span>` : ""}</div>
      <div class="chart-box" style="height:110px;margin-top:10px"><canvas id="chart-monthly"></canvas></div></div>
  </div>
  <div class="panel-mini mt" style="text-align:center">
    <button class="go" id="to-graph" style="font-size:15px;padding:14px 28px">&#9881; Open in Privilege Graph &rarr;</button>
    <div class="note" style="margin-top:8px">See exactly what this identity can reach, and watch the graph shrink live when remediated.</div>
  </div>
  <div class="grid grid-2 mt">
    <div class="panel-mini"><div class="panel-mini-title"><span>Separation-of-duties violations</span></div>
      ${d.sod_violations.length ? d.sod_violations.map((v) => `<div style="margin-bottom:10px;font-size:12.5px">${badge(v.severity === "CRITICAL" ? "CRITICAL" : "HIGH")}
        <b style="margin-left:4px">${esc(nice(v.rule))}</b><div class="note" style="margin-top:3px">${esc(v.evidence)}</div></div>`).join("")
        : `<div class="note">No violations.</div>`}</div>
    <div class="panel-mini"><div class="panel-mini-title"><span>NIST / GDPR controls</span><span>score ${fmt(d.compliance_score, 0)}/100</span></div>
      ${d.controls.map((c) => `<div class="ctrl"><span class="dot" style="background:${c.failed ? "#f43f5e" : "#10d97a"}"></span>${esc(nice(c.control))}
        <span style="margin-left:auto;color:${c.failed ? "#fda4af" : "#6ee7b7"}">${c.failed ? "GAP" : "OK"}</span></div>`).join("")}</div>
  </div>
  <div class="panel-mini mt"><div class="panel-mini-title"><span>ACTION — remediation (live model)</span></div>
    ${belowFifty
      ? `<div class="note">Risk index is <b>${fmt(d.xgb_risk_index)}</b>, below the 50-point remediation threshold — no remediation is needed for this identity right now.</div>`
      : `${d.counterfactual.length ? `<table><thead><tr><th>Action</th><th class="n">Risk change</th><th></th></tr></thead><tbody>
          ${d.counterfactual.map((c) => `<tr><td title="${esc(c.description)}">${esc(nice(c.action))}<div class="note" style="margin:0">${esc(c.description)}</div></td>
            <td class="n" style="color:${c.delta < 0 ? "#6ee7b7" : "#8a93a6"}">${c.delta > 0 ? "+" : ""}${fmt(c.delta)}</td>
            <td><button class="ghost" data-act="${esc(c.action)}" style="padding:5px 10px">Apply</button></td></tr>`).join("")}</tbody></table>`
          : `<div class="note">No precomputed plan, but Auto-Remediate-All still evaluates every action live.</div>`}
        <button class="go" id="remediate-all" style="width:100%;margin-top:12px">&#9889; Auto-Remediate All (best-first)</button>
        <div id="rem-result"></div>`}
  </div>
  <div class="note mt">Ground truth (synthetic, used only for validation): ${esc(d.true_risk_level)} · ${esc(nice(d.true_threat_type))} ·
    anomaly ${d.true_is_anomaly ? "yes" : "no"} · ${esc(d.split)} set · JSON: <a href="/api/identity/${esc(d.identity_id)}" target="_blank">/api/identity/${esc(d.identity_id)}</a></div>`;

  if (window.Chart) chart("chart-monthly", { type: "line",
    data: { labels: month.map((_, i) => "W" + (i + 1)), datasets: [{ data: month, borderColor: "#818cf8", backgroundColor: "rgba(99,102,241,.15)",
      fill: true, tension: .35, pointRadius: 2 }] },
    options: { plugins: { legend: { display: false } }, scales: axes({ x: { ticks: { font: { size: 9 } } }, y: { ticks: { font: { size: 9 } } } }) } });

  if (!belowFifty) {
    const raBtn = $("remediate-all");
    if (raBtn) raBtn.addEventListener("click", () => remediateAll());
    document.querySelectorAll("#modal-body button[data-act]").forEach((b) => b.addEventListener("click", () => applyOne(b.dataset.act)));
  }
  $("to-graph").addEventListener("click", (e) => { e.preventDefault(); closeModal(); showPage("graph"); $("graph-id").value = d.identity_id; loadEgo(d.identity_id); });
}

async function applyOne(action) {
  const out = $("rem-result");
  const btn = $("remediate-all");
  if (btn) btn.disabled = true;
  out.innerHTML = spinner("Applying action and re-scoring...");
  try {
    const r = await post("/api/remediate/" + encodeURIComponent(current.identity_id), { action });
    renderRemResult(out, [r.action_applied], { [r.action_applied]: r.description }, r.before, r.after);
  } catch (e) { fail(out, e); }
  finally { if (btn) btn.disabled = false; }
}

async function remediateAll() {
  const out = $("rem-result");
  const btn = $("remediate-all");
  btn.disabled = true;
  const origLabel = btn.textContent;
  btn.textContent = "⏳ Applying & re-scoring…";
  out.innerHTML = spinner("Running best-first greedy remediation...");
  try {
    const r = await post("/api/remediate-all/" + encodeURIComponent(current.identity_id), {});
    renderRemResult(out, r.actions_applied, r.descriptions, r.before, r.after, r);
    btn.textContent = "✅ Remediation complete";
    const existingNote = document.getElementById("rem-graph-note");
    if (existingNote) existingNote.remove();
    if (r.actions_applied.some((a) => GRAPH_ACTIONS.includes(a))) {
      btn.insertAdjacentHTML("afterend", `<div class="note" id="rem-graph-note" style="margin-top:8px">Want to watch the privilege graph
        shrink? <a href="#" id="rem-to-graph">Open the ego-network and remediate there &rarr;</a></div>`);
      const link = document.getElementById("rem-to-graph");
      if (link) link.addEventListener("click", (e) => {
        e.preventDefault(); closeModal(); showPage("graph"); $("graph-id").value = current.identity_id; loadEgo(current.identity_id);
      });
    }
  } catch (e) { fail(out, e); btn.textContent = origLabel; btn.disabled = false; }
}

function renderRemResult(out, actions, descriptions, before, after, full) {
  const d = after.risk_index - before.risk_index;
  out.innerHTML = `<div class="ba">
    <div class="col"><div class="t">Before</div><div class="big" style="color:${RISK_COLORS[before.predicted_class]}">${fmt(before.risk_index, 0)}</div>${badge(before.predicted_class)}</div>
    <div class="arrow">&rarr;</div>
    <div class="col"><div class="t">After</div><div class="big" style="color:${RISK_COLORS[after.predicted_class]}">${fmt(after.risk_index, 0)}</div>${badge(after.predicted_class)}</div>
    <div class="col"><div class="t">Risk change</div><div class="big" style="color:${d < 0 ? "#6ee7b7" : "#8a93a6"}">${d > 0 ? "+" : ""}${fmt(d, 1)}</div></div>
    <div class="col"><div class="t">Attack risk</div><div class="big" style="font-size:18px">${fmt(before.attack.expected_attack_risk, 2)} &rarr; ${fmt(after.attack.expected_attack_risk, 2)}</div>
      <div class="note" style="margin:0">blast ${fmt(before.attack.blast_radius_score, 0)} &rarr; ${fmt(after.attack.blast_radius_score, 0)}</div></div>
  </div>
  <div class="note">Applied ${actions.map((a) => `<b>${esc(nice(a))}</b>`).join(", ")} — same transforms as the counterfactual engine,
    re-scored live; blast radius re-computed on the privilege graph where an action changes reach.
    ${actions.map((a) => esc(descriptions[a])).join(" · ")}</div>`;
  out.querySelectorAll(".ba .col .big").forEach((el) => el.classList.add("pop-in"));

  const setTile = (vId, sId, v, s) => { const ve = $(vId); if (!ve) return; ve.textContent = v; if (sId && s !== undefined) $(sId).textContent = s; flashTile(vId); };
  setTile("tile-risk-v", null, fmt(after.risk_index));
  if (full) {
    setTile("tile-compliance-v", "tile-compliance-s", fmt(full.after_compliance_score, 0), `${full.after_gap_count} control gap(s)`);
  }
  const blastEl = $("tile-blast-v");
  if (blastEl && blastEl.textContent !== "—") {
    setTile("tile-blast-v", "tile-blast-s", fmt(after.attack.blast_radius_score),
      `${int(after.attack.reachable_critical)} critical reachable (post-remediation)`);
  }
}

/* ═════════════ PRIVILEGE GRAPH ═════════════ */
function forceGraph(el, nodes, edges, { color, radius, width: wfn, opacity: ofn, label = (d) => d.label,
                                        height = 500, dist = 70, charge = -160, ring = null, highlight = true }) {
  el.innerHTML = "";
  if (!window.d3) { el.innerHTML = `<div class="loading error">D3 missing: src/dashboard/static/js/d3.min.js</div>`; return null; }
  const width = el.clientWidth || 700;
  const svg = d3.select(el).append("svg").attr("width", width).attr("height", height);
  const g = svg.append("g");
  svg.call(d3.zoom().scaleExtent([0.3, 4]).on("zoom", (e) => g.attr("transform", e.transform)));
  const sim = d3.forceSimulation(nodes)
    .force("link", d3.forceLink(edges).id((d) => d.id).distance(dist).strength(ring ? 0.02 : 0.25))
    .force("charge", d3.forceManyBody().strength(charge))
    .force("center", d3.forceCenter(width / 2, height / 2))
    .force("collide", d3.forceCollide((d) => radius(d) + 6));
  if (ring) {  // two concentric rings: ring(d) returns the target radius for a node
    const R = Math.min(width, height) / 2 - 40;
    sim.force("radial", d3.forceRadial((d) => ring(d) * R, width / 2, height / 2).strength(1));
  }
  const baseOpacity = (d) => ofn ? ofn(d) : 0.75;
  const link = g.append("g").selectAll("line").data(edges).join("line")
    .attr("stroke", (d) => d.kind === "admin" ? "#a855f7" : "#2d374a").attr("stroke-opacity", baseOpacity)
    .attr("stroke-width", wfn || 1.2).attr("stroke-dasharray", (d) => d.kind === "admin" ? "4 3" : null);
  const node = g.append("g").selectAll("circle").data(nodes).join("circle")
    .attr("r", radius).attr("fill", color).attr("stroke", "#080a10").attr("stroke-width", 2).style("cursor", "grab")
    .call(d3.drag()
      .on("start", (e, d) => { if (!e.active) sim.alphaTarget(0.3).restart(); d.fx = d.x; d.fy = d.y; })
      .on("drag", (e, d) => { d.fx = e.x; d.fy = e.y; })
      .on("end", (e, d) => { if (!e.active) sim.alphaTarget(0); d.fx = null; d.fy = null; }));
  node.append("title").text((d) => d.title || d.label);
  const text = g.append("g").selectAll("text").data(nodes.filter((d) => label(d))).join("text")
    .text(label).attr("font-size", 10).attr("fill", "#9aa3b8").attr("dx", (d) => radius(d) + 4).attr("dy", 4)
    .style("pointer-events", "none");

  if (highlight) {
    // Hover a node to isolate its own connections: everything else fades out, so a
    // single department's or identity's relationships can actually be pointed at and
    // explained, instead of reading as one dense, undifferentiated hairball.
    node.on("mouseover", (_, d) => {
      const neighbours = new Set([d.id]);
      edges.forEach((e) => { if (e.source.id === d.id) neighbours.add(e.target.id); if (e.target.id === d.id) neighbours.add(e.source.id); });
      node.attr("opacity", (n) => neighbours.has(n.id) ? 1 : 0.12);
      link.attr("stroke-opacity", (e) => (e.source.id === d.id || e.target.id === d.id) ? 0.95 : 0.04);
      text.attr("opacity", (n) => neighbours.has(n.id) ? 1 : 0.08);
    }).on("mouseout", () => {
      node.attr("opacity", 1);
      link.attr("stroke-opacity", baseOpacity);
      text.attr("opacity", 1);
    });
  }

  sim.on("tick", () => {
    link.attr("x1", (d) => d.source.x).attr("y1", (d) => d.source.y).attr("x2", (d) => d.target.x).attr("y2", (d) => d.target.y);
    node.attr("cx", (d) => d.x).attr("cy", (d) => d.y);
    text.attr("x", (d) => d.x).attr("y", (d) => d.y);
  });
  return { svg, g, sim, node, link, text, width, height, nodes, edges };
}

async function loadGraph() {
  const el = $("graph-overview");
  el.innerHTML = spinner("Building graph...");
  try {
    // Department -> system only. Overlaying a sample of individual identities on
    // top of this (top_identities>0) draws one more edge set per identity around
    // the whole ring, which at any sample size reads as a dense starburst/hairball
    // rather than legible structure -- the org graph's job is to show each
    // department's real system footprint, not individual identities (those are
    // explored per-identity in the Privilege Graph Explorer's ego-network view).
    const g = await api("/api/graph/overview?top_identities=0");
    const deptEdges = g.edges.filter((e) => !e.kind);
    const maxW = Math.max(...deptEdges.map((e) => e.weight), 1);
    const risks = g.nodes.filter((n) => n.type === "department").map((n) => n.risk);
    const lo = Math.min(...risks), hi = Math.max(...risks);
    g.nodes.forEach((n) => {
      n.title = n.type === "department" ? `${n.label}: avg risk ${n.risk}`
        : n.type === "identity" ? `${n.label} · ${n.risk_level} (${fmt(n.risk, 1)}) · ${n.department} · ${n.privilege_level}`
        : `${n.label} (${n.sensitivity})`;
    });
    forceGraph(el, g.nodes, g.edges, {
      color: (d) => d.type === "department" ? d3.interpolateRgb("#818cf8", "#f43f5e")((d.risk - lo) / ((hi - lo) || 1))
        : d.type === "identity" ? (RISK_COLORS[d.risk_level] || "#f43f5e")
        : SENS_COLORS[d.sensitivity] || "#10d97a",
      radius: (d) => d.type === "department" ? 13 : d.type === "identity" ? 5 : 8,
      label: (d) => d.type === "identity" ? "" : d.label,
      width: (e) => e.kind ? 0.5 : 0.5 + 4 * e.weight / maxW,
      // department<->system edges (the real org backbone: each department's
      // top systems by access volume, not the full dept x system matrix which
      // is a near-complete graph at this scale and shows no real structure)
      // stay clearly visible; identity<->system edges start near-invisible so
      // the graph reads as structure, not noise, until you hover a node to
      // pull its own links out of the crowd.
      opacity: (e) => e.kind ? 0.1 : 0.65,
      dist: 150, charge: -300,
      ring: (d) => d.type === "department" ? 0.45 : d.type === "identity" ? 1.25 : 0.85 });
    $("graph-id-count").textContent = `Each department's top systems by access volume. `
      + `Hover any node to isolate its connections. Load an identity below to see its own blast radius.`;
  } catch (e) { fail(el, e); }
}

let egoHandle = null, egoId = null;
async function loadEgo(id) {
  const el = $("graph-identity");
  el.innerHTML = spinner();
  $("graph-chips").innerHTML = "";
  $("graph-remediate-result").innerHTML = "";
  const btn0 = $("graph-remediate");
  btn0.disabled = true;
  btn0.classList.remove("complete");
  btn0.innerHTML = "&#9889; Remediate &amp; shrink blast radius";
  egoHandle = null; egoId = null;
  try {
    const g = await api("/api/graph/identity/" + encodeURIComponent(id.trim()));
    g.nodes.forEach((n) => { n.title = n.type === "resource" ? `${n.label} (${n.sensitivity})` : n.label; });
    egoHandle = forceGraph(el, g.nodes, g.edges, {
      color: (d) => d.type === "identity" ? "#f43f5e" : d.type === "system" ? (d.admin ? "#a855f7" : "#10d97a") : SENS_COLORS[d.sensitivity],
      radius: (d) => d.type === "identity" ? 14 : d.type === "system" ? 10 : 5,
      label: (d) => d.type === "resource" ? "" : d.label, dist: 55 });
    egoId = id.trim().toUpperCase();
    const s = g.summary;
    $("graph-chips").innerHTML = [["Reachable resources", s.reachable_resources], ["Critical", s.reachable_critical],
      ["High", s.reachable_high], ["Systems", s.reachable_systems], ["Admin systems", s.admin_systems],
      ["Direct accesses", g.direct_resources], ["Shown", g.shown_resources]]
      .map(([k, v]) => `<span class="chip">${k}: <b>${int(v)}</b></span>`).join("") +
      `<span class="chip">Attack path: <b>${esc(s.attack_path || "n/a")}</b></span>`;
    $("graph-remediate").disabled = false;
  } catch (e) { fail(el, e); }
}
$("graph-form").addEventListener("submit", (e) => { e.preventDefault(); if ($("graph-id").value.trim()) loadEgo($("graph-id").value); });

/* Animate a number from -> to inside an element (used by remediation panels). */
function animateNumber(el, from, to, { dur = 900, decimals = 0, suffix = "" } = {}) {
  if (!el) return;
  const t0 = performance.now();
  const step = (t) => {
    const p = Math.min(1, (t - t0) / dur);
    const e = 1 - Math.pow(1 - p, 3);
    el.textContent = (from + (to - from) * e).toFixed(decimals) + suffix;
    if (p < 1) requestAnimationFrame(step);
  };
  requestAnimationFrame(step);
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function remStep(out, text, state = "run") {
  const row = document.createElement("div");
  row.className = "rem-step " + state;
  row.innerHTML = `<span class="rem-ic"></span><span>${text}</span>`;
  out.appendChild(row);
  return row;
}

$("graph-remediate").addEventListener("click", async () => {
  if (!egoId || !egoHandle) return;
  const btn = $("graph-remediate"), out = $("graph-remediate-result");
  const reset = () => { btn.disabled = false; btn.classList.remove("complete"); btn.innerHTML = "&#9889; Remediate &amp; shrink blast radius"; };
  btn.disabled = true;
  btn.textContent = "\u23F3 Applying remediation\u2026";
  out.innerHTML = `<div class="rem-log" id="rem-log"></div>`;
  const log = $("rem-log");

  try {
    const s1 = remStep(log, "Running best-first greedy remediation on the live model\u2026");
    const r = await post("/api/remediate-all/" + encodeURIComponent(egoId), {});
    s1.className = "rem-step ok";
    s1.lastChild.textContent = `Actions applied: ${r.actions_applied.map(nice).join(", ")}`;

    const graphActions = r.actions_applied.filter((a) => GRAPH_ACTIONS.includes(a));
    if (!graphActions.length) {
      remStep(log, `Changes the risk score `
        + `(${fmt(r.before.risk_index, 0)} \u2192 ${fmt(r.after.risk_index, 0)}) but not graph reach, `
        + `so the network above is unchanged.`, "info");
      btn.classList.add("complete");
      btn.textContent = "\u2705 Remediated (score only)";
      return;
    }

    const s2 = remStep(log, "Recomputing attacker reach on the privilege graph\u2026");
    const g2 = await api(`/api/graph/identity/${encodeURIComponent(egoId)}?after=${encodeURIComponent(graphActions.join(","))}`);
    const after = g2.after;
    s2.className = "rem-step ok";
    s2.lastChild.textContent = "Reach recomputed on the privilege graph";

    const keptRes = new Set(after.kept_resource_ids.map((x) => "R:" + x));
    const keptSys = new Set(after.kept_systems);
    const keptAdmin = new Set(after.kept_admin_systems);
    const { svg, g, sim, node, link, text, nodes, edges, width, height } = egoHandle;

    const removedNode = (d) =>
      (d.type === "resource" && !keptRes.has(d.id)) ||
      (d.type === "system" && !keptSys.has(d.id));
    const removedLink = (d) => removedNode(d.source) || removedNode(d.target);
    const me = nodes.find((n) => n.type === "identity") || { x: width / 2, y: height / 2 };

    /* 1 \u2014 pulse the identity, then fire a shockwave ring outward */
    node.filter((d) => d.type === "identity").transition().duration(220).attr("r", 22)
      .transition().duration(320).attr("r", 14);
    const wave = g.append("circle").attr("cx", me.x).attr("cy", me.y).attr("r", 8)
      .attr("fill", "none").attr("stroke", "#10d97a").attr("stroke-width", 3).attr("opacity", 0.9);
    wave.transition().duration(850).ease(d3.easeCubicOut)
      .attr("r", Math.max(width, height) * 0.6).attr("stroke-width", 0.5).attr("opacity", 0).remove();
    await sleep(180);

    /* 2 \u2014 revoked edges snap first, staggered by distance from the identity */
    const dist = (d) => Math.hypot((d.x ?? me.x) - me.x, (d.y ?? me.y) - me.y);
    const maxD = Math.max(1, d3.max(nodes, dist) || 1);
    const delayOf = (d) => 260 * (dist(d) / maxD);

    link.filter(removedLink).transition().delay((d) => delayOf(d.target)).duration(340)
      .ease(d3.easeCubicIn).attr("stroke", "#f43f5e").attr("stroke-opacity", 0).attr("stroke-width", 0.3);

    /* 3 \u2014 revoked nodes flash red, then collapse into nothing */
    node.filter(removedNode).transition().delay(delayOf).duration(200).attr("fill", "#f43f5e")
      .transition().duration(420).ease(d3.easeBackIn.overshoot(1.4))
      .attr("r", 0).attr("opacity", 0);
    text.filter(removedNode).transition().delay(delayOf).duration(380).attr("opacity", 0);

    /* 4 \u2014 systems that keep access but lose admin go purple -> green, dashed -> solid */
    const demoted = (d) => d.type === "system" && d.admin && keptSys.has(d.id) && !keptAdmin.has(d.id);
    node.filter(demoted).transition().delay(420).duration(650).attr("fill", "#10d97a");
    link.filter((d) => d.kind === "admin" && keptSys.has(d.target.id) && !keptAdmin.has(d.target.id))
      .transition().delay(420).duration(650).attr("stroke", "#10d97a").attr("stroke-dasharray", null);

    await sleep(780);

    /* 5 \u2014 drop the revoked nodes out of the simulation and re-heat it, so the
           surviving graph physically contracts toward the identity            */
    node.filter(removedNode).style("display", "none");
    link.filter(removedLink).style("display", "none");
    text.filter(removedNode).style("display", "none");

    const survivors = nodes.filter((d) => !removedNode(d));
    const alive = new Set(survivors.map((n) => n.id));
    const survivingEdges = edges.filter((e) => alive.has(e.source.id) && alive.has(e.target.id));
    sim.nodes(survivors);
    sim.force("link").links(survivingEdges);
    sim.force("charge").strength(-120);
    sim.alpha(0.9).alphaDecay(0.035).restart();

    remStep(log, `${survivors.length - 1} of ${nodes.length - 1} access paths retained \u2014 `
      + `the rest were revoked`, "ok");

    /* 6 \u2014 chips and the before/after strip, with the numbers counting down */
    $("graph-chips").innerHTML = `
      <span class="chip">Reachable resources: <b id="ch-res">0</b></span>
      <span class="chip">Critical: <b id="ch-crit">0</b></span>
      <span class="chip">High: <b id="ch-high">0</b></span>
      <span class="chip" style="color:#6ee7b7">Blast radius: <b id="ch-blast">0</b>/100</span>`;
    animateNumber($("ch-res"), g2.summary.reachable_resources, after.reachable_resources);
    animateNumber($("ch-crit"), g2.summary.reachable_critical, after.reachable_critical);
    animateNumber($("ch-high"), g2.summary.reachable_high, after.reachable_high);
    animateNumber($("ch-blast"), g2.summary.blast_radius_score, after.blast_radius_score, { decimals: 1 });

    const blastBefore = g2.summary.blast_radius_score;
    out.insertAdjacentHTML("beforeend", `
      <div class="ba rem-reveal" style="margin-top:12px">
        <div class="col"><div class="t">Actions applied</div>
          <div class="big" style="font-size:13px;color:#d8b4fe">${esc(r.actions_applied.map(nice).join(", "))}</div></div>
        <div class="col"><div class="t">Risk before</div>
          <div class="big" style="color:${RISK_COLORS[r.before.predicted_class]}">${fmt(r.before.risk_index, 0)}</div>
          ${badge(r.before.predicted_class)}</div>
        <div class="arrow">&rarr;</div>
        <div class="col"><div class="t">Risk after</div>
          <div class="big" id="rem-after-score" style="color:${RISK_COLORS[r.after.predicted_class]}">\u2014</div>
          ${badge(r.after.predicted_class)}</div>
        <div class="col"><div class="t">Blast radius</div>
          <div class="big" id="rem-after-blast" style="color:#6ee7b7">\u2014</div>
          <div class="t" style="color:#6ee7b7">of 100</div></div>
      </div>
      <div class="note">${esc(Object.values(r.descriptions).join(" \u00b7 "))} \u2014 attacker reach fell from
        <b>${int(g2.summary.reachable_resources)}</b> to <b>${int(after.reachable_resources)}</b> resources
        (<b>${int(g2.summary.reachable_critical)}</b> \u2192 <b>${int(after.reachable_critical)}</b> critical),
        recomputed on the live privilege graph.</div>`);
    animateNumber($("rem-after-score"), r.before.risk_index, r.after.risk_index, { dur: 1100 });
    animateNumber($("rem-after-blast"), blastBefore, after.blast_radius_score, { dur: 1100, decimals: 1 });

    btn.classList.add("complete");
    btn.textContent = "\u2705 Remediation complete";
  } catch (e) {
    remStep(log || out, esc(e.message || e), "err");
    reset();
  }
});

/* ═════════════ MODEL PERFORMANCE ═════════════ */
async function loadPerformance() {
  try {
    const d = await api("/api/model-performance");
    const m = d.model_metrics, cv = d.validation.cross_validation, tw = d.validation.threat_type_class_weighting;
    const ifm = d.isolation_forest.isolation_forest;
    renderKpis($("model-kpis"), [
      kpi("blue", "Anomaly (binary)", m.is_anomaly.accuracy * 100, `F1 macro ${fmt(m.is_anomaly.f1_macro, 3)} · CV ${fmt(cv.is_anomaly.mean_f1_macro, 3)} ± ${fmt(cv.is_anomaly.std_f1_macro, 3)}`, 1, "%"),
      kpi("orange", "Risk level (4-class)", m.risk_level.accuracy * 100, `F1 macro ${fmt(m.risk_level.f1_macro, 3)} · CV ${fmt(cv.risk_level.mean_f1_macro, 3)} ± ${fmt(cv.risk_level.std_f1_macro, 3)}`, 1, "%"),
      kpi("red", "Threat type (6-class)", m.threat_type.accuracy * 100, `F1 macro ${fmt(tw.baseline.f1_macro, 3)} &rarr; ${fmt(tw.weighted.f1_macro, 3)} class-weighted`, 1, "%"),
      kpi("purple", "Isolation Forest (unsupervised)", ifm.accuracy * 100, `anomaly-class F1 ${fmt(ifm.f1, 3)} vs XGBoost ${fmt(d.isolation_forest.xgboost_supervised.f1, 3)}`, 1, "%"),
    ]);
    const rc = RISK_ORDER.filter((c) => m.risk_level.classes.includes(c));
    chart("chart-risk-f1", { type: "bar", data: { labels: rc, datasets: [
      { label: "Precision", data: rc.map((c) => m.risk_level.classification_report[c].precision), backgroundColor: "#3d4459", borderRadius: 5 },
      { label: "Recall", data: rc.map((c) => m.risk_level.classification_report[c].recall), backgroundColor: "#818cf8", borderRadius: 5 },
      { label: "F1", data: rc.map((c) => m.risk_level.classification_report[c]["f1-score"]), backgroundColor: rc.map((c) => RISK_COLORS[c]), borderRadius: 5 }] },
      options: { scales: axes({ y: { min: 0, max: 1 }, x: { grid: { display: false } } }) } });
    const tc = tw.per_class.map((r) => r.class);
    chart("chart-threat-f1", { type: "bar", data: { labels: tc.map((c) => nice(c)), datasets: [
      { label: "Baseline", data: tw.per_class.map((r) => r.f1_baseline), backgroundColor: "#3d4459", borderRadius: 5 },
      { label: "Class-weighted", data: tw.per_class.map((r) => r.f1_weighted), backgroundColor: "#6366f1", borderRadius: 5 }] },
      options: { scales: axes({ y: { min: 0, max: 1 }, x: { grid: { display: false }, ticks: { font: { size: 9 } } } }),
        plugins: { tooltip: { callbacks: { afterLabel: (ctx) => `support n=${tw.per_class[ctx.dataIndex].support}` } } } } });
    // confusion matrix (classes in label-encoder order -> reorder to RISK_ORDER)
    const cls = m.risk_level.classes, cm = d.confusion_matrix_risk, idx = rc.map((c) => cls.indexOf(c));
    const mx = Math.max(...cm.flat());
    $("confusion").innerHTML = `<div class="table-wrap"><table class="heat"><thead><tr><th></th>${rc.map((c) => `<th>${c}</th>`).join("")}</tr></thead><tbody>
      ${idx.map((i, a) => `<tr><th>${rc[a]}</th>${idx.map((j) => { const v = cm[i][j];
        return `<td style="background:rgba(99,102,241,${(v / mx * 0.85).toFixed(2)});color:${v / mx > .5 ? "#fff" : "#c7cede"}">${v}</td>`; }).join("")}</tr>`).join("")}
      </tbody></table></div><div class="note">Diagonal = correct. Most errors are between adjacent levels (e.g. MEDIUM vs HIGH).</div>`;
    const ab = d.validation.feature_ablation;
    $("ablation").innerHTML = barRows(ab.map((r) => [r.feature_group, r.f1_drop_from_baseline]), { digits: 4,
      color: (k, v) => v >= 0 ? "linear-gradient(90deg,#f59e0b,#f43f5e)" : "#10d97a", label: (k) => k }) +
      `<div class="note">Baseline macro-F1 ${fmt(d.validation.ablation_baseline_f1, 4)}. Every telemetry source contributes; the synthetic generator
       also ties raw activity volume to risk (the "Activity volume only" row) &mdash; a documented limitation.</div>`;
    $("shap-global").innerHTML = barRows(d.shap_importance.map((r) => [r.feature, r.mean_abs_shap]), { digits: 3, label: (k) => k });
  } catch (e) { fail($("model-kpis"), e); }
}

/* ═════════════ COMPLIANCE ═════════════ */
async function loadCompliance() {
  try {
    const d = await api("/api/compliance");
    renderKpis($("comp-kpis"), [
      kpi("orange", "SoD violators", d.sod_identities, "at least one of 6 rules"),
      kpi("red", "Identities with a control gap", d.identities_with_gap, "NIST SP 800-53 / GDPR Art. 32"),
      kpi("green", "Average compliance score", d.avg_compliance, "100 = no gaps", 1, "/100"),
      kpi("blue", "NIST vs GDPR gaps", d.compliance_by_framework["NIST SP 800-53"],
        `GDPR Art. 32: ${int(d.compliance_by_framework["GDPR Art. 32"])} identities`),
    ]);
    $("sod-by-rule").innerHTML = barRows(Object.entries(d.sod_by_rule), { color: "linear-gradient(90deg,#f59e0b,#fbbf24)" });
    const sev = Object.keys(d.sod_by_severity);
    chart("chart-sod-sev", { type: "doughnut", data: { labels: sev, datasets: [{ data: sev.map((k) => d.sod_by_severity[k]),
      backgroundColor: sev.map((k) => RISK_COLORS[k] || "#3b82f6"), borderColor: "#10141d", borderWidth: 3 }] },
      options: { cutout: "62%", plugins: { legend: { position: "right" } } } });
    $("ctrl-bars").innerHTML = barRows(Object.entries(d.compliance_by_control), { color: "linear-gradient(90deg,#3b82f6,#60a5fa)" });
    const lv = RISK_ORDER.filter((k) => d.score_by_predicted_level[k] !== null);
    chart("chart-comp-level", { type: "bar", data: { labels: lv, datasets: [{ data: lv.map((k) => d.score_by_predicted_level[k]),
      backgroundColor: lv.map((k) => RISK_COLORS[k]), borderRadius: 6 }] },
      options: { plugins: { legend: { display: false } }, scales: axes({ y: { min: 0, max: 100 }, x: { grid: { display: false } } }) } });
    $("worst").innerHTML = d.worst.map((r) => `<tr class="click" data-id="${esc(r.identity_id)}"><td class="mono">${esc(r.identity_id)}</td>
      <td>${esc(r.department)}</td><td>${esc(r.privilege_level)}</td><td class="n">${r.sod_violation_count}</td>
      <td>${esc(nice(r.sod_rules))}</td><td class="n">${fmt(r.compliance_score, 0)}</td><td>${badge(r.xgb_risk_level_pred)}</td></tr>`).join("");
  } catch (e) { fail($("comp-kpis"), e); }
}

/* ═════════════ ORGANIZATION ═════════════ */
async function loadOrg() {
  try {
    const d = await api("/api/org");
    const deps = d.departments;
    chart("chart-dept", { type: "bar", data: { labels: deps.map((x) => x.department), datasets: [
      { label: "Avg model risk (0-100)", data: deps.map((x) => x.avg_model_risk), backgroundColor: "#f59e0b", borderRadius: 5, yAxisID: "y" },
      { label: "True anomaly rate %", data: deps.map((x) => x.true_anomaly_rate * 100), backgroundColor: "#f43f5e", borderRadius: 5, yAxisID: "y" },
      { label: "Admin %", data: deps.map((x) => x.pct_admin * 100), backgroundColor: "#6366f1", borderRadius: 5, yAxisID: "y" }] },
      options: { scales: axes({ x: { grid: { display: false } } }) } });
    const mt = d.metrics;
    $("chi2-note").textContent = `chi-square department vs anomaly: p = ${mt.chi2_p_value} (${mt.chi2_p_value >= 0.05 ? "no significant dependence" : "significant"})`;
    $("dept-table").innerHTML = deps.map((x) => `<tr><td>${esc(x.department)}</td><td class="n">${int(x.identities)}</td>
      <td class="n">${fmt(x.avg_model_risk)}</td><td class="n">${pct(x.pct_admin)}</td><td class="n">${pct(x.pct_mfa)}</td>
      <td class="n">${fmt(x.avg_compliance)}</td><td>${esc(x.flagged_metrics || "")}</td></tr>`).join("");
    $("peer-note").textContent = `${mt.peer_outliers} outliers · ${pct(mt.peer_outlier_true_anomaly_rate, 0)} true anomalies (base ${pct(mt.base_anomaly_rate, 0)})`;
    $("peer-table").innerHTML = d.peer_outliers.map((x) => `<tr class="click" data-id="${esc(x.identity_id)}"><td class="mono">${esc(x.identity_id)}</td>
      <td>${esc(x.department)}</td><td class="n">${fmt(x.max_peer_z)}</td><td style="font-size:11.5px">${esc(x.peer_outlier_features)}</td>
      <td class="n">${fmt(x.xgb_risk_index)}</td></tr>`).join("");
  } catch (e) { fail($("chi2-note"), e); }
}


/* ═════════════ LIVE MONITOR ═════════════
   Events are applied to the server's running feature aggregates one at a time; after each one the
   trained models re-predict (POST /api/live/event/<id>). Nothing here is computed in the browser. */
const LV = { id: null, mode: null, pending: [], timer: null, paused: false, busy: false, hist: [], stored: null,
             prev: null, graphSig: "", graph: null, total: 0, played: 0, overrideActive: false };

function clearCustomFormUI() {
  $("live-custom-form").querySelectorAll("[data-k]").forEach((el) => { el.value = ""; $(`cf-${el.dataset.k}`).classList.remove("changed"); });
}

const CUSTOM_LABELS = { privilege_level: "Privilege", login_count: "Logins", failed_login_rate: "Failed-login rate",
  night_login_rate: "Night-login rate", unique_countries: "Countries", unique_devices: "Devices",
  mfa_usage_rate: "MFA usage rate", mfa_enabled: "MFA enabled", access_count: "Resource accesses",
  resource_count: "Resources touched", system_count: "Systems touched", sensitive_resource_access: "Sensitive accesses",
  data_download_volume: "Download volume (MB)", admin_actions: "Admin-style actions",
  privilege_changes_count: "Privilege changes", privilege_escalations: "Privilege escalations",
  unapproved_changes: "Unapproved changes", inactive_days: "Inactive days" };

async function loadLiveFields() {
  if (LV.fields) return LV.fields;
  const spec = await api("/api/live/fields");
  const form = $("live-custom-form");
  form.innerHTML = Object.entries(spec).map(([k, s]) => {
    const label = CUSTOM_LABELS[k] || nice(k);
    const field = s.type === "choice"
      ? `<select data-k="${k}"><option value="">(keep current)</option>${s.choices.map((c) => `<option value="${esc(c)}">${esc(c)}</option>`).join("")}</select>`
      : `<input data-k="${k}" type="number" step="any" min="${s.min}" max="${s.max}" placeholder="${s.min}-${s.max}">`;
    return `<div class="custom-field" id="cf-${k}"><label title="${esc(label)}">${esc(label)}</label>${field}</div>`;
  }).join("");
  form.querySelectorAll("[data-k]").forEach((el) => el.addEventListener("input", () =>
    $(`cf-${el.dataset.k}`).classList.toggle("changed", el.value !== "")));
  LV.fields = spec;
  return spec;
}

async function liveCustomSubmit(e) {
  e.preventDefault();
  if (!LV.id) return;
  const overrides = {};
  $("live-custom-form").querySelectorAll("[data-k]").forEach((el) => {
    if (el.value !== "") overrides[el.dataset.k] = el.tagName === "SELECT" ? (isNaN(+el.value) ? el.value : +el.value) : +el.value;
  });
  if (!Object.keys(overrides).length) { $("live-custom-status").textContent = "Set at least one field first."; return; }
  $("live-custom-status").textContent = "Predicting...";
  try {
    const out = await post(`/api/live/custom/${encodeURIComponent(LV.id)}`, { overrides });
    LV.overrideActive = true;
    LV.hist.push({ n: out.snapshot.events_seen + 0.5, risk: out.snapshot.risk_index, level: out.snapshot.risk_level, injected: true });
    liveRender(out.snapshot, { text: out.text, kind: "custom", injected: true }, out.snapshot.risk_index - (LV.prev ? LV.prev.risk_index : 0), false);
    $("live-custom-status").textContent = "Predicted live on your scenario (not from the dataset). This holds until you Clear it or the next event streams in.";
  } catch (e2) { $("live-custom-status").textContent = e2.message; }
}
async function liveCustomClear() {
  if (!LV.id) return;
  LV.overrideActive = false;
  clearCustomFormUI();
  try {
    const out = await post(`/api/live/custom/${encodeURIComponent(LV.id)}`, { clear: true });
    liveRender(out.snapshot, { text: out.text, kind: "custom", injected: false }, 0, false);
    $("live-custom-status").textContent = "Overrides cleared; session resumed from its real values.";
  } catch (e2) { $("live-custom-status").textContent = e2.message; }
}
$("live-custom-form").addEventListener("submit", liveCustomSubmit);
$("live-custom-clear").addEventListener("click", liveCustomClear);

async function loadLive() {
  try {
    await loadLiveFields();
    const sug = await api("/api/live/suggest");
    $("live-suggest").innerHTML = sug.map((s) => `<option value="${esc(s.identity_id)}">${esc(s.level)} · ${esc(s.department)} · ${esc(s.privilege_level)}</option>`).join("");
    $("live-quick").innerHTML = `<span class="note" style="margin:0 4px 0 0">Quick examples:</span>` + sug.map((s) =>
      `<button type="button" class="live-chip" data-id="${esc(s.identity_id)}">${esc(s.identity_id)} · ${badge(s.level)} · ${esc(s.privilege_level)}</button>`).join("");
    $("live-quick").querySelectorAll(".live-chip").forEach((b) => b.addEventListener("click", () => { $("live-id").value = b.dataset.id; liveStart(); }));
    if (!$("live-id").value && sug.length) $("live-id").value = (sug.find((s) => s.level === "LOW") || sug[0]).identity_id;
  } catch (e) { fail($("live-status"), e); }
}
const liveTick = () => $("page-live").classList.contains("active");

async function liveStart() {
  const id = $("live-id").value.trim().toUpperCase();
  if (!id) return;
  clearInterval(LV.timer); LV.timer = null; LV.pending = []; LV.hist = []; LV.prev = null; LV.graphSig = ""; LV.played = 0; LV.overrideActive = false;
  $("live-status").innerHTML = spinner("Starting session, loading models and event history...");
  $("live-feed").innerHTML = `<div class="empty">No events yet</div>`;
  clearCustomFormUI();
  $("live-custom-status").textContent = "";
  try {
    const d = await api(`/api/live/start/${encodeURIComponent(id)}?mode=${$("live-mode").value}`);
    LV.id = d.identity.identity_id; LV.mode = d.mode; LV.stored = d.stored; LV.total = d.total_events;
    LV.pending = d.queue.slice();
    LV.hist = [{ n: d.snapshot.events_seen, risk: d.snapshot.risk_index, level: d.snapshot.risk_level }];
    const i = d.identity;
    $("live-status").innerHTML = `<b>${esc(i.name)}</b> <span class="mono">${esc(i.identity_id)}</span> · ${esc(i.department)} · ${esc(i.job_title)} · ${esc(i.privilege_level)} · MFA ${i.mfa_enabled ? "on" : "OFF"} — ` +
      (LV.mode === "replay"
        ? `replaying <b>${d.total_events}</b> real events from an empty state; the final score equals the batch prediction (stored risk ${fmt(d.stored.risk_index)}, ${esc(d.stored.risk_level)}).`
        : `full history of ${d.total_events} real events loaded (risk ${fmt(d.snapshot.risk_index)}). Inject an attack below and watch it react.`);
    $("live-scen").innerHTML = Object.entries(d.scenarios).map(([k, desc]) =>
      `<button type="button" class="live-chip ${k === "normal" ? "" : "attack"}" data-s="${k}" title="${esc(desc)}">${k === "normal" ? "&#9654;" : "&#9889;"} ${esc(nice(k))}</button>`).join("");
    $("live-scen").querySelectorAll(".live-chip").forEach((b) => b.addEventListener("click", () => liveInject(b.dataset.s)));
    LV.paused = false; $("live-play").disabled = false; $("live-play").innerHTML = "&#9208; Pause";
    liveRender(d.snapshot, null, 0, true);
    liveStartTimer();
  } catch (e) { fail($("live-status"), e); }
}

function liveStartTimer() {
  clearInterval(LV.timer);
  LV.timer = setInterval(liveStep, +$("live-speed").value);
}

async function liveStep() {
  if (LV.busy || LV.paused || !LV.pending.length || !liveTick()) return;
  LV.busy = true;
  const ev = LV.pending.shift();
  try {
    const out = await post("/api/live/event/" + encodeURIComponent(LV.id), { event: ev });
    LV.played++;
    const before = LV.prev ? LV.prev.risk_index : out.snapshot.risk_index;
    LV.hist.push({ n: out.snapshot.events_seen, risk: out.snapshot.risk_index, level: out.snapshot.risk_level, injected: !!ev.injected });
    liveRender(out.snapshot, { text: ev.text || out.text, kind: ev.kind, injected: !!ev.injected }, out.snapshot.risk_index - before, false);
    // The server drops any custom-scenario override the moment a new event streams in
    // (live_engine.LiveState.apply) - mirror that here so the form never shows a "changed"
    // value that the backend has already stopped applying.
    if (LV.overrideActive) { LV.overrideActive = false; clearCustomFormUI(); $("live-custom-status").textContent = "Custom overrides cleared automatically - a new event streamed in."; }
  } catch (e) { LV.pending = []; fail($("live-status"), e); }
  LV.busy = false;
}

async function liveInject(name) {
  if (!LV.id) return;
  try {
    const d = await api(`/api/live/scenario/${encodeURIComponent(LV.id)}/${name}`);
    LV.pending.push(...d.events);
    LV.paused = false; $("live-play").innerHTML = "&#9208; Pause";
  } catch (e) { fail($("live-status"), e); }
}

function liveRender(s, ev, delta, first) {
  LV.prev = s;
  const lvlColor = RISK_COLORS[s.risk_level];
  const remain = LV.pending.length;
  const tiles = [
    ["Risk index (live)", fmt(s.risk_index), `<span class="badge ${esc(s.risk_level)}">${esc(s.risk_level)}</span> ${LV.stored ? `batch: ${fmt(LV.stored.risk_index)}` : ""}`],
    ["Predicted threat", esc(nice(s.threat.predicted)), s.threat.top.slice(0, 2).map((t) => `${esc(nice(t.class))} ${pct(t.p, 0)}`).join(" · ")],
    ["Anomaly probability", pct(s.anomaly_probability, 1), "XGBoost is_anomaly model"],
    ["Blast radius", fmt(s.blast.blast_radius_score), `${int(s.blast.reachable_resources)} resources · ${int(s.blast.reachable_critical)} critical`],
    ["Riskier than", fmt(s.percentile, 0) + "%", "of all 10,000 identities"],
    ["Events processed", int(s.events_seen), remain ? `${remain} queued` : "stream idle"],
  ];
  $("live-kpis").innerHTML = tiles.map(([l, v, sub], i) => `<div class="card kpi ${i === 0 ? ({ CRITICAL: "red", HIGH: "orange", MEDIUM: "blue", LOW: "green" }[s.risk_level]) : "purple"}">
    <div class="label">${l}</div><div class="value" style="font-size:${i === 1 ? 17 : 26}px">${v}</div><div class="delta">${sub}</div></div>`).join("");

  if (ev) {
    const feed = $("live-feed");
    if (feed.querySelector(".empty")) feed.innerHTML = "";
    const dcls = Math.abs(delta) < 0.05 ? "flat" : delta > 0 ? "up" : "down";
    const row = document.createElement("div");
    row.className = "live-item";
    row.innerHTML = `<div class="n">#${s.events_seen}</div><div class="t ${ev.injected ? "injected" : ""}"><i>${esc(ev.kind)}</i>${esc(ev.text)}</div>
      <div class="d ${dcls}">${delta > 0 ? "+" : ""}${fmt(delta, 1)}</div>`;
    feed.prepend(row);
    while (feed.children.length > 80) feed.lastChild.remove();
  }

  const smax = Math.max(...s.shap.map((f) => Math.abs(f.shap)), 1e-9);
  $("live-shap-sub").textContent = `class ${s.risk_level} · red pushes towards it, green away`;
  $("live-shap").innerHTML = s.shap.map((f) => `<div class="bar-row"><div class="bar-label" title="${esc(f.feature)}">${esc(f.feature)} = ${esc(f.value)}</div>
    <div class="bar-track"><div class="bar-fill" style="width:${Math.abs(f.shap) / smax * 100}%;background:${f.shap > 0 ? "#f43f5e" : "#10d97a"}"></div></div>
    <div class="bar-value" style="color:${f.shap > 0 ? "#fda4af" : "#6ee7b7"}">${f.shap > 0 ? "+" : ""}${fmt(f.shap, 2)}</div></div>`).join("");
  $("live-probs").innerHTML = probBars(s.probabilities);
  const F = s.features;
  $("live-feat").innerHTML = [["privilege", F.privilege_level], ["logins", F.login_count], ["failed rate", fmt(F.failed_login_rate, 2)],
    ["night rate", fmt(F.night_login_rate, 2)], ["countries", F.unique_countries], ["devices", F.unique_devices],
    ["accesses", F.access_count], ["resources", F.resource_count], ["sensitive", F.sensitive_resource_access],
    ["download MB", fmt(F.data_download_volume, 0)], ["priv. changes", F.privilege_changes_count], ["unapproved", F.unapproved_changes]]
    .map(([k, v]) => `<span class="chip">${k}: <b>${esc(v)}</b></span>`).join("");

  liveChart();
  liveGraph(s);
}

function liveChart() {
  const h = LV.hist;
  chart("live-chart", { type: "line", data: { labels: h.map((x) => x.n),
    datasets: [
      { label: "Live risk index", data: h.map((x) => x.risk), borderColor: "#818cf8", backgroundColor: "rgba(99,102,241,.15)", fill: true,
        tension: .25, borderWidth: 2, pointRadius: 3, pointBackgroundColor: h.map((x) => RISK_COLORS[x.level]),
        pointBorderColor: h.map((x) => x.injected ? "#fff" : RISK_COLORS[x.level]) },
      ...(LV.stored ? [{ label: "Batch prediction (full history)", data: h.map(() => LV.stored.risk_index), borderColor: "#5b6478",
        borderDash: [6, 4], borderWidth: 1.5, pointRadius: 0, fill: false }] : []),
    ] },
    options: { animation: false, scales: { ...axes({ y: { min: 0, max: 100, title: { display: true, text: "risk index" } } }),
      x: { grid: GRID, title: { display: true, text: "events processed" } } }, plugins: { legend: { position: "bottom" } } } });
}

function liveGraph(s) {
  const el = $("live-graph");
  const g = s.graph;
  const sig = g.nodes.map((n) => n.id + (n.admin ? "!" : "") + (n.new ? "*" : "")).join("|");
  const col = RISK_COLORS[s.risk_level];
  const paint = () => {
    if (!LV.graph) return;
    LV.graph.node.filter((d) => d.type === "identity").attr("fill", col).attr("stroke", col).attr("stroke-opacity", .35).attr("stroke-width", 9);
  };
  if (sig !== LV.graphSig) {
    LV.graphSig = sig;
    g.nodes.forEach((n) => { n.title = n.type === "resource" ? `${n.label} (${n.sensitivity})${n.new ? " - touched this session" : ""}` : n.label; });
    LV.graph = forceGraph(el, g.nodes, g.edges, {
      color: (d) => d.type === "identity" ? col : d.type === "system" ? (d.admin ? "#a855f7" : "#10d97a") : SENS_COLORS[d.sensitivity],
      radius: (d) => d.type === "identity" ? 15 : d.type === "system" ? 10 : 5,
      label: (d) => d.type === "resource" ? "" : d.type === "identity" ? `${d.label} · ${s.risk_level}` : d.label, dist: 55, height: 420 });
    if (LV.graph) LV.graph.node.filter((d) => d.type === "resource" && d.new).attr("stroke", "#fff").attr("stroke-width", 3);
  }
  paint();
  const b = s.blast;
  $("live-graph-chips").innerHTML = [["Reachable resources", b.reachable_resources], ["Critical", b.reachable_critical], ["High", b.reachable_high],
    ["Systems", b.reachable_systems], ["Admin systems", b.admin_systems]].map(([k, v]) => `<span class="chip">${k}: <b>${int(v)}</b></span>`).join("") +
    `<span class="chip">Attack path: <b>${esc(b.attack_path || "n/a")}</b></span>`;
}

$("live-form").addEventListener("submit", (e) => { e.preventDefault(); liveStart(); });
$("live-speed").addEventListener("change", () => { if (LV.timer) liveStartTimer(); });
$("live-play").addEventListener("click", () => {
  LV.paused = !LV.paused;
  $("live-play").innerHTML = LV.paused ? "&#9654; Resume" : "&#9208; Pause";
});

const LOADERS = { overview: loadOverview, explorer: () => loadIdentities(1), live: loadLive, graph: loadGraph, performance: loadPerformance,
  compliance: loadCompliance, org: loadOrg };


/* ── init ── */
loadDepartments().catch(() => {});
loadTicker().catch(() => {});
const pageFromHash = () => { const h = (location.hash || "#overview").slice(1); return LOADERS[h] ? h : "overview"; };
showPage(pageFromHash());
window.addEventListener("hashchange", () => showPage(pageFromHash()));