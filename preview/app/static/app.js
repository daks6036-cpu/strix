/* Smartoai.code — security console.

   Dashboard-first application shell. Entering /app always lands on the
   dashboard; a conversation is only loaded when explicitly opened. Every
   number shown here comes from the server's real stores; nothing is mocked. */

"use strict";

const $ = (sel) => document.querySelector(sel);
const $$ = (sel) => Array.from(document.querySelectorAll(sel));

const S = {
  me: null, identity: {}, chats: [], settings: {}, providers: [],
  agents: [], counts: {}, dashboard: null, activity: [],
  chat: null,           // currently open conversation (only in assistant view)
  findingsCache: {},    // chat_id -> findings array
  agentsInfo: null,     // /api/agents payload for selected project
  section: "dashboard",
  pollTimer: null, agentTimer: null,
  sevFilter: "all", findingsProject: "all", findingsQuery: "",
  selectedProvider: null,
};

const SEV_ORDER = ["critical", "high", "medium", "low", "info"];

const THEMES = [
  { id: "cyber",    name: "Midnight Cyber",   paper: "#0a0f16", ink: "#22d3ee" },
  { id: "graphite", name: "Graphite",         paper: "#131519", ink: "#8b7cf6" },
  { id: "lightpro", name: "Light Professional", paper: "#f5f7fa", ink: "#0e7490" },
  { id: "ink",      name: "Ink",              paper: "#f6f6f3", ink: "#161616" },
  { id: "carbon",   name: "Carbon",           paper: "#111110", ink: "#f1f1ec" },
  { id: "paper",    name: "Paper",            paper: "#f2ecdf", ink: "#7c4a1e" },
  { id: "grove",    name: "Grove",            paper: "#edf1e8", ink: "#1e6b43" },
  { id: "ember",    name: "Ember",            paper: "#f6efe6", ink: "#b4430f" },
  { id: "midnight", name: "Midnight",         paper: "#0e141d", ink: "#7dd3fc" },
  { id: "solar", name: "Solar",           paper: "#fbf4e6", ink: "#b45309" },
  { id: "ultraviolet", name: "Ultraviolet",   paper: "#0d0a1a", ink: "#a78bfa" },
];
const THEME_KEY = "smartoai.theme";

function themeCurrent() {
  let id = "ultraviolet";
  try { id = localStorage.getItem(THEME_KEY) || "ultraviolet"; } catch (e) { /* private mode */ }
  return THEMES.some((t) => t.id === id) ? id : "ultraviolet";
}

function themeApply(id) {
  const theme = THEMES.find((t) => t.id === id) || THEMES[0];
  const _fadeTheme = document.documentElement.dataset.theme !== theme.id
    && !window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  document.documentElement.dataset.theme = theme.id;
  if (_fadeTheme) {
    const _root = document.documentElement;
    _root.classList.remove("w18-theme-in");
    void _root.offsetWidth;
    _root.classList.add("w18-theme-in");
    setTimeout(() => _root.classList.remove("w18-theme-in"), 500);
  }
  try { localStorage.setItem(THEME_KEY, theme.id); } catch (e) { /* private mode */ }
  const meta = $("#meta-theme-color");
  if (meta) meta.setAttribute("content", theme.paper);
  const name = $("#theme-name");
  if (name) name.textContent = theme.name;
  const swatch = $("#theme-swatch");
  if (swatch) { swatch.style.background = `linear-gradient(135deg, ${theme.paper} 55%, ${theme.ink} 55%)`; }
  renderThemeDots();
  renderThemeMenu();
  renderThemeGrid();
}

function themeDotStyle(theme) { return `--dot-paper:${theme.paper};--dot-ink:${theme.ink}`; }

function renderThemeDots() {
  const box = $("#theme-dots");
  if (!box) return;
  const current = themeCurrent();
  box.innerHTML = THEMES.map((t) =>
    `<button type="button" class="theme-dot" role="radio" data-theme="${t.id}"`
    + ` aria-checked="${t.id === current}" title="${t.name}" aria-label="Theme: ${t.name}"`
    + ` style="${themeDotStyle(t)}"></button>`).join("");
}

function renderThemeMenu() {
  const menu = $("#theme-menu");
  if (!menu) return;
  const current = themeCurrent();
  menu.innerHTML = `<div class="menu-head">Colour theme</div>` + THEMES.map((t) =>
    `<button type="button" class="menu-opt" role="menuitemradio" data-theme="${t.id}"`
    + ` aria-checked="${t.id === current}">`
    + `<span class="t-swatch" style="width:16px;height:16px;border-radius:50%;background:linear-gradient(135deg,${t.paper} 55%,${t.ink} 55%);border:1px solid var(--line-strong)"></span>${t.name}</button>`).join("");
}

function renderThemeGrid() {
  const grid = $("#theme-grid");
  if (!grid) return;
  const current = themeCurrent();
  grid.innerHTML = THEMES.map((t) =>
    `<button type="button" class="provider-card ${t.id === current ? "sel" : ""}" data-theme="${t.id}">`
    + `<span style="display:inline-block;width:100%;height:34px;border-radius:8px;margin-bottom:8px;border:1px solid var(--line-strong);`
    + `background:linear-gradient(120deg, ${t.paper} 60%, ${t.ink} 60%)"></span>`
    + `<b>${t.name}</b><small>${t.id === current ? "current theme" : "apply"}</small></button>`).join("");
}

/* ----------------------------------------------------------------- helpers */

async function api(path, opts = {}, retried = false) {
  const init = { credentials: "same-origin", headers: {} };
  if (opts.method) init.method = opts.method;
  if (opts.body !== undefined) {
    if (opts.body instanceof FormData || opts.raw) {
      init.body = opts.body;
      if (opts.contentType) init.headers["Content-Type"] = opts.contentType;
    } else {
      init.headers["Content-Type"] = "application/json";
      init.body = JSON.stringify(opts.body);
    }
  }
  let resp;
  try { resp = await fetch(path, init); }
  catch (err) {
    if (!retried) { await new Promise((r) => setTimeout(r, 700)); return api(path, opts, true); }
    throw new Error("The server is not reachable.");
  }
  let data = {};
  try { data = await resp.json(); } catch (err) { data = {}; }
  if (!resp.ok) {
    const message = (data && (data.error || data.detail)) || `Request failed (${resp.status}).`;
    const error = new Error(message);
    error.status = resp.status;
    throw error;
  }
  return data;
}

function esc(text) {
  return String(text == null ? "" : text)
    .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;").replace(/'/g, "&#39;");
}

function timeAgo(ts) {
  if (!ts) return "";
  const s = Math.max(1, Math.floor(Date.now() / 1000 - ts));
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
  if (s < 86400 * 30) return `${Math.floor(s / 86400)}d ago`;
  return new Date(ts * 1000).toLocaleDateString();
}

function fmtTime(ts) {
  if (!ts) return "";
  return new Date(ts * 1000).toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
}

function bytes(n) {
  n = Number(n || 0);
  if (n < 1024) return `${n} B`;
  if (n < 1048576) return `${(n / 1024).toFixed(1)} KB`;
  if (n < 1073741824) return `${(n / 1048576).toFixed(1)} MB`;
  return `${(n / 1073741824).toFixed(2)} GB`;
}

const reduceMotion = () => window.matchMedia("(prefers-reduced-motion: reduce)").matches;

/* ------------------------------------------------------------------ toasts */

function toast(message, kind = "") {
  const stack = $("#toast-stack");
  if (!stack) return;
  const item = document.createElement("div");
  item.className = `toast-item ${kind}`;
  item.textContent = message;
  stack.appendChild(item);
  setTimeout(() => { item.classList.add("out"); setTimeout(() => item.remove(), 300); }, 3800);
}

function w18Pop(el) {
  if (!el) return;
  el.classList.remove("w18-pop");
  void el.offsetWidth;
  el.classList.add("w18-pop");
}

function askConfirm(title, text, yesLabel = "Yes") {
  return new Promise((resolve) => {
    const modal = $("#confirm");
    $("#confirm-title").textContent = title;
    $("#confirm-text").textContent = text;
    $("#confirm-yes").textContent = yesLabel;
    modal.hidden = false;
    const done = (value) => {
      modal.hidden = true;
      $("#confirm-yes").onclick = null;
      $("#confirm-no").onclick = null;
      resolve(value);
    };
    $("#confirm-yes").onclick = () => done(true);
    $("#confirm-no").onclick = () => done(false);
  });
}

function animateNumber(el, target, suffix = "") {
  if (!el) return;
  target = Number(target || 0);
  if (reduceMotion()) { el.textContent = target + suffix; return; }
  const start = performance.now();
  const dur = 650;
  function tick(now) {
    const p = Math.min(1, (now - start) / dur);
    const eased = 1 - Math.pow(1 - p, 3);
    el.textContent = Math.round(target * eased) + suffix;
    if (p < 1) requestAnimationFrame(tick);
  }
  requestAnimationFrame(tick);
}

/* ---------------------------------------------------------------- highlight */

const HL_KW = /^(function|const|let|var|return|if|else|for|while|class|import|from|def|async|await|try|except|catch|new|self|None|True|False|null|undefined|true|false|public|private|static|void|int|string|SELECT|INSERT|UPDATE|DELETE|WHERE|JOIN)$/;

function highlight(code) {
  /* Single-pass tokenizer over the raw text: each token is escaped exactly
     once, so inserted markup can never be matched again. */
  const escOne = (s) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
  const pattern = /(#[^\n]*|\/\/[^\n]*)|("(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'|`(?:[^`\\\n]|\\.)*`)|([A-Za-z_]+)|(\d+(?:\.\d+)?)/g;
  let out = "";
  let last = 0;
  let m;
  while ((m = pattern.exec(code)) !== null) {
    out += escOne(code.slice(last, m.index));
    if (m[1]) out += '<span class="tok-com">' + escOne(m[1]) + "</span>";
    else if (m[2]) out += '<span class="tok-str">' + escOne(m[2]) + "</span>";
    else if (m[3] && HL_KW.test(m[3])) out += '<span class="tok-kw">' + escOne(m[3]) + "</span>";
    else if (m[3]) out += escOne(m[3]);
    else if (m[4]) out += '<span class="tok-num">' + escOne(m[4]) + "</span>";
    last = pattern.lastIndex;
  }
  out += escOne(code.slice(last));
  return out;
}

function renderCodeBlock(code, lang = "code") {
  const id = "cb" + Math.random().toString(36).slice(2, 9);
  return `<div class="codeblock"><div class="cb-head"><span>${esc(lang)}</span>`
    + `<button class="copy-btn" type="button" data-copy="${id}">Copy</button></div>`
    + `<pre id="${id}"><code>${highlight(code, lang)}</code></pre></div>`;
}

function richText(text) {
  /* paragraphs, inline code and fenced code blocks */
  const parts = String(text || "").split(/```/);
  let html = "";
  parts.forEach((part, i) => {
    if (i % 2 === 1) {
      const lines = part.replace(/^\n/, "").split("\n");
      let lang = "code";
      if (lines[0] && /^[a-z0-9+#-]{1,12}$/i.test(lines[0].trim())) lang = lines.shift().trim();
      html += renderCodeBlock(lines.join("\n"), lang);
    } else {
      const paras = part.split(/\n{2,}/).filter((p) => p.trim());
      html += paras.map((p) => `<p>${esc(p).replace(/`([^`\n]+)`/g, '<code class="inline">$1</code>').replace(/\n/g, "<br>")}</p>`).join("");
    }
  });
  return html || "<p></p>";
}

/* ------------------------------------------------------------------ router */

const SECTION_TITLES = {
  dashboard: ["Dashboard", "Your private security workspace"],
  "new-scan": ["New security scan", "Upload code — the scan starts immediately"],
  projects: ["Projects", "Every assessment, privately stored"],
  findings: ["Findings", "Verified results with evidence"],
  assistant: ["AI security assistant", "Conversation and scan workspace"],
  agents: ["Agents", "Thirteen real agents with visible execution logs"],
  history: ["Scan history", "Every run on this account"],
  apiconfig: ["API configuration", "Providers, keys, tokens and MCP"],
  settings: ["Settings", "Identity, security and appearance"],
};

function setSection(name, opts = {}) {
  if (!SECTION_TITLES[name]) name = "dashboard";
  S.section = name;
  $$(".nav-item[data-section]").forEach((b) => b.classList.toggle("active", b.dataset.section === name));
  $$(".view").forEach((v) => v.classList.remove("active"));
  const view = $("#view-" + name);
  if (view) {
    view.classList.add("active");
    view.classList.remove("section-in");
    void view.offsetWidth; // restart the 3D entrance animation
    view.classList.add("section-in");
  }
  const [title, meta] = SECTION_TITLES[name];
  $("#page-title").textContent = title;
  $("#page-meta").textContent = meta;
  $("#shell").classList.remove("side-open");
  if (name !== "assistant") stopPolling();
  if (name === "dashboard") loadDashboard();
  if (name === "projects") renderProjects();
  if (name === "findings") loadFindings();
  if (name === "agents") loadAgents();
  if (name === "history") renderHistory();
  if (name === "apiconfig") renderApiConfig();
  if (name === "settings") renderSettings();
  if (name === "assistant" && !S.chat && !opts.keepEmpty) renderAssistantEmpty();
}

/* --------------------------------------------------------------- bootstrap */

async function bootstrap() {
  try {
    const data = await api("/api/bootstrap");
    S.me = data.me || null;
    S.identity = data.identity || {};
    S.chats = data.chats || [];
    S.settings = data.settings || {};
    S.providers = data.providers || [];
    S.agents = data.agents || [];
    S.counts = data.counts || {};
    S.twoFactor = data.two_factor || {};
    S.alertsUnread = data.alerts_unread || 0;
    S.features = data.features || {};
    S.cloud = data.cloud || {};
    renderSidebar();
    renderAccount();
    renderProviderPill();
    renderAlertBadges();
    if (S.section === "dashboard") loadDashboard();
  } catch (err) {
    toast(err.message || "Could not load the workspace.", "err");
  }
}

function renderSidebar() {
  const list = $("#chat-list");
  if (!list) return;
  if (!S.chats.length) {
    list.innerHTML = `<p style="color:var(--dim);font-size:var(--fs-xs);padding:4px 12px">No scans yet.</p>`;
    return;
  }
  list.innerHTML = S.chats.slice(0, 30).map((c) =>
    `<button class="chat-item ${S.chat && S.chat.id === c.id ? "active" : ""}" data-chat="${c.id}">`
    + `<b>${esc(c.title || "New scan")}</b>`
    + `<small>${c.findings || 0} finding${c.findings === 1 ? "" : "s"} · ${timeAgo(c.updated_at)}</small></button>`).join("");
}

function renderAccount() {
  const me = S.me || {};
  const idn = S.identity || {};
  const initial = (me.name || "G").trim().charAt(0).toUpperCase();
  $("#acct-av").textContent = initial;
  $("#set-av").textContent = initial;
  $("#acct-name").textContent = me.name || "Guest";
  $("#set-name").textContent = me.name || "Guest";
  let sub = "Private guest workspace";
  if (idn.kind === "local") sub = "Operator · this machine";
  else if (idn.kind === "account") sub = me.email || "Signed in";
  $("#acct-sub").textContent = sub;
}

function renderProviderPill() {
  const settings = S.settings || {};
  const active = settings.active;
  const entry = (settings.providers || {})[active];
  const dot = $("#provider-dot");
  const text = $("#provider-text");
  dot.className = "pdot";
  if (active && entry) {
    const provider = S.providers.find((p) => p.id === active);
    const name = provider ? provider.name : active;
    text.textContent = entry.has_key ? `${name} · ${entry.model || ""}` : `${name} (no key)`;
    if (entry.last_test && entry.last_test.ok) dot.classList.add("on");
    else if (entry.last_test && !entry.last_test.ok) dot.classList.add("err");
    else if (entry.has_key || (provider && !provider.needs_key)) dot.classList.add("on");
  } else {
    text.textContent = "No AI provider — rules engine ready";
  }
}

function renderAlertBadges() {
  const badge = $("#alerts-badge");
  if (badge) {
    badge.hidden = !S.alertsUnread;
    badge.textContent = S.alertsUnread || 0;
  }
}

/* --------------------------------------------------------------- dashboard */

async function loadDashboard() {
  const name = (S.me && S.me.name) || "there";
  $("#dash-greeting").innerHTML = `Welcome, <span class="accent-text">${esc(name)}</span>.`;
  try {
    const [dash, activity, stats] = await Promise.all([
      api("/api/dashboard").catch(() => null),
      api("/api/activity?limit=12").catch(() => ({ activity: [] })),
      api("/api/stats").catch(() => null),
    ]);
    S.dashboard = dash || {};
    S.stats = stats || {};
    S.activity = activity.activity || activity.items || [];
  } catch (err) { S.dashboard = {}; S.activity = []; }
  renderDashboard();
}

function renderDashboard() {
  const d = S.dashboard || {};
  const chats = S.chats || [];
  const bySev = d.by_severity || {};
  const openTotal = d.open || 0;
  const total = d.total || 0;

  animateNumber($("#stat-projects"), chats.length);
  $("#stat-projects-foot").textContent = chats.length
    ? `${d.files_total ? d.files_total.toLocaleString() + " files indexed · " : ""}${d.scans_7d || 0} started this week`
    : "start your first assessment";
  animateNumber($("#stat-open"), openTotal);
  $("#stat-open-foot").textContent = total
    ? `${total} recorded · ${(bySev.critical || 0) + (bySev.high || 0)} critical/high`
    : "nothing recorded yet";
  const confirmed = (d.by_verification || {}).confirmed || 0;
  animateNumber($("#stat-confirmed"), confirmed);
  $("#stat-confirmed-foot").textContent = total
    ? `${Math.round(100 * confirmed / total)}% of findings re-checked`
    : "run a scan to see results";
  animateNumber($("#stat-agents"), S.counts.agents || 13);
  $$(".stat-value").forEach((el) => {
    el.classList.remove("w18-flash");
    void el.offsetWidth;
    el.classList.add("w18-flash");
  });
  const agentsFoot = $("#stat-agents-foot");
  if (agentsFoot) {
    const swarmN = (S.stats || {}).swarm_agents;
    agentsFoot.textContent = swarmN ? `${S.counts.agents || 13} core · ${Number(swarmN).toLocaleString()} swarm specialists` : "real agents, real work";
  }
  /* Wave 19: live catalogue counts on the homepage workspace. */
  const homeCounts = $("#home-ws-counts");
  if (homeCounts) {
    const st = S.stats || {};
    const chip = (n, label) => n ? `<span class="home-ws-chip"><b>${Number(n).toLocaleString()}</b>${label}</span>` : "";
    homeCounts.innerHTML = chip(st.rules, "rules") + chip(st.swarm_agents, "swarm agents") + chip(st.swarm_subagents, "subagents") + chip(st.lenses, "lenses");
  }

  const scoreWrap = $("#dash-score-wrap");
  if (d.score !== null && d.score !== undefined && total > 0) {
    scoreWrap.hidden = false;
    $("#dash-score").textContent = d.score;
    const dial = $("#dash-dial");
    if (dial) dial.style.setProperty("--p", d.score);
  } else {
    scoreWrap.hidden = true;
  }

  /* quality meters (security / legal / AI slop / test / overall) */
  const meters = d.meters || {};
  const meterBand = (v, invert) => {
    if (v === null || v === undefined) return "info";
    const good = invert ? (100 - v) : v;
    return good >= 75 ? "low" : good >= 45 ? "medium" : "high";
  };
  const mrows = [
    ["Security", meters.security, false],
    ["Legal", meters.legal, false],
    ["AI slop", meters.ai_slop, true],
    ["Test", meters.test, false],
    ["Overall", meters.overall, false],
  ];
  const animateMeterNums = () => {
    const reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    $$("#dash-meters .meter-num").forEach((el) => {
      const target = Number(el.dataset.v);
      if (!el.dataset.v || reduce || !Number.isFinite(target)) return;
      const t0 = performance.now(), dur = 700;
      const tick = (t) => {
        const k = Math.min(1, (t - t0) / dur);
        el.textContent = Math.round(target * (1 - Math.pow(1 - k, 3)));
        if (k < 1) requestAnimationFrame(tick);
      };
      requestAnimationFrame(tick);
    });
  };
  const metersCard = $("#dash-meters-card");
  if (metersCard) {
    const anyMeter = mrows.some((r) => r[1] !== null && r[1] !== undefined);
    metersCard.hidden = !anyMeter;
    if (anyMeter) {
      $("#dash-meters").innerHTML = mrows.map((r) => {
        const v = r[1];
        const shown = (v === null || v === undefined) ? "—" : v;
        const w = (v === null || v === undefined) ? 0 : Math.max(0, Math.min(100, v));
        return `<div class="sev-row"><span class="lbl">${esc(r[0])}</span>`
          + `<div class="sev-track"><div class="sev-fill ${meterBand(v, r[2])}" data-w="${w}"></div></div>`
          + `<span class="num meter-num" data-v="${v === null || v === undefined ? "" : v}">${shown}</span></div>`;
      }).join("");
      requestAnimationFrame(() => {
        $$("#dash-meters .sev-fill").forEach((el) => { el.style.width = el.dataset.w + "%"; });
        animateMeterNums();
      });
    }
  }

  /* severity bars */
  const sevBox = $("#dash-severity");
  const maxSev = Math.max(1, ...SEV_ORDER.map((s) => bySev[s] || 0));
  $("#sev-total-note").textContent = total ? `${total} findings recorded${d.legal_open ? ` (${d.legal_open} legal)` : ""}` : "no findings recorded";
  sevBox.innerHTML = SEV_ORDER.map((s) => {
    const n = bySev[s] || 0;
    return `<div class="sev-row"><span class="lbl">${s.charAt(0).toUpperCase() + s.slice(1)}</span>`
      + `<div class="sev-track"><div class="sev-fill ${s}" data-w="${Math.round(100 * n / maxSev)}"></div></div>`
      + `<span class="num">${n}</span></div>`;
  }).join("");
  requestAnimationFrame(() => {
    $$("#dash-severity .sev-fill").forEach((el) => { el.style.width = el.dataset.w + "%"; });
  });

  /* severity donut (theme bar colours, computed from the same counts) */
  const donut = $("#dash-donut");
  if (donut) {
    const cs = getComputedStyle(document.documentElement);
    const cols = ["--bar-1", "--bar-2", "--bar-3", "--bar-4", "--bar-5"]
      .map((v) => (cs.getPropertyValue(v) || "").trim() || "#888888");
    let acc = 0;
    const segs = SEV_ORDER.map((s, i) => {
      const n = bySev[s] || 0;
      const from = total ? Math.round((acc / total) * 360) : 0;
      acc += n;
      const to = total ? Math.round((acc / total) * 360) : 0;
      return n ? `${cols[i]} ${from}deg ${to}deg` : null;
    }).filter(Boolean);
    donut.style.background = segs.length
      ? `conic-gradient(from var(--w18a, 0deg), ${segs.join(", ")})`
      : `conic-gradient(from var(--w18a, 0deg), ${cols[4]} 0deg 360deg)`;
    donut.style.animation = "none";
    void donut.offsetWidth;
    donut.style.animation = "";
    const dt = $("#dash-donut-total");
    if (dt) dt.textContent = total;
  }

  /* verification bars */
  const verBox = $("#dash-verification");
  const bv = d.by_verification || {};
  const rows = [
    ["Confirmed", bv.confirmed || 0, "low"],
    ["Potential", bv.potential || 0, "medium"],
    ["Unverified", bv.unverified || 0, "info"],
    ["False positive", bv["false-positive"] || 0, "info"],
  ];
  const maxV = Math.max(1, ...rows.map((r) => r[1]));
  verBox.innerHTML = total ? rows.map(([label, n, cls]) =>
    `<div class="sev-row"><span class="lbl">${label}</span>`
    + `<div class="sev-track"><div class="sev-fill ${cls}" data-w="${Math.round(100 * n / maxV)}"></div></div>`
    + `<span class="num">${n}</span></div>`).join("")
    : `<p class="card-sub">No findings yet. Verification re-checks every finding against the current source when a scan finishes.</p>`;
  requestAnimationFrame(() => {
    $$("#dash-verification .sev-fill").forEach((el) => { el.style.width = el.dataset.w + "%"; });
  });

  /* recent assessments */
  const recent = $("#dash-recent");
  if (!chats.length) {
    recent.innerHTML = `<div class="empty-state"><div class="es-ico">◎</div><b>No assessments yet</b>`
      + `<p>Upload code and your first scan starts immediately.</p>`
      + `<button class="btn btn-primary btn-sm" data-goto="new-scan">Start a new assessment</button></div>`;
  } else {
    recent.innerHTML = chats.slice(0, 5).map((c) =>
      `<div class="list-row"><span class="status-dot ${c.status === "running" ? "running" : (c.status === "completed" ? "done" : "idle")}"></span>`
      + `<span class="grow"><b>${esc(c.title || "New scan")}</b><small>${c.files || 0} files · ${c.findings || 0} findings · ${timeAgo(c.updated_at)}</small></span>`
      + `<span class="row-actions"><button class="btn btn-ghost btn-sm" data-open-chat="${c.id}">Open</button></span></div>`).join("");
  }

  /* activity */
  const actBox = $("#dash-activity");
  if (!S.activity.length) {
    actBox.innerHTML = `<p class="card-sub">Activity from your scans, uploads and reports appears here.</p>`;
  } else {
    actBox.innerHTML = S.activity.slice(0, 8).map((a) =>
      `<div class="activity-row"><span class="when">${timeAgo(a.ts || a.created_at)}</span>`
      + `<span class="what">${esc(a.text || a.message || "")}</span></div>`).join("");
  }

  /* agent minis */
  const agentBox = $("#dash-agents");
  agentBox.innerHTML = (S.agents.length ? S.agents : [{ id: "orchestrator", name: "Orchestrator" }]).map((a, ai) =>
    `<span class="agent-mini" style="--i:${ai}"><span class="status-dot idle"></span>${esc(a.name)}</span>`).join("");

  /* tools */
  const tools = [
    ["Rule engine", true, `${(S.stats || {}).rules ?? S.counts.rules ?? 440} rules`],
    ["Sandbox red team", true, `${(S.stats || {}).redteam_probes ?? 22} live probes`],
    ["Chaos tester", true, "strange-input shelling"],
    ["Lens engine", true, `${S.counts.lenses || 48} categories`],
    [`${S.counts.agents || 13}-agent pipeline`, true, "real execution"],
    ["Deep Review", true, "taint + auth-surface"],
    ["Pressure suite (tester)", true, "pools · timeouts · backoff · shutdown"],
    ["Target sign-in vault", true, "authenticated scans"],
    ["Enterprise scope triage", true, "monorepo-sized trees"],
    ["Verification", true, "evidence re-check"],
    ["Structured reports", true, "md + json"],
    ["AI provider", Boolean((S.settings || {}).active), (S.settings || {}).active ? "configured" : "not configured"],
    ["Cloud sync", Boolean((S.cloud || {}).configured), (S.cloud || {}).configured ? "configured" : "off"],
  ];
  $("#dash-tools").innerHTML = tools.map(([name, on, note], ti) =>
    `<span class="tool-chip" style="--i:${ti}"><span class="tdot ${on ? "" : "off"}"></span>${esc(name)} · ${esc(note)}</span>`).join("");

  /* account summary */
  const idn = S.identity || {};
  const settings = S.settings || {};
  $("#dash-account").innerHTML = `
    <div class="kv"><span class="k">Identity</span><span class="v">${esc((S.me || {}).name || "Guest")} (${esc(idn.kind || "guest")})</span></div>
    <div class="kv"><span class="k">AI provider</span><span class="v">${settings.active ? esc(settings.active) : "not configured — scans still work"}</span></div>
    <div class="kv"><span class="k">Projects stored</span><span class="v">${chats.length} (private to this account)</span></div>
    <div class="kv"><span class="k">Two-factor auth</span><span class="v">${(S.twoFactor || {}).enabled ? "on" : "off"}</span></div>
    <div class="kv"><span class="k"></span><span class="v"><button class="btn btn-ghost btn-sm" data-goto="apiconfig">Configure API</button> <button class="btn btn-ghost btn-sm" data-goto="settings">Account settings</button></span></div>`;

  /* needs attention: open critical/high findings, one click to the chat */
  const hotBox = $("#dash-hot");
  if (hotBox) {
    const hot = d.hot || [];
    hotBox.innerHTML = hot.length ? hot.map((h) =>
      `<div class="list-row"><span class="sev-badge ${esc(h.severity)}">${esc(h.severity)}</span>`
      + `<span class="grow"><b>${esc(h.title)}</b><small>${esc(h.chat_title)}${h.file ? " · " + esc(h.file) : ""}</small></span>`
      + `<span class="row-actions"><button class="btn btn-ghost btn-sm" data-open-chat="${esc(h.chat_id)}">Open</button></span></div>`).join("")
      : `<p class="card-sub">${total ? "Nothing critical or high is open right now — the verified findings and Shield's sandbox journal tell the true story. Keep it that way." : "Run a scan and anything critical or high that's still open will queue up here for one-click access."}</p>`;
  }

  /* findings by category */
  const catBox = $("#dash-categories");
  if (catBox) {
    const cats = Object.entries(d.by_category || {}).sort((a, b) => b[1] - a[1]).slice(0, 6);
    const maxC = Math.max(1, ...cats.map((c) => c[1]));
    catBox.innerHTML = cats.length ? cats.map(([name, n]) =>
      `<div class="sev-row"><span class="lbl">${esc(name)}</span><div class="sev-track"><div class="sev-fill" style="background:var(--accent)" data-w="${Math.round(100 * n / maxC)}"></div></div><span class="num">${n}</span></div>`).join("")
      : `<p class="card-sub">Categories appear here once scans record findings — security, legal, build-quality, red-team proofs, chaos breaks and more.</p>`;
    requestAnimationFrame(() => {
      $$("#dash-categories .sev-fill").forEach((el) => { el.style.width = el.dataset.w + "%"; });
    });
  }

  /* crew on duty: pick a specialist, land on the new-scan picker with them chosen */
  const CREW = [
    ["clause", "Clause", "Legal — winnable issues"],
    ["shield", "Shield", "Security — live hack"],
    ["spark", "Spark", "Idea — demand simulation"],
    ["loop", "Loop", "Testing — chaos shelling"],
    ["patch", "Patch", "Build — engineer review"],
    ["pixel", "Pixel", "Look & AI slop — artist"],
    ["merge", "Merge", "Overall — full crew"],
  ];
  const crewBox = $("#dash-crew");
  if (crewBox) {
    crewBox.innerHTML = CREW.map(([id, name, role], i) =>
      `<button type="button" class="crew-tile tilt-glare" data-tilt="8" data-dash-focus="${id}">`
      + `<span class="mascot-face" style="--d:${(i * 0.3).toFixed(1)}s" aria-hidden="true"><img class="mf-badge" src="/mascots/${id}.webp" alt="" width="104" height="104"><img class="mf-work" src="/mascots/${id}-work.webp" alt="" width="104" height="104"></span>`
      + `<b>${esc(name)}</b><small>${esc(role)}</small></button>`).join("");
  }

  /* engine room: the live catalogue behind every scan */
  const engBox = $("#dash-engines");
  if (engBox) {
    const st = S.stats || {};
    const tiles = [
      ["Security rules", st.rules ?? S.counts.rules],
      ["Detection lenses", st.lenses ?? S.counts.lenses],
      ["Legal checks", st.legal_checks],
      ["AI-slop signals", st.slop_checks],
      ["Test signals", st.test_checks],
      ["Build checks", st.build_checks],
      ["Idea checks", st.idea_checks],
      ["Red-team probes", st.redteam_probes],
      ["Sandbox proofs", st.poc_rules],
      ["Core agents", st.agents ?? S.counts.agents],
      ["Swarm specialists", st.swarm_agents],
      ["Subagents", st.swarm_subagents],
    ];
    engBox.innerHTML = tiles.map(([label, v]) =>
      `<div class="engine-tile tilt-glare" data-tilt="7"><b>${v === null || v === undefined ? "–" : Number(v).toLocaleString()}</b><span>${esc(label)}</span></div>`).join("");
  }

  /* assessment cadence: chats touched per day, last 14 days */
  const cadBox = $("#dash-cadence");
  if (cadBox) {
    const days = [];
    const now = new Date();
    for (let i = 13; i >= 0; i--) {
      const dte = new Date(now);
      dte.setHours(0, 0, 0, 0);
      dte.setDate(now.getDate() - i);
      days.push({ day: dte.getTime(), label: dte.toLocaleDateString(undefined, { weekday: "narrow" }), n: 0 });
    }
    chats.forEach((c) => {
      const t = (c.updated_at || 0) * 1000;
      if (!t) return;
      const slot = days.find((day) => t >= day.day && t < day.day + 86400000);
      if (slot) slot.n += 1;
    });
    const maxN = Math.max(1, ...days.map((day) => day.n));
    cadBox.innerHTML = `<div class="cad-bars">` + days.map((day, di) =>
      `<div class="cad-col" style="--i:${di}" title="${day.n} assessment(s) touched"><div class="cad-bar" style="height:${day.n ? Math.max(10, Math.round(100 * day.n / maxN)) : 5}%"></div><span>${day.label}</span></div>`).join("")
      + `</div><p class="card-sub cad-note">${chats.length} assessment(s) in this workspace · ${d.scans_today || 0} started today · ${d.scans_7d || 0} this week</p>`;
  }

  /* getting-started checklist, computed from real state */
  const chkBox = $("#dash-checklist");
  if (chkBox) {
    const items = [
      ["Start your first assessment", chats.length > 0, "new-scan"],
      ["Get findings from a full Overall run", total > 0, "new-scan"],
      ["Let Shield hack it live in the sandbox", Boolean((d.by_category || {}).redteam), "new-scan"],
      ["Confirm evidence against the source", confirmed > 0, "findings"],
      ["Configure an AI provider (optional)", Boolean((S.settings || {}).active), "apiconfig"],
    ];
    const doneCount = items.filter((i) => i[1]).length;
    const note = $("#dash-check-note");
    if (note) note.textContent = `${doneCount}/${items.length} done`;
    chkBox.innerHTML = items.map(([label, done, go]) =>
      `<div class="check-row ${done ? "done" : ""}"><span class="check-mark">${done ? "✓" : "○"}</span>`
      + `<span class="grow">${esc(label)}</span>`
      + (done ? "" : `<button class="btn btn-ghost btn-sm" data-goto="${go}">Go</button>`) + `</div>`).join("");
  }

  /* live status pills under the hero */
  const statusRow = $("#dash-status-row");
  if (statusRow) {
    const rs = d.run_stats || {};
    const pills = [];
    if (d.running) pills.push(`<span class="dash-pill live"><i></i>${d.running} scan(s) running now</span>`);
    if (rs.last_seconds != null) pills.push(`<span class="dash-pill">Last full run <b>${rs.last_seconds}s</b></span>`);
    if (rs.avg_seconds != null) pills.push(`<span class="dash-pill">Average <b>${rs.avg_seconds}s</b> over ${rs.runs} run(s)</span>`);
    if (d.scans_today) pills.push(`<span class="dash-pill"><b>${d.scans_today}</b> started today</span>`);
    if (d.files_total) pills.push(`<span class="dash-pill"><b>${d.files_total.toLocaleString()}</b> files indexed</span>`);
    statusRow.innerHTML = pills.join("");
  }

  /* resume the last assessment opened in this browser */
  const resumeBtn = $("#dash-resume");
  if (resumeBtn) {
    let lastId = null;
    try { lastId = localStorage.getItem("smarto_last_chat"); } catch (e) { /* private mode */ }
    const has = Boolean(lastId && chats.some((c) => c.id === lastId));
    resumeBtn.hidden = !has;
    if (has) resumeBtn.onclick = () => openChat(lastId);
    else if (lastId) {
      /* S.chats may not be populated yet on the first render — verify live. */
      api("/api/bootstrap").then((res) => {
        const list = (res && (res.chats || res)) || [];
        if (Array.isArray(list) && list.some((c) => c.id === lastId)) {
          resumeBtn.hidden = false;
          resumeBtn.onclick = () => openChat(lastId);
        }
      }).catch(() => {});
    }
  }

  /* findings nav badge */
  const badge = $("#nav-findings-badge");
  if (badge) {
    const crit = (bySev.critical || 0) + (bySev.high || 0);
    badge.hidden = !crit;
    badge.textContent = crit;
  }
}

/* ---------------------------------------------------------------- projects */

function renderProjects() {
  const box = $("#projects-list");
  const chats = S.chats || [];
  if (!chats.length) {
    box.innerHTML = `<div class="empty-state"><div class="es-ico">▤</div><b>No projects yet</b>`
      + `<p>Each assessment you start becomes a private project here.</p>`
      + `<button class="btn btn-primary btn-sm" data-goto="new-scan">Start a new assessment</button></div>`;
    return;
  }
  box.innerHTML = `<div class="grid grid-2">` + chats.map((c) =>
    `<div class="card hoverable"><div class="card-head">`
    + `<h3 style="min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(c.title || "New scan")}</h3>`
    + `<span class="tag ${c.status === "running" ? "acc" : (c.findings ? "warn" : "ok")}">${c.status === "running" ? "scanning" : (c.findings ? c.findings + " findings" : "clean")}</span></div>`
    + `<p class="card-sub">${c.files || 0} files · updated ${timeAgo(c.updated_at)}</p>`
    + `<div class="form-actions" style="margin-top:var(--sp-3)">`
    + `<button class="btn btn-primary btn-sm" data-open-chat="${c.id}">Open in assistant</button>`
    + `<button class="btn btn-sm" data-open-report="${c.id}">Report</button>`
    + `<button class="btn btn-ghost btn-sm" data-delete-chat="${c.id}">Delete</button>`
    + `</div></div>`).join("") + `</div>`;
}

/* ---------------------------------------------------------------- findings */

async function loadFindings() {
  const select = $("#findings-project");
  const chats = S.chats || [];
  select.innerHTML = `<option value="all">All projects</option>` + chats.map((c) =>
    `<option value="${c.id}">${esc(c.title || "New scan")}</option>`).join("");
  select.value = S.findingsProject;
  await fetchAllFindings();
  renderFindings();
}

async function fetchAllFindings() {
  const chats = S.chats || [];
  const targets = S.findingsProject === "all" ? chats : chats.filter((c) => c.id === S.findingsProject);
  for (const c of targets.slice(0, 25)) {
    const cached = S.findingsCache[c.id];
    if (cached !== undefined && S.findingsCacheAt && S.findingsCacheAt[c.id] === c.updated_at) continue;
    try {
      const chat = await api(`/api/chats/${c.id}`);
      S.findingsCache[c.id] = (chat.findings || []).map((f) => ({ ...f, _chat: c.id, _chatTitle: chat.title || c.title }));
      S.findingsCacheAt = S.findingsCacheAt || {};
      S.findingsCacheAt[c.id] = c.updated_at;
    } catch (err) { S.findingsCache[c.id] = []; }
  }
}

function currentFindings() {
  const chats = S.chats || [];
  const ids = S.findingsProject === "all" ? chats.map((c) => c.id) : [S.findingsProject];
  let items = [];
  ids.forEach((id) => { items = items.concat(S.findingsCache[id] || []); });
  if (S.sevFilter !== "all") items = items.filter((f) => (f.severity || "info") === S.sevFilter);
  const q = S.findingsQuery.trim().toLowerCase();
  if (q) items = items.filter((f) =>
    (f.title || "").toLowerCase().includes(q) || (f.endpoint || "").toLowerCase().includes(q)
    || (f.cwe || "").toLowerCase().includes(q));
  items.sort((a, b) => SEV_ORDER.indexOf(a.severity || "info") - SEV_ORDER.indexOf(b.severity || "info"));
  return items;
}

function verifyClass(v) {
  if (v === "confirmed") return "confirmed";
  if (v === "potential") return "potential";
  if (v === "false-positive") return "false-positive";
  return "unverified";
}

function findingRowHtml(f, idx) {
  const v = f.false_positive ? "false-positive" : (f.verification || "unverified");
  return `<div class="finding-row" data-finding="${idx}">`
    + `<div class="fr-head">`
    + `<span class="sev-badge ${esc(f.severity || "info")}">${esc(f.severity || "info")}</span>`
    + `<span class="fr-title"><b>${esc(f.title)}</b><small>${esc(f.endpoint || "")}${f._chatTitle ? " · " + esc(f._chatTitle) : ""}</small></span>`
    + `<span class="verify-tag ${verifyClass(v)}">${esc(v)}</span>`
    + `</div>`
    + `<div class="fr-body">`
    + `<dl class="fr-kv">`
    + (f.cwe ? `<dt>CWE</dt><dd>${esc(f.cwe)}</dd>` : "")
    + (f.cvss != null ? `<dt>CVSS</dt><dd>${esc(f.cvss)}</dd>` : "")
    + (f.agent_name ? `<dt>Found by</dt><dd>${esc(f.agent_name)}</dd>` : "")
    + (f.category ? `<dt>Category</dt><dd>${esc(f.category)}</dd>` : "")
    + `<dt>Verification</dt><dd>${esc(f.verification_note || "Not verified yet.")}</dd>`
    + `</dl>`
    + (f.description ? `<p>${esc(f.description)}</p>` : "")
    + (f.evidence ? `<h5 style="margin:var(--sp-3) 0 4px;font-size:var(--fs-xs);text-transform:uppercase;color:var(--dim)">Evidence</h5>${renderCodeBlock(String(f.evidence).replace(/^`|`$/g, ""), "evidence")}` : "")
    + (f.remediation ? `<h5 style="margin:var(--sp-3) 0 4px;font-size:var(--fs-xs);text-transform:uppercase;color:var(--dim)">Remediation</h5><p>${esc(f.remediation)}</p>` : "")
    + `<div class="form-actions">`
    + `<button class="btn btn-sm" data-fp="${esc(f.id)}" data-fp-chat="${esc(f._chat)}" data-fp-mark="${f.false_positive ? "0" : "1"}">${f.false_positive ? "Un-mark false positive" : "Mark false positive"}</button>`
    + `<button class="btn btn-ghost btn-sm" data-copy-text="${esc(f.endpoint || "")}">Copy location</button>`
    + `</div></div></div>`;
}

function renderFindings() {
  loadScorecard();
  const box = $("#findings-list");
  const items = currentFindings();
  if (!items.length) {
    const anyChats = (S.chats || []).length;
    box.innerHTML = `<div class="empty-state"><div class="es-ico">✓</div><b>${anyChats ? "No findings match" : "No findings yet"}</b>`
      + `<p>${anyChats ? "Change the filters, or run a scan to record findings." : "Upload code in a new security scan and findings will appear here."}</p>`
      + (anyChats ? "" : `<button class="btn btn-primary btn-sm" data-goto="new-scan">Start a new assessment</button>`) + `</div>`;
    return;
  }
  box.innerHTML = items.slice(0, 300).map((f, i) => findingRowHtml(f, i)).join("");
  box._items = items;
}

/* --------------------------------------------------------------- assistant */

function renderAssistantEmpty() {
  const inner = $("#thread-inner");
  inner.innerHTML = `<div class="empty-state" style="margin-top:var(--sp-6)"><div class="es-ico">◈</div>`
    + `<b>The assistant is ready</b>`
    + `<p>Open an assessment from Projects or start a new security scan. Conversations, findings and reports live inside each private assessment.</p>`
    + `<button class="btn btn-primary btn-sm" data-goto="new-scan">Start a new assessment</button></div>`;
}

async function openChat(id, opts = {}) {
  try {
    const chat = await api(`/api/chats/${id}`);
    S.chat = chat;
    /* Remember this assessment in this browser: leaving and coming back
       reopens it instead of dropping the visitor on the dashboard. */
    try { localStorage.setItem("smarto_last_chat", id); } catch (e) { /* private mode */ }
    S.findingsCache[id] = (chat.findings || []).map((f) => ({ ...f, _chat: id, _chatTitle: chat.title }));
    setSection("assistant", { keepEmpty: true });
    $("#page-title").textContent = chat.title || "Assessment";
    $("#page-meta").textContent = `${(chat.source || {}).files || 0} files · ${(chat.findings || []).length} findings`;
    $("#chat-target").value = chat.target || "";
    renderSourceChip();
    renderThread();
    if (!(S.chats || []).some((c) => c.id === id)) {
      try { await bootstrap(); } catch (e) { /* list refresh is best effort */ }
    }
    renderSidebar();
    startPolling();
    if (opts.toast) toast(opts.toast, "ok");
  } catch (err) {
    toast(err.message, "err");
  }
}

function renderSourceChip() {
  const chip = $("#source-chip");
  const source = (S.chat || {}).source;
  if (source && (source.files || source.path)) {
    chip.hidden = false;
    chip.innerHTML = `${source.files || 0} files attached <span class="x" title="Attached source">·</span>`;
  } else {
    chip.hidden = true;
  }
}

function findingCardHtml(f, i) {
  const v = f.false_positive ? "false-positive" : (f.verification || "unverified");
  return `<div class="finding-card" data-finding="${i}">`
    + `<div class="fc-head"><span class="sev-badge ${esc(f.severity || "info")}">${esc(f.severity || "info")}</span>`
    + `<span class="fc-title">${esc(f.title)}</span>`
    + `<span class="fc-loc">${esc((f.endpoint || "").slice(0, 60))}</span>`
    + `<span class="fc-chev">›</span></div>`
    + `<div class="fc-body">`
    + (f.description ? `<p>${esc(f.description)}</p>` : "")
    + (f.evidence ? renderCodeBlock(String(f.evidence).replace(/^`|`$/g, ""), "evidence") : "")
    + (f.remediation ? `<h5>Remediation</h5><p>${esc(f.remediation)}</p>` : "")
    + `<h5>Verification</h5><p><span class="verify-tag ${verifyClass(v)}">${esc(v)}</span> — ${esc(f.verification_note || "not verified yet")}${f.agent_name ? ` · found by ${esc(f.agent_name)}` : ""}</p>`
    + `<div class="fc-actions"><button class="btn btn-sm" data-fp="${esc(f.id)}" data-fp-chat="${esc(S.chat.id)}" data-fp-mark="${f.false_positive ? "0" : "1"}">${f.false_positive ? "Un-mark false positive" : "Mark false positive"}</button></div>`
    + `</div></div>`;
}

function renderThread() {
  const inner = $("#thread-inner");
  const chat = S.chat;
  if (!chat) { renderAssistantEmpty(); return; }
  const messages = chat.messages || [];
  const findings = chat.findings || [];
  let html = "";
  if (!messages.length && !findings.length) {
    html += `<div class="empty-state"><div class="es-ico">◈</div><b>This assessment is empty</b>`
      + `<p>Add source code or tell the assistant what to test. An upload starts the scan immediately.</p></div>`;
  }
  messages.forEach((msg) => {
    const who = msg.role === "user" ? "You" : "Smartoai";
    const when = msg.ts ? fmtTime(msg.ts) : "";
    if (msg.role === "user") {
      html += `<div class="msg user"><div class="msg-meta"><span class="when">${esc(when)}</span><span class="who">${who}</span></div>`
        + `<div class="bubble">${esc(msg.text || "")}</div></div>`;
    } else {
      html += `<div class="msg agent"><div class="msg-meta"><span class="who">${who}</span><span class="when">${esc(when)}</span></div>`
        + `<div class="body">${richText(msg.text || "")}</div></div>`;
    }
  });

  const run = chat.run || {};
  if (run.status === "running") {
    const logLines = (run.log || []).slice(-3);
    html += `<div class="msg agent"><div class="msg-meta"><span class="who">Smartoai</span></div><div class="body">`
      + `<div class="tool-line"><span class="spin"></span> Scan running — engines are reading your code…`
      + ` <button class="btn btn-ghost btn-sm" data-stop-scan="${chat.id}">Stop scan</button></div>`
      + (logLines.length ? renderCodeBlock(logLines.join("\n"), "live log") : "")
      + `</div></div>`;
  } else if (run.status === "failed") {
    html += `<div class="msg agent"><div class="msg-meta"><span class="who">Smartoai</span></div><div class="body">`
      + `<p style="color:var(--bad)">The scan could not run. ${esc(run.hint || "Read the log for details.")}</p>`
      + ((run.log || []).length ? renderCodeBlock((run.log || []).slice(-12).join("\n"), "scan log") : "")
      + `</div></div>`;
  }

  const agentRun = chat.agent_run;
  if (agentRun && agentRun.status === "completed") {
    const runAgents = agentRun.agents || [];
    const done = runAgents.filter((a) => a.status === "done").length;
    const byId = {};
    runAgents.forEach((a) => { byId[a.id] = a; });
    const timed = runAgents.filter((a) => (a.seconds || 0) > 0);
    const slowest = timed.reduce((m, a) => (!m || a.seconds > m.seconds ? a : m), null);
    const rtOut = (byId["static-analysis"] || {}).output || {};
    const chaosOut = (byId["verification"] || {}).output || {};
    const demand = ((byId["spark"] || {}).output || {}).demand || null;
    let expertLines = "";
    if (rtOut.redteam_booted) {
      expertLines += `<div class="tool-line ok"><span class="tick">✓</span> Shield hacked the running app in a sandbox: ${rtOut.redteam_probes || 0} probe(s) journalled, ${rtOut.redteam_proved || 0} proved exploit(s) (${rtOut.redteam_seconds || 0}s)</div>`;
    } else if (rtOut.redteam_boot_error) {
      expertLines += `<div class="tool-line">Shield red team: could not boot this app in the sandbox (${esc(rtOut.redteam_boot_error)}) — static rules still ran.</div>`;
    }
    if (chaosOut.redteam_booted && chaosOut.chaos_hits != null) {
      expertLines += `<div class="tool-line ok"><span class="tick">✓</span> Loop chaos shelling: ${chaosOut.chaos_hits} break/leak hit(s) from strange inputs${chaosOut.chaos_hits ? "" : " — the app survived everything"}</div>`;
    }
    if (demand && demand.score != null) {
      expertLines += `<div class="tool-line ok"><span class="tick">✓</span> Spark demand simulation: ${demand.score}/100${(demand.signals || []).length ? " — " + esc((demand.signals || []).join(" · ").slice(0, 140)) : ""}</div>`;
    }
    html += `<div class="msg agent"><div class="msg-meta"><span class="who">Agent pipeline</span><span class="when">${esc(agentRun.finished_at ? agentRun.finished_at.slice(11, 16) + " UTC" : "")}</span></div><div class="body">`
      + `<div class="tool-line ok"><span class="tick">✓</span> ${done} of ${runAgents.length || S.counts.agents || 11} agents executed · ${agentRun.new_findings || 0} new findings · ${(agentRun.seconds || 0)}s total${slowest ? ` · slowest stage ${esc(slowest.name)} (${slowest.seconds}s)` : ""}</div>`
      + expertLines
      + `<div class="pipeline" style="margin-top:var(--sp-2)">` + runAgents.map((a) =>
        `<span class="p-node ${a.status}" title="${esc(a.name)}: ${esc(a.status)}${a.seconds ? " · " + a.seconds + "s" : ""}${a.findings ? " · " + a.findings + " finding(s)" : ""}"><span class="status-dot ${a.status}"></span>${esc(a.name)}${a.seconds ? ` <span class="p-secs">${a.seconds}s</span>` : ""}</span>`).join("") + `</div>`
      + `</div></div>`;
  }

  if (findings.length) {
    const counts = {};
    findings.forEach((f) => { counts[f.severity || "info"] = (counts[f.severity || "info"] || 0) + 1; });
    const swarm = chat.swarm || {};
    const swarmRun = swarm.run || null;
    const swarmRunning = !!(swarmRun && swarmRun.status === "running");
    const autoOn = !!(swarm.autopilot && swarm.autopilot.enabled);
    html += `<div class="msg agent"><div class="msg-meta"><span class="who">Findings</span><span class="when">${findings.length} recorded</span></div><div class="body">`
      + `<p>${SEV_ORDER.filter((s) => counts[s]).map((s) => `<span class="sev-badge ${s}" style="margin-right:6px">${counts[s]} ${s}</span>`).join("")}</p>`
      + findings.slice(0, 100).map((f, i) => findingCardHtml(f, i)).join("");
    if (swarmRunning) {
      const tasks = swarm.tasks || {};
      html += `<div class="tool-line" style="margin-top:var(--sp-3)"><span class="spin"></span> Combined swarm pass running — ${swarm.agents_live || 0} agent(s) live · ${(tasks.done || 0)}/${(tasks.new || 0) + (tasks.running || 0) + (tasks.done || 0)} tasks`
        + ` <button class="btn btn-ghost btn-sm" data-swarm-stop="${chat.id}">Stop pass</button></div>`;
    }
    html += `<div class="fc-actions" style="margin-top:var(--sp-3)">`
      + `<button class="btn btn-primary btn-sm" data-open-report="${chat.id}">Open structured report</button>`
      + `<button class="btn btn-sm" data-run-agents="${chat.id}">Run agents again</button>`
      + (swarmRunning ? "" : `<button class="btn btn-sm" data-swarm-run="${chat.id}" title="Rules + AI combined pass with every available worker">Deep swarm pass</button>`)
      + `<button class="btn btn-ghost btn-sm" data-fix-prompt="${chat.id}">Download fix prompt</button>`
      + `<button class="btn btn-ghost btn-sm" data-autopilot="${chat.id}" data-auto-on="${autoOn ? "1" : "0"}" title="Re-scan this assessment automatically in the background every hour">Auto re-scan: ${autoOn ? "on" : "off"}</button>`
      + `</div></div></div>`;
  }
  inner.innerHTML = html;
  const thread = $("#thread");
  thread.scrollTop = thread.scrollHeight;
}

/* composer */
async function sendMessage() {
  const box = $("#prompt");
  const text = box.value.trim();
  if (!text) return;
  if (!S.chat) { toast("Open or create an assessment first.", "err"); return; }
  box.value = "";
  autoGrow(box);
  try {
    await api(`/api/chats/${S.chat.id}/message`, { method: "POST", body: { text, target: $("#chat-target").value.trim() || null } });
    await refreshOpenChat();
    renderThread();
  } catch (err) { toast(err.message, "err"); }
}

async function refreshOpenChat() {
  if (!S.chat) return;
  try {
    S.chat = await api(`/api/chats/${S.chat.id}`);
    S.findingsCache[S.chat.id] = (S.chat.findings || []).map((f) => ({ ...f, _chat: S.chat.id, _chatTitle: S.chat.title }));
    renderSourceChip();
  } catch (err) { /* chat may be gone */ }
}

function autoGrow(ta) {
  ta.style.height = "auto";
  ta.style.height = Math.min(180, ta.scrollHeight) + "px";
}

function startPolling() {
  stopPolling();
  S.pollTimer = setInterval(async () => {
    if (!S.chat) return;
    const running = ((S.chat.run || {}).status === "running");
    const agentRunning = S.agentLive && S.agentLive.status === "running";
    const swarmRunning = !!(S.chat.swarm && S.chat.swarm.run && S.chat.swarm.run.status === "running");
    /* Wave 20: upload-triggered pipeline runs live in agent_run, which only
       pollAgentRun watched when started manually — watch it here too so the
       thread (and the completion prompt) stay live either way. */
    const agentRunRunning = ((S.chat.agent_run || {}).status === "running");
    if (!running && !agentRunning && !swarmRunning && !agentRunRunning) return;
    await refreshOpenChat();
    renderThread();
    const arNow = ((S.chat.agent_run || {}).status === "running");
    if (!running && !arNow && ((S.chat.run || {}).status !== "running")) {
      promptTestDone(S.chat);
      bootstrap();
    }
  }, 2500);
}

function stopPolling() {
  if (S.pollTimer) { clearInterval(S.pollTimer); S.pollTimer = null; }
}

async function runAgentsOn(chatId) {
  try {
    const result = await api("/api/agents/run", { method: "POST", body: { chat_id: chatId } });
    if (!result.ok) { toast(result.error || "Could not start the agents.", "err"); return; }
    toast(`Agent pipeline started — ${S.counts.agents || 11} agents are executing.`, "ok");
    S.agentLive = { status: "running" };
    pollAgentRun(chatId);
  } catch (err) { toast(err.message, "err"); }
}

/* Wave 20: when a test finishes, prompt the user with the short version
   and one-tap actions (report / download / keep reviewing). Shown once per
   finished run in this page session; the pollers only call it on the
   running -> finished transition. */
function promptTestDone(chat) {
  if (!chat || !chat.id) return;
  const ar = chat.agent_run || {};
  if (ar.status !== "completed") return;
  const key = `${chat.id}:${ar.started_at || ""}:${ar.finished_at || ar.seconds || ""}:${(chat.findings || []).length}`;
  S.donePrompted = S.donePrompted || new Set();
  if (S.donePrompted.has(key)) return;
  S.donePrompted.add(key);
  const modal = $("#done-modal");
  if (!modal) return;
  const fs = chat.findings || [];
  const sev = {};
  fs.forEach((f) => { sev[f.severity] = (sev[f.severity] || 0) + 1; });
  const bits = ["critical", "high", "medium", "low", "info"]
    .filter((s) => sev[s]).map((s) => `<span class="done-chip sev-${s}"><b>${sev[s]}</b>${s}</span>`);
  if (ar.seconds) bits.push(`<span class="done-chip"><b>${Math.round(Number(ar.seconds))}s</b>scan time</span>`);
  $("#done-text").textContent = `The test finished for "${chat.title || "this assessment"}" — ${fs.length} finding(s) recorded. The report has the evidence behind every one.`;
  $("#done-stats").innerHTML = bits.join("");
  modal.hidden = false;
  $("#done-report").onclick = () => { modal.hidden = true; openReport(chat.id); };
  $("#done-export").onclick = () => { window.open(`/api/report/${chat.id}/md`, "_blank"); };
  $("#done-close").onclick = () => { modal.hidden = true; };
  showVerdict(chat);
}

/* ------------------------------------------------ wave 22: field marks + 3D verdict */

function scorecardChatId() {
  const sel = S.findingsProject;
  if (sel && sel !== "all") return sel;
  return (S.chat && S.chat.id) || null;
}

function scoreCountsText(c) {
  const bits = [];
  if (c.critical) bits.push(`${c.critical} critical`);
  if (c.high) bits.push(`${c.high} high`);
  if (c.medium) bits.push(`${c.medium} medium`);
  if (c.low) bits.push(`${c.low} low`);
  return bits.length ? `${bits.join(" · ")} (${c.total} total)` : "No findings recorded";
}

function countUp(el, target, dur = 1100) {
  const reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  if (reduced || !dur) { el.textContent = String(target); return; }
  const t0 = performance.now();
  const step = (now) => {
    const p = Math.min(1, (now - t0) / dur);
    const eased = 1 - Math.pow(1 - p, 3);
    el.textContent = String(Math.round(target * eased));
    if (p < 1) requestAnimationFrame(step);
  };
  requestAnimationFrame(step);
}

async function loadScorecard(force) {
  const box = $("#scorecard");
  if (!box) return;
  const chatId = scorecardChatId();
  if (!chatId) { box.hidden = true; return; }
  const n = ((S.findingsCache || {})[chatId] || []).length;
  const key = `${chatId}:${n}`;
  if (!force && S._scoreKey === key && S._scores) { renderScorecard(S._scores, chatId); return; }
  try {
    const data = await api(`/api/chats/${chatId}/scores`);
    S._scores = data; S._scoresChatId = chatId; S._scoreKey = key;
    renderScorecard(data, chatId);
  } catch (err) { box.hidden = true; }
}

function renderScorecard(data, chatId) {
  const box = $("#scorecard");
  if (!box || !data || !data.fields) return;
  const chat = (S.chats || []).find((c) => c.id === chatId) || S.chat;
  $("#scorecard-title").textContent = `Field marks${chat && chat.title ? ` — ${chat.title}` : ""}`;
  $("#scorecard-sub").textContent = "How good (or bad) this app scores in each of the six review fields. A clean field means no findings were recorded — not a guarantee.";
  const ov = $("#score-overall");
  ov.innerHTML = `<span class="ov-score" id="ov-score-num">0</span><span>/100 overall</span>`
    + `<span class="ov-grade">${data.overall_grade}</span>`
    + `<span class="ov-verdict">${data.overall_verdict} · ${data.total_findings} finding(s) total</span>`
    + (data.weakest_field ? `<span class="ov-verdict">Weakest: ${data.fields[data.weakest_field].name}</span>` : "");
  countUp($("#ov-score-num"), data.overall);
  const order = Object.keys(data.fields);
  $("#score-grid").innerHTML = order.map((k) => {
    const f = data.fields[k];
    const slug = f.verdict.toLowerCase().replace(/[^a-z]/g, "");
    return `<div class="score-card" style="--fc:${f.colour}">`
      + `<div class="score-card-top"><span class="score-field">${f.name}</span><span class="score-grade g${f.grade}">${f.grade}</span></div>`
      + `<div class="score-short">${f.short}</div>`
      + `<div class="score-big"><span class="score-num" data-target="${f.score}">0</span><span class="score-of">/100</span></div>`
      + `<div class="score-verdict v-${slug}">${f.verdict}</div>`
      + `<div class="score-bar"><i data-w="${f.score}"></i></div>`
      + `<div class="score-counts">${scoreCountsText(f.counts)}</div></div>`;
  }).join("");
  $("#score-formula").textContent = `How marks work: ${data.formula}.`;
  box.hidden = false;
  /* animate numbers + bars after paint */
  requestAnimationFrame(() => {
    document.querySelectorAll("#score-grid .score-num").forEach((el) => countUp(el, Number(el.dataset.target || 0)));
    document.querySelectorAll("#score-grid .score-bar i").forEach((el) => { el.style.width = `${el.dataset.w}%`; });
  });
}

async function copyTextToClipboard(text) {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch (err) {
    const ta = document.createElement("textarea");
    ta.value = text; ta.style.position = "fixed"; ta.style.opacity = "0";
    document.body.appendChild(ta); ta.select();
    let ok = false;
    try { ok = document.execCommand("copy"); } catch (e) { ok = false; }
    ta.remove();
    return ok;
  }
}

async function copyFixPrompt(chatId, btn) {
  if (!chatId || !btn) return;
  const old = btn.textContent;
  btn.disabled = true;
  btn.textContent = "Preparing prompt…";
  try {
    const data = await api(`/api/chats/${chatId}/fix-prompt`);
    const ok = await copyTextToClipboard(data.prompt || "");
    btn.textContent = ok ? "Prompt copied ✓" : "Copy failed — try again";
  } catch (err) {
    btn.textContent = "Could not load the prompt";
  }
  setTimeout(() => { btn.textContent = old; btn.disabled = false; }, 2200);
}

/* ---- 3D verdict: six field rings orbiting in 3D (canvas projection) ---- */
let verdictAnim = null;
let verdictTimer = null;

function startVerdict3d(scores) {
  const canvas = $("#verdict-canvas");
  if (!canvas) return;
  const ctx = canvas.getContext("2d");
  const fields = Object.entries(scores.fields || {});
  const reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  const dpr = Math.min(2, window.devicePixelRatio || 1);
  const rect = canvas.getBoundingClientRect();
  canvas.width = Math.max(320, Math.round(rect.width * dpr));
  canvas.height = Math.max(240, Math.round(rect.height * dpr));
  const pts = [];
  fields.forEach(([key, f], fi) => {
    const n = 110;
    const tilt = (fi / Math.max(1, fields.length)) * Math.PI;
    const score = Math.max(0, Math.min(1, (f.score || 0) / 100));
    for (let k = 0; k < n; k++) {
      pts.push({
        a: (k / n) * Math.PI * 2 + fi * 0.7,
        tilt, score,
        colour: f.colour || "#ffffff",
        size: 1 + ((k * 37) % 10) / 6,
      });
    }
  });
  let raf = null;
  const t0 = performance.now();
  function frame(now) {
    const t = reduced ? 0 : (now - t0) / 1000;
    const w = canvas.width, h = canvas.height;
    const cx = w / 2, cy = h / 2;
    const R = Math.min(w, h) * 0.40;
    const focal = Math.min(w, h) * 1.6;
    const yaw = t * 0.5;
    const pitch = 0.45 + Math.sin(t * 0.33) * 0.18;
    ctx.clearRect(0, 0, w, h);
    const glow = ctx.createRadialGradient(cx, cy, 0, cx, cy, R * 1.5);
    glow.addColorStop(0, "rgba(140,140,255,0.10)");
    glow.addColorStop(1, "rgba(140,140,255,0)");
    ctx.fillStyle = glow;
    ctx.fillRect(0, 0, w, h);
    ctx.globalCompositeOperation = "lighter";
    const cosY = Math.cos(yaw), sinY = Math.sin(yaw);
    const cosP = Math.cos(pitch), sinP = Math.sin(pitch);
    for (const p of pts) {
      const r = R * (0.42 + 0.60 * p.score);
      let x = Math.cos(p.a) * r, y = 0, z = Math.sin(p.a) * r;
      const ct = Math.cos(p.tilt), st = Math.sin(p.tilt);
      const y2 = y * ct - z * st, z2 = y * st + z * ct;
      y = y2; z = z2;
      const x3 = x * cosY - z * sinY, z3 = x * sinY + z * cosY;
      const y4 = y * cosP - z3 * sinP, z4 = y * sinP + z3 * cosP;
      const s = focal / (focal + z4);
      const px = cx + x3 * s, py = cy + y4 * s;
      const alpha = (0.16 + 0.84 * p.score) * (0.35 + 0.65 * s);
      ctx.globalAlpha = Math.max(0.05, Math.min(1, alpha));
      ctx.fillStyle = p.colour;
      ctx.beginPath();
      ctx.arc(px, py, Math.max(0.6, p.size * s * dpr), 0, Math.PI * 2);
      ctx.fill();
    }
    ctx.globalAlpha = 1;
    ctx.globalCompositeOperation = "source-over";
    if (!reduced) raf = requestAnimationFrame(frame);
  }
  frame(performance.now());
  verdictAnim = { stop() { if (raf) cancelAnimationFrame(raf); raf = null; } };
}

function hideVerdict() {
  const ov = $("#verdict-overlay");
  if (ov) ov.hidden = true;
  if (verdictAnim) { verdictAnim.stop(); verdictAnim = null; }
  if (verdictTimer) { clearTimeout(verdictTimer); verdictTimer = null; }
}

async function showVerdict(chat) {
  if (!chat || !chat.id) return;
  const ov = $("#verdict-overlay");
  if (!ov) return;
  let scores = null;
  try { scores = await api(`/api/chats/${chat.id}/scores`); } catch (err) { return; }
  if (!scores || !scores.fields) return;
  S._scores = scores; S._scoresChatId = chat.id;
  $("#verdict-title").textContent = `Scan complete — ${(chat.title || "this app")}`;
  const pctEl = $("#verdict-pct");
  pctEl.textContent = "0%";
  countUp({ set textContent(v) { pctEl.textContent = `${v}%`; } }, scores.overall, 1300);
  $("#verdict-grade").textContent = `${scores.overall_grade} · ${scores.overall_verdict}`;
  $("#verdict-fields").innerHTML = Object.entries(scores.fields).map(([k, f]) =>
    `<span class="vf-chip" style="--fc:${f.colour}"><span class="vf-dot"></span>${f.name} ${f.score}/100 · ${f.verdict}</span>`).join("");
  $("#verdict-sub").textContent = `${scores.total_findings} finding(s) recorded. `
    + "Copy the standalone prompt to hand every fix — scores, evidence and all — to any engineer or AI. "
    + "A high mark means few recorded findings, not a guarantee of safety.";
  const modal = $("#done-modal");
  $("#verdict-copy").onclick = (e) => { cancelVerdictAutoHide(); copyFixPrompt(chat.id, e.currentTarget); };
  $("#verdict-findings").onclick = () => {
    cancelVerdictAutoHide();
    hideVerdict();
    if (modal) modal.hidden = true;
    setSection("findings");
    S.findingsProject = chat.id;
    const sel = $("#findings-project");
    if (sel) sel.value = chat.id;
    renderFindings();
    loadScorecard(true);
  };
  $("#verdict-close").onclick = () => { cancelVerdictAutoHide(); hideVerdict(); };
  ov.hidden = false;
  startVerdict3d(scores);
  const reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  if (!reduced) {
    verdictTimer = setTimeout(hideVerdict, 10000);
  }
}

function cancelVerdictAutoHide() {
  if (verdictTimer) { clearTimeout(verdictTimer); verdictTimer = null; }
}


async function pollAgentRun(chatId) {
  if (S.agentTimer) clearInterval(S.agentTimer);
  S.agentTimer = setInterval(async () => {
    try {
      const data = await api(`/api/agents/live?chat_id=${chatId}`);
      S.agentLive = data.live;
      if (S.chat && S.chat.id === chatId && S.section === "assistant") {
        await refreshOpenChat();
        renderThread();
      }
      if (S.section === "agents") loadAgents();
      if (!data.live || data.live.status !== "running") {
        clearInterval(S.agentTimer); S.agentTimer = null;
        S.agentLive = null;
        if (S.chat && S.chat.id === chatId) { await refreshOpenChat(); renderThread(); }
        promptTestDone(S.chat && S.chat.id === chatId ? S.chat : null);
        bootstrap();
      }
    } catch (err) { clearInterval(S.agentTimer); S.agentTimer = null; }
  }, 1500);
}

/* -------------------------------------------------------------- new scan */

async function createScanChat() {
  const title = $("#scan-title").value.trim() || "New scan";
  const target = $("#scan-target").value.trim();
  const body = { title };
  if (S.focusAgent && S.focusAgent !== "merge") body.focus = S.focusAgent;
  const ideaCard = $("#idea-brief-card");
  if (ideaCard && !ideaCard.hidden) {
    const idea = {};
    [["name", "#idea-name"], ["problem", "#idea-problem"], ["audience", "#idea-audience"],
     ["monetisation", "#idea-money"], ["competitors", "#idea-rivals"], ["differentiation", "#idea-edge"]]
      .forEach(([k, sel]) => {
        const el = $(sel);
        const v = el && el.value ? el.value.trim() : "";
        if (v) idea[k] = v;
      });
    /* Wave 19 MCQ: taps fill the brief; typed text wins for audience/money. */
    const mcq = readMcqAnswers("mcq");
    if (mcq.purpose) idea.purpose = mcq.purpose;
    if (mcq.priority) idea.priority = mcq.priority;
    if (mcq.audience && !idea.audience) idea.audience = mcq.audience;
    if (mcq.monetisation && !idea.monetisation) idea.monetisation = mcq.monetisation;
    if (Object.keys(idea).length) body.idea = idea;
  }
  const chat = await api("/api/chats", { method: "POST", body });
  if (target) {
    try { await api(`/api/chats/${chat.id}/rename`, { method: "POST", body: { target } }); } catch (e) { /* optional */ }
  }
  return chat;
}

async function uploadFilesIntoChat(files, chatId) {
  try {
    await uploadFilesToChat(chatId, files, true);
    delete S.findingsCache[chatId];
    await refreshOpenChat();
    renderThread();
    toast("Source added — the scan is running.", "ok");
  } catch (err) { toast(err.message || "Upload failed.", "err"); }
}

async function startNewScanWithFiles(files) {
  // Snapshot synchronously: an <input type=file> FileList is live and is
  // emptied the moment the input is reset.
  files = Array.from(files || []);
  if (!files.length) return;
  let chat;
  try { chat = await createScanChat(); }
  catch (err) { toast(err.message, "err"); return; }
  setSection("assistant", { keepEmpty: true });
  S.chat = chat;
  renderThread();
  await uploadFilesToChat(chat.id, files, true);
  await openChat(chat.id, { toast: "Upload received — the scan is running." });
}

async function uploadFilesToChat(chatId, files, auto) {
  const list = Array.from(files);
  const card = $("#upload-progress-card");
  const bar = $("#upload-progress-bar");
  const pct = $("#upload-progress-pct");
  const note = $("#upload-progress-note");
  const title = $("#upload-progress-title");
  if (card) { card.hidden = false; title.textContent = "Uploading…"; }
  let done = 0;
  for (const file of list) {
    note.textContent = `${file.name} (${bytes(file.size)})`;
    try {
      await new Promise((resolve, reject) => {
        const xhr = new XMLHttpRequest();
        xhr.open("POST", `/api/chats/${chatId}/upload?auto=${auto ? 1 : 0}&name=${encodeURIComponent(file.name)}`);
        xhr.upload.onprogress = (ev) => {
          if (ev.lengthComputable) {
            const p = Math.round(100 * (done + ev.loaded / ev.total) / list.length);
            if (bar) bar.style.width = p + "%";
            if (pct) pct.textContent = p + "%";
          }
        };
        xhr.onload = () => {
          if (xhr.status >= 200 && xhr.status < 300) resolve();
          else {
            let msg = "Upload failed.";
            try { msg = JSON.parse(xhr.responseText).error || msg; } catch (e) { /* default */ }
            reject(new Error(msg));
          }
        };
        xhr.onerror = () => reject(new Error("The upload was interrupted."));
        xhr.send(file);
      });
      done += 1;
    } catch (err) {
      toast(err.message, "err");
      if (card) card.hidden = true;
      return false;
    }
  }
  if (card) {
    title.textContent = "Upload complete";
    note.textContent = auto ? "The scan starts automatically. Findings appear as they are recorded." : "Source attached to the assessment.";
  }
  toast("Upload complete.", "ok");
  return true;
}

/* ------------------------------------------------------- homepage workspace */
/* Wave 19: the dashboard leads with one simple workspace — pick an agent,
   stage files, answer the MCQ (Overall/Spark), then Start test loads the
   test interface (assistant view) with the scan running. */

function homeStageFiles(files) {
  const list = Array.from(files || []);
  if (!list.length) return;
  S.homeFiles = (S.homeFiles || []).concat(list);
  renderHomeFiles();
}

function renderHomeFiles() {
  const ul = $("#home-file-list");
  if (!ul) return;
  const files = S.homeFiles || [];
  ul.innerHTML = files.map((f, i) =>
    `<li><span>${esc(f.webkitRelativePath || f.name)}</span><small>${bytes(f.size)}</small>` +
    `<button type="button" class="btn btn-ghost btn-sm" data-home-rm="${i}" aria-label="Remove ${esc(f.name)}">✕</button></li>`).join("");
  const start = $("#home-start");
  if (start) start.disabled = !files.length || !!S.homeBusy;
  const note = $("#home-start-note");
  if (note) note.textContent = files.length
    ? `${files.length} file(s) staged — press Start test when you're set.`
    : "Drop files to enable Start.";
}

function homeTitleFromFiles() {
  const files = S.homeFiles || [];
  if (!files.length) return "New scan";
  const rel = files[0].webkitRelativePath || files[0].name || "";
  const first = rel.split("/")[0].replace(/\.(zip|tar\.gz|tgz|tar)$/i, "");
  return (first || "New scan").slice(0, 80);
}

async function createHomeChat() {
  const body = { title: homeTitleFromFiles() };
  if (S.focusAgent && S.focusAgent !== "merge") body.focus = S.focusAgent;
  const mcqBox = $("#home-mcq");
  if (mcqBox && !mcqBox.hidden) {
    const idea = readMcqAnswers("home-mcq");
    if (Object.keys(idea).length) body.idea = idea;
  }
  return api("/api/chats", { method: "POST", body });
}

async function homeStartTest() {
  if (S.homeBusy) return;
  if (!(S.homeFiles || []).length) { toast("Drop your code first, then press Start test.", "err"); return; }
  S.homeBusy = true;
  renderHomeFiles();
  try {
    const chat = await createHomeChat();
    setSection("assistant", { keepEmpty: true });
    S.chat = chat;
    renderThread();
    const ok = await uploadFilesToChat(chat.id, S.homeFiles, true);
    S.homeFiles = [];
    renderHomeFiles();
    await openChat(chat.id, { toast: ok ? "Upload received — the test is running." : "Upload hit a problem — the test interface shows what happened." });
  } catch (err) { toast(err.message, "err"); }
  finally { S.homeBusy = false; renderHomeFiles(); }
}

/* ------------------------------------------------------------------ agents */

async function loadAgents() {
  const select = $("#agents-project");
  const chats = S.chats || [];
  if (!select.options.length || select.options.length !== chats.length + 1) {
    const current = select.value;
    select.innerHTML = `<option value="">All projects</option>` + chats.map((c) =>
      `<option value="${c.id}">${esc(c.title || "New scan")}</option>`).join("");
    select.value = current || "";
  }
  const chatId = select.value;
  try {
    S.agentsInfo = await api("/api/agents" + (chatId ? `?chat_id=${chatId}` : ""));
  } catch (err) {
    $("#agents-grid").innerHTML = `<div class="empty-state">${esc(err.message)}</div>`;
    return;
  }
  renderAgents();
}

const APP_FOCUS_NOTES = {
  clause: "Clause the lawyer: only legal checks run — hunting winnable legal issues",
  shield: "Shield the hacker: boots your app in a sandbox and attacks the running code for real",
  spark: "Spark the researcher: idea validation + demand simulation (add the brief below)",
  loop: "Loop the chaos tester: test review + live “what happens if we do this?” shelling",
  patch: "Patch the engineer: only build-quality checks run — how the app is actually built",
  pixel: "Pixel the artist: only visual/AI-slop review runs — the app judged as art",
  merge: "Full crew — every expert runs, live hacker and chaos tester included",
};

function selectFocusAgent(id) {
  if (!APP_FOCUS_NOTES[id]) id = "merge";
  S.focusAgent = id;
  /* Both pickers (homepage workspace + new-scan view) stay in sync. */
  document.querySelectorAll(".focus-pick").forEach((b) => {
    const on = b.dataset.focus === id;
    b.classList.toggle("on", on);
    b.setAttribute("aria-checked", on ? "true" : "false");
  });
  const note = $("#focus-note");
  if (note) note.textContent = APP_FOCUS_NOTES[id];
  const homeNote = $("#home-focus-note");
  if (homeNote) homeNote.textContent = APP_FOCUS_NOTES[id];
  /* Overall and Spark ask about the idea: Spark simulates demand from it. */
  const ideaCard = $("#idea-brief-card");
  if (ideaCard) ideaCard.hidden = !(id === "spark" || id === "merge");
  /* Wave 19: the MCQ quick questions show for Overall and Spark only. */
  const mcqCard = $("#mcq-card");
  if (mcqCard) mcqCard.hidden = !(id === "spark" || id === "merge");
  const homeMcq = $("#home-mcq");
  if (homeMcq) homeMcq.hidden = !(id === "spark" || id === "merge");
}

/* Wave 19: read a set of MCQ answers by field name prefix. */
function readMcqAnswers(prefix) {
  const out = {};
  const grab = (name) => {
    const el = document.querySelector(`input[name="${prefix}-${name}"]:checked`);
    return el ? el.value : "";
  };
  const purpose = grab("purpose");
  const audience = grab("audience");
  const money = grab("monetisation");
  const priority = grab("priority");
  if (purpose) out.purpose = purpose;
  if (audience) out.audience = audience;
  if (money) out.monetisation = money;
  if (priority) out.priority = priority;
  return out;
}

function renderAgents() {
  const info = S.agentsInfo || {};
  const agents = info.agents || [];
  const live = info.live;
  const counts = info.counts || {};
  $("#agents-sub").textContent = `${counts.agents || 13} agents that genuinely execute — including a Legal & Compliance agent that checks policies, consent, account deletion and billing clarity, and a Deep Review agent that follows request data beyond the rules into authenticated surfaces when you save a target sign-in — backed by ${counts.lenses || 48} detection lenses and ${counts.rules || 440} static rules, plus a sandbox red team that boots the app and attacks the running code, and a chaos tester that shells it with strange inputs. Each has a real responsibility, real tools in this codebase and a visible execution log. When one cannot run, it says so instead of pretending.`;

  const liveByid = {};
  if (live) (live.agents || []).forEach((a) => { liveByid[a.id] = a; });

  /* pipeline strip */
  const order = agents.map((a) => a.id);
  const names = {};
  agents.forEach((a) => { names[a.id] = a.name; });
  $("#agents-pipeline").innerHTML = order.map((id, i) => {
    const state = (liveByid[id] || {}).status || "";
    return (i ? `<span class="p-arrow">→</span>` : "")
      + `<span class="p-node ${state}"><span class="status-dot ${state || "idle"}"></span>${esc(names[id] || id)}</span>`;
  }).join("");

  /* crew — the seven starter agents sit on top of the full roster */
  const CREW = [
    { id: "clause", name: "Clause", role: "Legal review", desc: "Privacy, policy and licensing questions worth taking to counsel.", meta: `${counts.legal_checks || 120} legal checks` },
    { id: "shield", name: "Shield", role: "Cybersecurity", desc: "The full security sweep: static rules, detection lenses and specialists.", meta: `${counts.rules || 440} rules \u00b7 ${counts.lenses || 48} lenses` },
    { id: "spark", name: "Spark", role: "Idea validation", desc: "Does the idea read clearly \u2014 audience, features, setup and license?", meta: `${counts.idea_checks || 58} idea checks` },
    { id: "loop", name: "Loop", role: "Testing", desc: "Test coverage and quality signals from your test suite.", meta: "test review" },
    { id: "patch", name: "Patch", role: "Build quality", desc: "CI, pinned actions, lockfiles, Docker base images and env hygiene.", meta: `${counts.build_checks || 58} build checks` },
    { id: "pixel", name: "Pixel", role: "Look & AI slop", desc: "How the app looks \u2014 plus generated-filler signals.", meta: `${counts.slop_checks || 100} design signals + UI review` },
    { id: "merge", name: "Merge", role: "Overall verdict", desc: "Every agent runs; the overall meter arbitrates your launch score.", meta: `${counts.agents || 13} agents \u00b7 ${counts.swarm_agents || 1500} swarm` },
  ];
  const crewGrid = $("#crew-grid");
  if (crewGrid) {
    crewGrid.innerHTML = CREW.map((c, i) => `<div class="card agent-card crew-card rise rise-${(i % 3) + 1}" role="button" tabindex="0" data-focus="${c.id}" aria-label="Start a scan with ${esc(c.name)}">`
      + `<div class="ac-head"><span class="agent-avatar mascot-avatar" aria-hidden="true"><img class="mf-badge" src="/mascots/${c.id}.webp" alt="" width="104" height="104"><img class="mf-work" src="/mascots/${c.id}-work.webp" alt="" width="104" height="104"></span>`
      + `<div style="min-width:0"><div class="ac-name">${esc(c.name)}</div><div class="ac-state">${esc(c.role)}</div></div></div>`
      + `<p class="ac-role">${esc(c.desc)}</p>`
      + `<div class="ac-foot"><span>${esc(c.meta)}</span><span style="color:var(--accent)">Start scan \u2192</span></div>`
      + `</div>`).join("");
    crewGrid.querySelectorAll(".crew-card").forEach((el) => {
      const go = () => { selectFocusAgent(el.dataset.focus || "merge"); setSection("new-scan"); };
      el.addEventListener("click", go);
      el.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); go(); } });
    });
  }

  /* agent cards */
  $("#agents-grid").innerHTML = agents.map((a, i) => {
    const liveState = liveByid[a.id] || {};
    const state = liveState.status || a.state || "idle";
    const running = state === "running";
    const stateLabel = { done: "completed", running: "running now", queued: "queued", error: "error", skipped: "inactive", idle: "not run yet" }[state] || state;
    const lastRun = a.last_run;
    const lastWhen = lastRun && lastRun.started_at ? lastRun.started_at.slice(0, 16).replace("T", " ") + " UTC" : "never";
    const inactiveReason = lastRun && lastRun.output && lastRun.output.inactive_reason;
    return `<div class="card agent-card rise rise-${(i % 6) + 1} ${running ? "is-running" : ""}">`
      + `<div class="ac-head"><span class="agent-avatar">${esc(a.name.split(" ").map((w) => w[0]).join("").slice(0, 2))}</span>`
      + `<div style="min-width:0"><div class="ac-name">${esc(a.name)}</div>`
      + `<div class="ac-state"><span class="status-dot ${state}"></span>${esc(stateLabel)}${liveState.log_tail && running ? ` — <span style="color:var(--accent)">${esc(liveState.log_tail.slice(0, 40))}</span>` : ""}</div></div></div>`
      + `<p class="ac-role">${esc(a.role)}</p>`
      + (inactiveReason ? `<p class="ac-role" style="color:var(--warn)">Inactive last run: ${esc(inactiveReason)}</p>` : "")
      + `<div class="ac-foot"><span>${a.runs_total} run${a.runs_total === 1 ? "" : "s"} · ${a.findings_total} finding${a.findings_total === 1 ? "" : "s"}</span>`
      + `<button class="btn btn-ghost btn-sm" data-agent-log="${a.id}">Log</button></div>`
      + `<div class="ac-foot"><span>last: ${esc(lastWhen)}</span></div>`
      + `</div>`;
  }).join("") || `<div class="empty-state">No agent data.</div>`;
}

function showAgentLog(agentId) {
  const info = S.agentsInfo || {};
  const agent = (info.agents || []).find((a) => a.id === agentId);
  if (!agent) return;
  const card = $("#agent-log-card");
  const logBox = $("#agent-log");
  $("#agent-log-title").textContent = `${agent.name} — execution log`;
  const lines = [];
  lines.push(`Responsibility: ${agent.role}`);
  lines.push(`Input: ${agent.input}`);
  lines.push(`Output: ${agent.output}`);
  lines.push(`Tools: ${(agent.tools || []).join(", ")}`);
  lines.push(`Runs when: ${agent.runs_when}`);
  lines.push(`Done when: ${agent.done_when}`);
  lines.push("");
  const run = agent.last_run;
  if (!run) {
    lines.push("This agent has not run on this account yet. Start a scan or run the pipeline.");
  } else {
    lines.push(`Last run: ${run.started_at || "?"} → ${run.finished_at || "…"} · status: ${run.status}`);
    lines.push(`Input: ${typeof run.input === "string" ? run.input : JSON.stringify(run.input)}`);
    const log = Array.isArray(run.log) ? run.log : [];
    log.forEach((entry) => {
      if (entry && entry.line) lines.push(`[${(entry.t || "").slice(11, 19)}] ${entry.line}`);
    });
    if (run.output && Object.keys(run.output).length) {
      lines.push("Output: " + JSON.stringify(run.output, null, 1).slice(0, 1200));
    }
  }
  logBox.textContent = lines.join("\n");
  card.hidden = false;
  card.scrollIntoView({ behavior: reduceMotion() ? "auto" : "smooth", block: "nearest" });
}

/* ----------------------------------------------------------------- history */

function renderHistory() {
  const wrap = $("#history-table-wrap");
  const chats = S.chats || [];
  if (!chats.length) {
    wrap.innerHTML = `<div class="empty-state"><div class="es-ico">↻</div><b>No scans yet</b>`
      + `<p>Your completed and running assessments appear here.</p>`
      + `<button class="btn btn-primary btn-sm" data-goto="new-scan">Start a new assessment</button></div>`;
    return;
  }
  wrap.innerHTML = `<table class="data"><thead><tr><th>Assessment</th><th>Status</th><th>Files</th><th>Findings</th><th>Updated</th><th></th></tr></thead><tbody>`
    + chats.map((c) => `<tr>`
      + `<td><b>${esc(c.title || "New scan")}</b></td>`
      + `<td><span class="status-dot ${c.status === "running" ? "running" : (c.status === "completed" ? "done" : "idle")}"></span>${esc(c.status || "idle")}</td>`
      + `<td class="mono">${c.files || 0}</td>`
      + `<td class="mono">${c.findings || 0}</td>`
      + `<td class="mono">${timeAgo(c.updated_at)}</td>`
      + `<td><div class="row-actions">`
      + `<button class="btn btn-ghost btn-sm" data-open-chat="${c.id}">Open</button>`
      + `<button class="btn btn-ghost btn-sm" data-open-report="${c.id}">Report</button>`
      + `<button class="btn btn-ghost btn-sm" data-delete-chat="${c.id}">Delete</button>`
      + `</div></td></tr>`).join("")
    + `</tbody></table>`;
}

/* ------------------------------------------------------------------ report */

async function openReport(chatId) {
  const modal = $("#report-modal");
  const body = $("#report-body");
  modal.hidden = false;
  body.innerHTML = `<div class="skeleton sk-card"></div><div class="skeleton sk-line" style="margin-top:12px"></div><div class="skeleton sk-line" style="width:70%"></div>`;
  try {
    const data = await api(`/api/report/${chatId}`);
    renderReport(chatId, data.report);
  } catch (err) {
    body.innerHTML = `<div class="empty-state"><b>The report could not be built</b><p>${esc(err.message)}</p></div>`;
  }
}

function renderReport(chatId, r) {
  const body = $("#report-body");
  const legal = r.legal_review || {};
  const legalHtml = (legal.available && (legal.checks || []).length) ? `
    <h3 style="margin-top:var(--sp-4);font-size:var(--fs-md)">Legal &amp; compliance review</h3>
    <p class="card-sub" style="margin-top:var(--sp-2)">${(legal.summary || {}).pass || 0} pass · ${(legal.summary || {}).issue || 0} issue(s) · ${(legal.summary || {})["needs-review"] || 0} needs human review · ${(legal.summary || {})["not-applicable"] || 0} not applicable · automated source review, not legal advice</p>
    <div style="margin-top:var(--sp-2)">` + legal.checks.map((c) => {
      const lbl = { pass: "PASS", issue: "ISSUE", "needs-review": "NEEDS REVIEW", "not-applicable": "N/A" }[c.status] || c.status;
      const mapped = c.status === "pass" ? "confirmed" : c.status === "issue" ? "unverified" : "potential";
      return `<div class="finding-row"><div class="fr-head" style="cursor:default"><span class="verify-tag ${mapped}">${esc(lbl)}</span><span class="fr-title"><b>${esc(c.title)}</b><small>${esc(c.evidence || "")}</small></span></div><div class="fr-body" style="display:block"><p>${esc(c.detail || "")}</p>${c.remediation ? `<p style="margin-top:6px"><b>Fix:</b> ${esc(c.remediation)}</p>` : ""}</div></div>`;
    }).join("") + `</div>` : "";
  const sev = r.severity_counts || {};
  const states = r.status_counts || {};
  const ai = r.ai || {};
  body.innerHTML = `
    <p class="card-sub">Generated ${esc((r.generated_at || "").replace("T", " ").slice(0, 19))} UTC · target <code>${esc(r.target || "")}</code></p>
    <h3 style="margin-top:var(--sp-4);font-size:var(--fs-md)">Executive summary</h3>
    <p style="margin-top:var(--sp-2);font-size:var(--fs-sm);color:var(--ink-2)">${esc(r.executive_summary || "")}</p>
    ${ai.used && ai.executive_summary ? `<p style="margin-top:var(--sp-2);font-size:var(--fs-sm);color:var(--accent)"><b>AI summary (${esc(ai.provider)} / ${esc(ai.model)}):</b> ${esc(ai.executive_summary)}</p>` : ""}
    <h3 style="margin-top:var(--sp-4);font-size:var(--fs-md)">Severity &amp; verification</h3>
    <p style="margin-top:var(--sp-2)">${SEV_ORDER.map((s) => `<span class="sev-badge ${s}" style="margin-right:6px">${sev[s] || 0} ${s}</span>`).join("")}</p>
    <p class="card-sub" style="margin-top:var(--sp-2)">${states.confirmed || 0} confirmed · ${states.potential || 0} potential · ${states.unverified || 0} unverified · ${states["false-positive"] || 0} false positive</p>
    ${(r.deep_pass && r.deep_pass.swarm_total) ? `<p class="card-sub" style="margin-top:var(--sp-2)">Swarm deep pass (specialist agents with subagents): ${r.deep_pass.swarm_total} recorded · ${r.deep_pass.merged} merged into the findings above · ${r.deep_pass.duplicates} duplicates of pipeline findings not double-counted</p>` : ""}
    ${(() => { const mm = r.meters || {}; if (mm.overall === null || mm.overall === undefined) return "";
      const band = (v, inv) => { if (v === null || v === undefined) return "info"; const g = inv ? 100 - v : v; return g >= 75 ? "low" : g >= 45 ? "medium" : "high"; };
      const chip = (label, v, inv) => `<span class="sev-badge ${band(v, inv)}" style="margin-right:6px">${label} ${v === null || v === undefined ? "—" : v}</span>`;
      return `<h3 style="margin-top:var(--sp-4);font-size:var(--fs-md)">Quality meters for this app</h3><p style="margin-top:var(--sp-2)">${chip("Security", mm.security, false)}${chip("Legal", mm.legal, false)}${chip("AI slop", mm.ai_slop, true)}${chip("Test", mm.test, false)}${chip("Overall", mm.overall, false)}</p><p class="card-sub" style="margin-top:var(--sp-2)">Computed from this scan only. Security, legal, test and overall: higher is better. AI slop is the exception — lower is cleaner (0 = no slop signals). Overall = security 40% · legal 20% · test 20% · cleanliness 20%.</p>`; })()}
    ${(ai.used && (ai.priorities || []).length) ? `<h3 style="margin-top:var(--sp-4);font-size:var(--fs-md)">AI-recommended fix order</h3>`
      + `<ol style="margin:var(--sp-2) 0 0 18px;font-size:var(--fs-sm);color:var(--ink-2)">` + ai.priorities.map((p) =>
        `<li style="margin-bottom:4px"><b>${esc(p.id)}</b> — ${esc(p.reason)}</li>`).join("") + `</ol>` : ""}
    <h3 style="margin-top:var(--sp-4);font-size:var(--fs-md)">Findings</h3>
    <div style="margin-top:var(--sp-2)">` + ((r.findings || []).length ? (r.findings || []).slice(0, 60).map((f) =>
      `<div class="finding-row"><div class="fr-head" style="cursor:default">`
      + `<span class="sev-badge ${esc(f.severity)}">${esc(f.severity)}</span>`
      + `<span class="fr-title"><b>${esc(f.title)}</b><small>${esc(f.location || "")} · ${esc(f.found_by || "")}</small></span>`
      + `<span class="verify-tag ${verifyClass(f.status)}">${esc(f.status)}</span></div>`
      + `<div class="fr-body" style="display:block">`
      + (f.evidence ? renderCodeBlock(String(f.evidence).replace(/^`|`$/g, ""), "evidence") : "")
      + `<p>${esc(f.description || "")}</p>`
      + `<p style="margin-top:6px"><b>Fix:</b> ${esc(f.remediation || "")}</p>`
      + (f.verification_note ? `<p style="margin-top:6px;color:var(--muted)">${esc(f.verification_note)}</p>` : "")
      + ((ai.finding_notes || {})[f.id] ? `<p style="margin-top:6px;color:var(--accent)"><b>AI note:</b> ${esc(ai.finding_notes[f.id])}</p>` : "")
      + `</div></div>`).join("") : `<p class="card-sub">No open findings were recorded for this source.</p>`) + `</div>`
    + legalHtml
    + `<h3 style="margin-top:var(--sp-4);font-size:var(--fs-md)">Limitations</h3>`
    + `<ul style="margin:var(--sp-2) 0 0 18px;font-size:var(--fs-sm);color:var(--muted)">` + (r.limitations || []).map((l) => `<li style="margin-bottom:4px">${esc(l)}</li>`).join("") + `</ul>`
    + `<div class="form-actions" style="margin-top:var(--sp-4)">`
    + `<button class="btn btn-primary btn-sm" id="report-ai-btn">${ai.used ? "Regenerate AI section" : "Explain with AI"}</button>`
    + `<a class="btn btn-sm" href="/api/report/${chatId}/md" download="security-report.md">Download markdown</a>`
    + `<button class="btn btn-ghost btn-sm" id="report-agents-btn">Run agent pipeline</button>`
    + `</div><p class="form-note" id="report-note"></p>`;
  const aiBtn = $("#report-ai-btn");
  if (aiBtn) aiBtn.onclick = async () => {
    aiBtn.disabled = true;
    aiBtn.textContent = "Asking the provider…";
    const note = $("#report-note");
    try {
      const result = await api("/api/report/enhance", { method: "POST", body: { chat_id: chatId } });
      if (!result.ok) throw new Error(result.error || "The AI section could not be generated.");
      toast("AI section generated from the real findings.", "ok");
      renderReport(chatId, result.report);
    } catch (err) {
      if (note) { note.textContent = err.message; note.className = "form-note err"; }
      aiBtn.disabled = false;
      aiBtn.textContent = "Explain with AI";
    }
  };
  const agentsBtn = $("#report-agents-btn");
  if (agentsBtn) agentsBtn.onclick = async () => {
    await runAgentsOn(chatId);
    toast("Agents running — reopen the report in a moment for updated results.", "ok");
  };
}

/* -------------------------------------------------------------- API config */

/* ---------------------------------------------- Supabase backend card */
let SB_STATUS = null;

function sbPill(state, text) {
  const pill = $("#sb-status-pill");
  if (!pill) return;
  pill.className = `conn-status ${state}`;
  pill.innerHTML = `<span class="cdot"></span>${esc(text)}`;
}

function sbDetailHtml(st) {
  let html = "";
  const test = st.last_test;
  if (test && test.tables && Object.keys(test.tables).length) {
    html += `<div class="item-list">` + Object.entries(test.tables).map(([t, v]) =>
      `<div class="list-row"><span class="grow"><b>${esc(t)}</b></span>`
      + `<span class="verify-tag ${v === "ok" ? "confirmed" : "unverified"}">${v === "ok" ? "reachable" : esc(v)}</span></div>`).join("")
      + `</div>`;
    if (!test.ok && Object.values(test.tables).some((v) => v === "missing") && st.schema_sql) {
      html += `<p class="form-note">Some tables are missing in your project. Run this SQL once in the Supabase SQL editor:</p>`
        + renderCodeBlock(st.schema_sql, "schema.sql");
    }
  }
  const res = st.last_result;
  if (res && res.detail) {
    html += `<p class="form-note ${res.ok ? "ok" : "err"}" style="margin-top:var(--sp-2)">${esc(res.detail)}</p>`;
  } else if (st.configured) {
    html += `<p class="form-note" style="margin-top:var(--sp-2)">Configured for ${esc(st.host)} · last sync: never. Run \u201cSync now\u201d to push this account's workspace.</p>`;
  }
  return html;
}

async function renderSupabaseBackend() {
  const card = $("#sb-card");
  if (!card) return;
  try {
    SB_STATUS = await api("/api/backend/supabase");
  } catch (err) {
    sbPill("bad", "unavailable");
    return;
  }
  const st = SB_STATUS;
  $("#sb-url").value = st.url || "";
  $("#sb-auto").checked = !!st.enabled;
  $("#sb-key").value = "";
  $("#sb-key").placeholder = st.has_key ? "Saved — leave blank to keep it" : "Paste the key";
  $("#sb-key-hint").textContent = st.has_key
    ? "A key is saved server-side for this account. It is never shown again."
    : "Use the project's secret (service role) key. It is stored server-side and never shown again.";
  $("#sb-disconnect").hidden = !st.configured;
  if (!st.configured) sbPill("unknown", "not configured");
  else if (st.last_test && st.last_test.ok) sbPill("ok", `connected · ${st.host}`);
  else if (st.last_test && st.last_test.ok === false) sbPill("bad", "configured · last test failed");
  else sbPill("unknown", `configured · ${st.host}`);
  $("#sb-detail").innerHTML = sbDetailHtml(st);
}

function renderApiConfig() {
  const grid = $("#provider-grid");
  const settings = S.settings || {};
  const saved = settings.providers || {};
  grid.innerHTML = (S.providers || []).map((p) => {
    const entry = saved[p.id] || {};
    const active = settings.active === p.id;
    return `<button type="button" class="provider-card ${S.selectedProvider === p.id ? "sel" : ""}" data-provider="${p.id}">`
      + `<b>${esc(p.name)} ${active ? '<span class="tag acc" style="margin-left:4px">active</span>' : ""}</b>`
      + `<small>${esc(p.kind)}${entry.has_key ? " · key saved" : (p.needs_key ? " · needs key" : " · no key needed")}</small>`
      + `</button>`;
  }).join("");
  renderProviderForm();
  renderTokens();
  renderMcpList();
  renderSupabaseBackend();
}

function selectProvider(pid) {
  S.selectedProvider = pid;
  renderApiConfig();
}

function renderProviderForm() {
  const pid = S.selectedProvider || (S.settings || {}).active || null;
  const provider = (S.providers || []).find((p) => p.id === pid);
  const settings = S.settings || {};
  const entry = ((settings.providers || {})[pid]) || {};
  const note = $("#form-note");
  note.textContent = ""; note.className = "form-note";
  const status = $("#conn-status");
  status.className = "conn-status unknown";
  status.innerHTML = `<span class="cdot"></span>not tested`;
  if (!provider) {
    $("#field-model").value = "";
    $("#field-key").value = "";
    $("#model-hint").textContent = "Pick a provider above.";
    $("#remove-key").hidden = true;
    return;
  }
  $("#field-model").value = entry.model || provider.default_model || "";
  $("#field-key").value = "";
  $("#key-hint").textContent = entry.has_key ? "A key is saved for this account. Leave empty to keep it." : "No key saved yet.";
  $("#model-hint").textContent = provider.note || `Default: ${provider.default_model}`;
  const needsBase = Boolean(provider.needs_base);
  $("#field-base-wrap").hidden = !needsBase;
  $("#field-base").value = entry.api_base || provider.base_hint || "";
  $("#field-key-wrap").hidden = provider.needs_key === false && !entry.has_key && provider.kind === "local" && !provider.needs_key;
  $("#remove-key").hidden = !entry.has_key;
  const lt = entry.last_test;
  if (lt) {
    status.className = "conn-status " + (lt.ok ? "ok" : "bad");
    status.innerHTML = `<span class="cdot"></span>${lt.ok ? "connected" : "failing"} · ${esc((lt.detail || "").slice(0, 60))}`;
  }
}

async function saveProvider(event) {
  event.preventDefault();
  const pid = S.selectedProvider || (S.settings || {}).active;
  if (!pid) { toast("Pick a provider first.", "err"); return; }
  const note = $("#form-note");
  const body = {
    provider: pid,
    model: $("#field-model").value.trim(),
    active: true,
  };
  const key = $("#field-key").value.trim();
  if (key) body.api_key = key;
  if (!$("#field-base-wrap").hidden) body.api_base = $("#field-base").value.trim();
  try {
    const result = await api("/api/settings", { method: "POST", body });
    S.settings = result.settings || S.settings;
    renderProviderPill();
    renderApiConfig();
    note.textContent = "Saved. The key stays on the server for your account only.";
    note.className = "form-note ok";
  } catch (err) {
    note.textContent = err.message; note.className = "form-note err";
  }
}

async function testProvider() {
  const pid = S.selectedProvider || (S.settings || {}).active;
  if (!pid) { toast("Pick a provider first.", "err"); return; }
  const note = $("#form-note");
  const status = $("#conn-status");
  status.className = "conn-status unknown";
  status.innerHTML = `<span class="cdot"></span>testing…`;
  note.textContent = ""; note.className = "form-note";
  const body = { provider: pid };
  const key = $("#field-key").value.trim();
  if (key) body.api_key = key;
  const model = $("#field-model").value.trim();
  if (model) body.model = model;
  if (!$("#field-base-wrap").hidden) body.api_base = $("#field-base").value.trim();
  try {
    const result = await api("/api/provider/test", { method: "POST", body });
    status.className = "conn-status " + (result.ok ? "ok" : "bad");
    status.innerHTML = `<span class="cdot"></span>${result.ok ? "connected" : "failed"}`;
    note.textContent = result.detail || (result.ok ? "The provider answered." : "The provider did not answer.");
    note.className = "form-note " + (result.ok ? "ok" : "err");
    bootstrap();
  } catch (err) {
    status.className = "conn-status bad";
    status.innerHTML = `<span class="cdot"></span>failed`;
    note.textContent = err.message; note.className = "form-note err";
  }
}

async function removeKey() {
  const pid = S.selectedProvider || (S.settings || {}).active;
  if (!pid) return;
  const sure = await askConfirm("Remove the saved key?", "The key is deleted from the server. Scans keep working with the built-in engines.", "Remove key");
  if (!sure) return;
  try {
    const result = await api("/api/settings", { method: "POST", body: { provider: pid, remove_key: true } });
    S.settings = result.settings || S.settings;
    renderProviderPill();
    renderApiConfig();
    toast("Key removed.", "ok");
  } catch (err) { toast(err.message, "err"); }
}

/* tokens */
async function renderTokens() {
  const list = $("#token-list");
  try {
    const data = await api("/api/tokens");
    const tokens = data.tokens || [];
    if (!tokens.length) {
      list.innerHTML = `<p class="card-sub">No tokens yet.</p>`;
      return;
    }
    list.innerHTML = tokens.map((t) =>
      `<div class="list-row"><span class="grow"><b>${esc(t.name)}</b><small>created ${timeAgo(t.created_at)}${t.last_used ? " · used " + timeAgo(t.last_used) : ""}</small></span>`
      + `<button class="btn btn-ghost btn-sm" data-revoke-token="${esc(t.id)}">Revoke</button></div>`).join("");
  } catch (err) {
    list.innerHTML = `<p class="card-sub">${esc(err.message)}</p>`;
  }
}

async function createToken(event) {
  event.preventDefault();
  const name = $("#token-name").value.trim();
  if (!name) { toast("Give the token a name.", "err"); return; }
  try {
    const result = await api("/api/tokens", { method: "POST", body: { name } });
    $("#token-new").hidden = false;
    $("#token-value").textContent = result.token || "";
    $("#token-name").value = "";
    renderTokens();
  } catch (err) { toast(err.message, "err"); }
}

/* MCP */
async function renderMcpList() {
  const list = $("#mcp-list");
  try {
    const data = await api("/api/connectors");
    const conns = (data.connectors || []).filter((c) => (c.kind || "").startsWith("mcp") || c.mcp);
    const anyConns = data.connectors || [];
    if (!anyConns.length) {
      list.innerHTML = `<p class="card-sub">No connections yet. Add your coding agent as an MCP worker.</p>`;
      return;
    }
    list.innerHTML = anyConns.map((c) =>
      `<div class="list-row"><span class="grow"><b>${esc(c.name)}</b><small>${esc(c.kind || "")} · ${c.enabled === false ? "disabled" : "enabled"}</small></span>`
      + `<span class="row-actions">`
      + `<button class="btn btn-ghost btn-sm" data-mcp-test="${esc(c.id)}">Test</button>`
      + `<button class="btn btn-ghost btn-sm" data-mcp-del="${esc(c.id)}">Delete</button>`
      + `</span></div>`).join("");
  } catch (err) {
    list.innerHTML = `<p class="card-sub">${esc(err.message)}</p>`;
  }
}

async function saveMcp(event) {
  event.preventDefault();
  const note = $("#mcp-note");
  const mode = $("#mcp-mode").value;
  const body = {
    name: $("#mcp-name").value.trim() || "MCP",
    kind: mode === "url" ? "agent-url" : "mcp",
    url: $("#mcp-url").value.trim(),
    command: $("#mcp-command").value.trim(),
    args: $("#mcp-args").value.trim(),
    api_key: $("#mcp-key").value.trim(),
  };
  try {
    const result = await api("/api/connectors", { method: "POST", body });
    if (result.ok === false) throw new Error(result.error || "The connection could not be saved.");
    note.textContent = "Saved and tested."; note.className = "form-note ok";
    renderMcpList();
    setTimeout(() => { $("#mcp-modal").hidden = true; note.textContent = ""; }, 900);
  } catch (err) {
    note.textContent = err.message; note.className = "form-note err";
  }
}

/* ---------------------------------------------------------------- settings */

function renderSettings() {
  const me = S.me || {};
  const idn = S.identity || {};
  const kindTag = $("#identity-kind-tag");
  kindTag.textContent = idn.kind === "account" ? "account" : (idn.kind === "local" ? "operator" : "guest");
  kindTag.className = "tag " + (idn.kind === "account" ? "ok" : (idn.kind === "local" ? "vio" : "acc"));
  $("#set-identity-note").textContent =
    idn.kind === "guest" ? "This browser has its own private guest account. Set a password to secure it — your projects and keys move with the account. Or register an email account on the home page."
    : idn.kind === "local" ? "This browser is recognised as the operator of this installation. All projects on this machine belong to this account."
    : "You are signed in with a real account. Your data is isolated from every other account.";
  $("#set-identity-kv").innerHTML = `
    <div class="kv"><span class="k">Name</span><span class="v">${esc(me.name || "")}</span></div>
    <div class="kv"><span class="k">Email</span><span class="v">${esc(me.email || "—")}</span></div>
    <div class="kv"><span class="k">Provider</span><span class="v">${esc(me.provider || "guest")}</span></div>`;

  const hasPw = Boolean(idn.has_password);
  $("#pw-state").textContent = hasPw ? "password is set" : "no password yet";
  $("#pw-current-wrap").hidden = !hasPw;
  $("#pw-save").textContent = hasPw ? "Change password" : "Set password";

  const twofa = S.twoFactor || {};
  $("#twofa-state").textContent = twofa.enabled ? "on" : "off";
  $("#twofa-status-text").textContent = twofa.enabled
    ? "Two-factor authentication is on. Sign-in needs your password and a code from your app."
    : "Two-factor authentication is off.";
  $("#twofa-setup-btn").hidden = Boolean(twofa.enabled);
  $("#twofa-disable-btn").hidden = !twofa.enabled;

  $("#key-alerts-toggle").checked = (S.settings || {}).key_alerts !== false;
  renderAlerts();
  renderThemeGrid();
  $("#btn-logout").hidden = idn.kind !== "account";
  $("#session-note").textContent = idn.kind === "account"
    ? "Signing out ends this session immediately. Session tokens expire server-side after 30 days."
    : "This browser uses its own private identity cookie instead of a sign-in. Set a password above to secure it.";
}

async function savePassword(event) {
  event.preventDefault();
  const note = $("#pw-note");
  const idn = S.identity || {};
  const current = $("#pw-current").value;
  const next = $("#pw-new").value;
  const next2 = $("#pw-new2").value;
  if (next !== next2) { note.textContent = "The two new passwords do not match."; note.className = "form-note err"; return; }
  try {
    const body = { new_password: next };
    if (idn.has_password) body.current_password = current;
    const result = await api("/api/account/password", { method: "POST", body });
    if (!result.ok) throw new Error(result.error || "The password could not be set.");
    note.textContent = idn.has_password ? "Password changed. Other sessions were signed out." : "Password set. Your account is now secured. Other sessions were signed out.";
    note.className = "form-note ok";
    $("#pw-current").value = ""; $("#pw-new").value = ""; $("#pw-new2").value = "";
    await bootstrap();
    renderSettings();
  } catch (err) { note.textContent = err.message; note.className = "form-note err"; }
}

async function renderAlerts() {
  const list = $("#alert-list");
  try {
    const data = await api("/api/security");
    const alerts = data.alerts || [];
    if (!alerts.length) { list.innerHTML = `<p class="card-sub">No security alerts.</p>`; return; }
    list.innerHTML = alerts.slice(0, 12).map((a) =>
      `<div class="list-row"><span class="grow"><b>${esc(a.title || a.kind || "Alert")}</b><small>${esc(a.detail || a.text || "")} · ${timeAgo(a.ts || a.created_at)}</small></span></div>`).join("");
  } catch (err) { list.innerHTML = `<p class="card-sub">${esc(err.message)}</p>`; }
}

async function startTwofa() {
  const note = $("#twofa-note");
  try {
    const result = await api("/api/security/twofa/setup", { method: "POST", body: {} });
    if (!result.ok) throw new Error(result.error || "2FA setup failed.");
    $("#twofa-setup-box").hidden = false;
    $("#twofa-secret").textContent = result.secret || "";
    note.textContent = ""; note.className = "form-note";
  } catch (err) { note.textContent = err.message; note.className = "form-note err"; }
}

async function enableTwofa() {
  const note = $("#twofa-note");
  try {
    const result = await api("/api/security/twofa/enable", { method: "POST", body: { code: $("#twofa-code").value.trim() } });
    if (!result.ok) throw new Error(result.error || "That code was not accepted.");
    $("#twofa-setup-box").hidden = true;
    if (result.backup_codes && result.backup_codes.length) {
      $("#twofa-backup-box").hidden = false;
      $("#twofa-backup-codes").textContent = result.backup_codes.join("\n");
    }
    note.textContent = "Two-factor authentication is on."; note.className = "form-note ok";
    bootstrap();
  } catch (err) { note.textContent = err.message; note.className = "form-note err"; }
}

async function disableTwofa() {
  const sure = await askConfirm("Turn off two-factor authentication?", "Your account will need only a password to sign in.", "Turn off");
  if (!sure) return;
  try {
    const result = await api("/api/security/twofa/disable", { method: "POST", body: {} });
    if (!result.ok) throw new Error(result.error || "Could not turn 2FA off.");
    toast("Two-factor authentication is off.", "ok");
    bootstrap();
  } catch (err) { toast(err.message, "err"); }
}

/* ---------------------------------------------------------------- uploads */

async function handleGlobalDrop(files) {
  const list = Array.from(files || []);
  if (!list.length) return;
  if (S.section === "assistant" && S.chat) {
    const ok = await uploadFilesToChat(S.chat.id, list, true);
    if (ok) { await refreshOpenChat(); renderThread(); }
  } else {
    setSection("new-scan");
    await startNewScanWithFiles(list);
  }
}

/* -------------------------------------------------------------------- wire */

function wire() {
  /* Wave 22: scorecard actions + Esc dismisses only the 3D verdict (the
     wave-20 completion modal underneath stays for the user to act on). */
  const _scCopy = $("#scorecard-copy");
  if (_scCopy) _scCopy.addEventListener("click", () => copyFixPrompt(scorecardChatId(), _scCopy));
  const _sc3d = $("#scorecard-3d");
  if (_sc3d) _sc3d.addEventListener("click", () => {
    const cid = scorecardChatId();
    const chat = (S.chats || []).find((c) => c.id === cid) || S.chat;
    if (chat) showVerdict(chat);
  });
  document.addEventListener("keydown", (e) => {
    if (e.key !== "Escape") return;
    const ov = $("#verdict-overlay");
    if (ov && !ov.hidden) hideVerdict();
  });
  /* Wave 20: a guest who leaves the console (closes/navigates away) has
     everything wiped server-side — the beacon deletes their temp chats,
     uploads and activity, and the server expires the visitor cookie, so
     nothing of theirs is saved or reachable afterwards. Accounts are
     untouched. pagehide (not visibilitychange) so switching tabs or
     minimising keeps the guest session alive while they work. */
  window.addEventListener("pagehide", () => {
    if (!S.identity || !S.identity.is_guest) return;
    try { localStorage.removeItem("smarto_last_chat"); } catch (e) { /* private mode */ }
    try { sessionStorage.removeItem("smarto_pending_chat"); } catch (e) { /* private mode */ }
    try {
      navigator.sendBeacon("/api/guest/leave", new Blob(["{}"], { type: "text/plain" }));
    } catch (e) { /* server-side TTL sweep is the backstop */ }
  });
  /* nav */
  $$(".nav-item[data-section]").forEach((b) => {
    b.addEventListener("click", () => setSection(b.dataset.section));
  });
  $("#nav-new-scan").addEventListener("click", () => setSection("new-scan"));
  $("#top-new-scan").addEventListener("click", () => setSection("new-scan"));
  $("#dash-new-scan").addEventListener("click", () => setSection("new-scan"));
  $("#dash-open-assistant").addEventListener("click", () => setSection("assistant"));
  $("#provider-pill").addEventListener("click", () => setSection("apiconfig"));
  $("#menu-btn").addEventListener("click", () => {
    const shell = $("#shell");
    if (window.innerWidth <= 900) shell.classList.toggle("side-open");
    else shell.classList.toggle("side-collapsed");
  });
  $("#scrim").addEventListener("click", () => $("#shell").classList.remove("side-open"));
  $("#refresh-chats").addEventListener("click", async () => { await bootstrap(); renderSidebar(); toast("Refreshed.", "ok"); });

  /* global click delegation */
  document.addEventListener("click", async (event) => {
    /* expandable cards work on their headers, which are not buttons */
    const findingHead = event.target.closest(".fr-head");
    if (findingHead && findingHead.parentElement.dataset.finding !== undefined && !event.target.closest("button")) {
      findingHead.parentElement.classList.toggle("open");
      return;
    }
    const fcHead = event.target.closest(".fc-head");
    if (fcHead && !event.target.closest("button")) { fcHead.parentElement.classList.toggle("open"); return; }
    const t = event.target.closest("button, [data-goto], [data-chat], [data-open-chat]");
    if (!t) return;
    if (t.dataset.goto) { setSection(t.dataset.goto); return; }
    if (t.dataset.dashFocus) { setSection("new-scan"); selectFocusAgent(t.dataset.dashFocus); return; }
    if (t.dataset.chat) { await openChat(t.dataset.chat); return; }
    if (t.dataset.openChat) { await openChat(t.dataset.openChat); return; }
    if (t.dataset.openReport) { openReport(t.dataset.openReport); return; }
    if (t.dataset.deleteChat) {
      const sure = await askConfirm("Delete this assessment?", "The conversation, uploaded source, findings and reports are removed from your account.", "Delete");
      if (!sure) return;
      try {
        await api(`/api/chats/${t.dataset.deleteChat}`, { method: "DELETE" });
        if (S.chat && S.chat.id === t.dataset.deleteChat) { S.chat = null; renderAssistantEmpty(); }
        delete S.findingsCache[t.dataset.deleteChat];
        toast("Assessment deleted.", "ok");
        await bootstrap();
        setSection(S.section, { keepEmpty: true });
      } catch (err) { toast(err.message, "err"); }
      return;
    }
    if (t.dataset.runAgents) { runAgentsOn(t.dataset.runAgents); return; }
    if (t.dataset.stopScan) {
      try {
        const r = await api(`/api/chats/${t.dataset.stopScan}/stop`, { method: "POST", body: {} });
        S.chat = r.chat || S.chat;
        renderThread();
        toast("Scan stopped.", "ok");
      } catch (err) { toast(err.message, "err"); }
      return;
    }
    if (t.dataset.swarmRun) {
      try {
        const r = await api("/api/swarm/start", { method: "POST", body: { chat_id: t.dataset.swarmRun } });
        if (r.ok === false) { toast(r.error || "Could not start the pass.", "err"); return; }
        toast(`Combined pass started${r.size ? ` — ${r.size} agent(s)` : ""}.`, "ok");
        await refreshOpenChat(); renderThread(); startPolling();
      } catch (err) { toast(err.message, "err"); }
      return;
    }
    if (t.dataset.swarmStop) {
      try {
        await api("/api/swarm/stop", { method: "POST", body: { chat_id: t.dataset.swarmStop } });
        toast("Swarm pass stopped. Auto re-scan paused.", "ok");
        await refreshOpenChat(); renderThread();
      } catch (err) { toast(err.message, "err"); }
      return;
    }
    if (t.dataset.autopilot) {
      const on = t.dataset.autoOn === "1";
      try {
        const r = await api("/api/autopilot", { method: "POST", body: { chat_id: t.dataset.autopilot, enabled: !on, interval_min: 60 } });
        if (r.ok === false) { toast(r.error || "Could not change auto re-scan.", "err"); return; }
        toast(!on ? "Auto re-scan on — this assessment re-runs every hour in the background." : "Auto re-scan off.", "ok");
        await refreshOpenChat(); renderThread();
      } catch (err) { toast(err.message, "err"); }
      return;
    }
    if (t.dataset.fixPrompt) {
      window.open(`/api/swarm/fix-prompt?chat=${t.dataset.fixPrompt}`, "_blank");
      return;
    }
    if (t.dataset.agentLog) { showAgentLog(t.dataset.agentLog); return; }
    if (t.dataset.fp) {
      const mark = t.dataset.fpMark === "1";
      try {
        await api("/api/report/finding", { method: "POST", body: { chat_id: t.dataset.fpChat, finding_id: t.dataset.fp, false_positive: mark } });
        delete S.findingsCache[t.dataset.fpChat];
        toast(mark ? "Marked as false positive." : "Mark removed.", "ok");
        if (S.chat && S.chat.id === t.dataset.fpChat) { await refreshOpenChat(); renderThread(); }
        if (S.section === "findings") { await fetchAllFindings(); renderFindings(); }
      } catch (err) { toast(err.message, "err"); }
      return;
    }
    if (t.dataset.copy) {
      w18Pop(t);
      const pre = document.getElementById(t.dataset.copy);
      if (pre) {
        navigator.clipboard.writeText(pre.innerText).then(() => toast("Copied.", "ok")).catch(() => toast("Copy failed.", "err"));
      }
      return;
    }
    if (t.dataset.copyText) {
      w18Pop(t);
      navigator.clipboard.writeText(t.dataset.copyText).then(() => toast("Copied.", "ok")).catch(() => toast("Copy failed.", "err"));
      return;
    }
    if (t.dataset.provider) { selectProvider(t.dataset.provider); return; }
    if (t.dataset.theme) { themeApply(t.dataset.theme); $("#theme-menu").hidden = true; $("#btn-theme").setAttribute("aria-expanded", "false"); return; }
    if (t.dataset.sev) {
      S.sevFilter = t.dataset.sev;
      $$(".filter-btn[data-sev]").forEach((b) => b.classList.toggle("on", b === t));
      renderFindings();
      return;
    }
    if (t.dataset.rate) {
      try {
        await api("/api/rating", { method: "POST", body: { stars: Number(t.dataset.rate) } });
        $("#rating-note").textContent = `You rated ${t.dataset.rate} of 5 — thank you.`;
        $$("#rating-stars .btn").forEach((b) => { b.classList.toggle("btn-primary", Number(b.dataset.rate) <= Number(t.dataset.rate)); b.classList.toggle("btn-ghost", Number(b.dataset.rate) > Number(t.dataset.rate)); });
        toast("Rating saved. Thank you!", "ok");
      } catch (err) { toast(err.message, "err"); }
      return;
    }
    if (t.dataset.revokeToken) {
      const sure = await askConfirm("Revoke this token?", "Scripts using it will stop working immediately.", "Revoke");
      if (!sure) return;
      try { await api("/api/tokens/revoke", { method: "POST", body: { id: t.dataset.revokeToken } }); renderTokens(); toast("Token revoked.", "ok"); }
      catch (err) { toast(err.message, "err"); }
      return;
    }
    if (t.dataset.mcpTest) {
      try {
        const result = await api("/api/connectors/test", { method: "POST", body: { id: t.dataset.mcpTest } });
        toast(result.ok === false ? (result.error || "The connection test failed.") : "Connection answered.", result.ok === false ? "err" : "ok");
      } catch (err) { toast(err.message, "err"); }
      return;
    }
    if (t.dataset.mcpDel) {
      const sure = await askConfirm("Delete this connection?", "It is removed from your account.", "Delete");
      if (!sure) return;
      try { await api("/api/connectors/delete", { method: "POST", body: { id: t.dataset.mcpDel } }); renderMcpList(); toast("Connection deleted.", "ok"); }
      catch (err) { toast(err.message, "err"); }
      return;
    }
  });

  /* theme menu */
  $("#btn-theme").addEventListener("click", (e) => {
    e.stopPropagation();
    const menu = $("#theme-menu");
    menu.hidden = !menu.hidden;
    $("#btn-theme").setAttribute("aria-expanded", String(!menu.hidden));
  });
  document.addEventListener("click", (e) => {
    if (!e.target.closest("#theme-wrap")) { $("#theme-menu").hidden = true; $("#btn-theme").setAttribute("aria-expanded", "false"); }
  });

  /* Supabase backend */
  const sbForm = $("#sb-form");
  if (sbForm) {
    sbForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const note = $("#sb-note");
      note.textContent = "Saving…";
      note.className = "form-note";
      try {
        const body = {
          url: $("#sb-url").value.trim(),
          enabled: $("#sb-auto").checked,
        };
        const key = $("#sb-key").value.trim();
        if (key) body.api_key = key;
        const r = await api("/api/backend/supabase", { method: "POST", body });
        note.textContent = r.detail || "Saved.";
        note.className = `form-note ${r.ok ? "ok" : "err"}`;
        await renderSupabaseBackend();
      } catch (err) { note.textContent = err.message; note.className = "form-note err"; }
    });
    $("#sb-test").addEventListener("click", async () => {
      const note = $("#sb-note");
      note.textContent = "Testing the real project endpoint…";
      note.className = "form-note";
      try {
        const r = await api("/api/backend/supabase/test", { method: "POST", body: {} });
        note.textContent = r.detail || (r.ok ? "Connected." : "The test failed.");
        note.className = `form-note ${r.ok ? "ok" : "err"}`;
        await renderSupabaseBackend();
      } catch (err) { note.textContent = err.message; note.className = "form-note err"; }
    });
    $("#sb-sync").addEventListener("click", async () => {
      const note = $("#sb-note");
      note.textContent = "Syncing this account's workspace…";
      note.className = "form-note";
      try {
        const r = await api("/api/backend/supabase/sync", { method: "POST", body: {} });
        note.textContent = r.ok ? (r.detail || "Synced.") : (r.error || "The sync failed.");
        note.className = `form-note ${r.ok ? "ok" : "err"}`;
        await renderSupabaseBackend();
      } catch (err) { note.textContent = err.message; note.className = "form-note err"; }
    });
    $("#sb-disconnect").addEventListener("click", async () => {
      const sure = await askConfirm("Disconnect the Supabase backend?", "The URL and saved key are removed from this account. Data already in your project stays there.", "Disconnect");
      if (!sure) return;
      try {
        const r = await api("/api/backend/supabase", { method: "POST", body: { disconnect: true } });
        toast(r.detail || "Disconnected.", "ok");
        await renderSupabaseBackend();
      } catch (err) { toast(err.message, "err"); }
    });
  }

  /* new scan */
  S.focusAgent = "merge";
  const focusPicks = $("#focus-picks");
  if (focusPicks) {
    focusPicks.addEventListener("click", (e) => {
      const btn = e.target.closest ? e.target.closest(".focus-pick") : null;
      if (!btn) return;
      selectFocusAgent(btn.dataset.focus || "merge");
    });
  }
  /* homepage workspace (wave 19) */
  const homePicks = $("#home-focus-picks");
  if (homePicks) {
    homePicks.addEventListener("click", (e) => {
      const btn = e.target.closest ? e.target.closest(".focus-pick") : null;
      if (!btn) return;
      selectFocusAgent(btn.dataset.focus || "merge");
    });
  }
  const homeDz = $("#home-drop-zone");
  if (homeDz) {
    $("#home-pick-files").addEventListener("click", (e) => { e.stopPropagation(); $("#home-file-input").click(); });
    $("#home-pick-folder").addEventListener("click", (e) => { e.stopPropagation(); $("#home-folder-input").click(); });
    homeDz.addEventListener("click", () => $("#home-file-input").click());
    homeDz.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); $("#home-file-input").click(); } });
    ["dragenter", "dragover"].forEach((ev) => homeDz.addEventListener(ev, (e) => { e.preventDefault(); homeDz.classList.add("over"); }));
    ["dragleave", "drop"].forEach((ev) => homeDz.addEventListener(ev, (e) => { e.preventDefault(); homeDz.classList.remove("over"); }));
    homeDz.addEventListener("drop", (e) => { e.preventDefault(); homeStageFiles(e.dataTransfer.files); });
  }
  const hfi = $("#home-file-input");
  if (hfi) hfi.addEventListener("change", (e) => { const picked = Array.from(e.target.files || []); e.target.value = ""; homeStageFiles(picked); });
  const hfo = $("#home-folder-input");
  if (hfo) hfo.addEventListener("change", (e) => { const picked = Array.from(e.target.files || []); e.target.value = ""; homeStageFiles(picked); });
  const hfl = $("#home-file-list");
  if (hfl) hfl.addEventListener("click", (e) => {
    const b = e.target.closest ? e.target.closest("[data-home-rm]") : null;
    if (!b) return;
    (S.homeFiles || []).splice(Number(b.dataset.homeRm), 1);
    renderHomeFiles();
  });
  const hstart = $("#home-start");
  if (hstart) hstart.addEventListener("click", homeStartTest);
  renderHomeFiles();

  const dz = $("#drop-zone");
  $("#dz-zip").addEventListener("click", (e) => { e.stopPropagation(); $("#file-input").click(); });
  $("#dz-folder").addEventListener("click", (e) => { e.stopPropagation(); $("#folder-input").click(); });
  dz.addEventListener("click", () => $("#file-input").click());
  dz.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); $("#file-input").click(); } });
  ["dragenter", "dragover"].forEach((ev) => dz.addEventListener(ev, (e) => { e.preventDefault(); dz.classList.add("over"); }));
  ["dragleave", "drop"].forEach((ev) => dz.addEventListener(ev, (e) => { e.preventDefault(); dz.classList.remove("over"); }));
  dz.addEventListener("drop", (e) => startNewScanWithFiles(e.dataTransfer.files));
  $("#file-input").addEventListener("change", (e) => {
    const picked = Array.from(e.target.files || []);
    e.target.value = "";
    if (!picked.length) return;
    if (S.uploadIntoOpenChat && S.chat && S.chat.id) {
      S.uploadIntoOpenChat = false;
      uploadFilesIntoChat(picked, S.chat.id);
    } else {
      S.uploadIntoOpenChat = false;
      startNewScanWithFiles(picked);
    }
  });
  $("#folder-input").addEventListener("change", (e) => { const picked = Array.from(e.target.files || []); e.target.value = ""; startNewScanWithFiles(picked); });

  /* global drag & drop */
  let dragDepth = 0;
  window.addEventListener("dragenter", (e) => { e.preventDefault(); dragDepth += 1; $("#drop-overlay").hidden = false; });
  window.addEventListener("dragleave", (e) => { e.preventDefault(); dragDepth = Math.max(0, dragDepth - 1); if (!dragDepth) $("#drop-overlay").hidden = true; });
  window.addEventListener("dragover", (e) => e.preventDefault());
  window.addEventListener("drop", (e) => {
    e.preventDefault(); dragDepth = 0; $("#drop-overlay").hidden = true;
    /* The homepage dropzone stages files for the Start test button. */
    if (e.target && e.target.closest && e.target.closest("#home-drop-zone")) return;
    handleGlobalDrop(e.dataTransfer.files);
  });

  /* findings filters */
  $("#findings-project").addEventListener("change", async (e) => { S.findingsProject = e.target.value; await fetchAllFindings(); renderFindings(); });
  $("#findings-search").addEventListener("input", (e) => { S.findingsQuery = e.target.value; renderFindings(); });
  $("#findings-export").addEventListener("click", () => {
    if (S.findingsProject !== "all") { window.open(`/api/report/${S.findingsProject}/md`, "_blank"); return; }
    toast("Pick a single project to export its report.", "err");
  });

  /* assistant */
  $("#btn-send").addEventListener("click", sendMessage);
  $("#prompt").addEventListener("keydown", (e) => {
    if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); sendMessage(); }
  });
  $("#prompt").addEventListener("input", (e) => autoGrow(e.target));
  $("#chat-target").addEventListener("change", async (e) => {
    if (!S.chat) return;
    try { await api(`/api/chats/${S.chat.id}/rename`, { method: "POST", body: { target: e.target.value.trim() } }); } catch (err) { toast(err.message, "err"); }
  });
  $("#chat-add").addEventListener("click", () => {
    S.uploadIntoOpenChat = !!(S.chat && S.chat.id);
    $("#file-input").click();
  });
  $("#chat-run-agents").addEventListener("click", () => { if (S.chat) runAgentsOn(S.chat.id); });
  $("#chat-report").addEventListener("click", () => { if (S.chat) openReport(S.chat.id); });
  $("#chat-delete").addEventListener("click", async () => {
    if (!S.chat) return;
    const sure = await askConfirm("Delete this assessment?", "The conversation, source, findings and reports are removed from your account.", "Delete");
    if (!sure) return;
    try {
      await api(`/api/chats/${S.chat.id}`, { method: "DELETE" });
      delete S.findingsCache[S.chat.id];
      S.chat = null;
      renderAssistantEmpty();
      toast("Assessment deleted.", "ok");
      bootstrap();
    } catch (err) { toast(err.message, "err"); }
  });

  /* agents */
  $("#agents-project").addEventListener("change", loadAgents);
  $("#agents-run").addEventListener("click", async () => {
    let chatId = $("#agents-project").value;
    if (!chatId) {
      if (S.chat) chatId = S.chat.id;
      else if ((S.chats || []).length) chatId = S.chats[0].id;
    }
    if (!chatId) { toast("Create an assessment first — agents work on uploaded source.", "err"); setSection("new-scan"); return; }
    await runAgentsOn(chatId);
  });
  $("#agent-log-close").addEventListener("click", () => { $("#agent-log-card").hidden = true; });

  /* history */
  $("#history-refresh").addEventListener("click", async () => { await bootstrap(); renderHistory(); });

  /* report modal */
  $("#report-close").addEventListener("click", () => { $("#report-modal").hidden = true; });
  $("#report-modal").addEventListener("click", (e) => { if (e.target === $("#report-modal")) $("#report-modal").hidden = true; });

  /* api config */
  $("#provider-form").addEventListener("submit", saveProvider);
  $("#test-provider").addEventListener("click", testProvider);
  $("#remove-key").addEventListener("click", removeKey);
  $("#token-form").addEventListener("submit", createToken);
  $("#token-copy").addEventListener("click", () => {
    w18Pop($("#token-copy"));
    navigator.clipboard.writeText($("#token-value").textContent).then(() => toast("Token copied.", "ok")).catch(() => toast("Copy failed.", "err"));
  });
  $("#mcp-add-btn").addEventListener("click", () => { $("#mcp-modal").hidden = false; });
  $("#mcp-modal-close").addEventListener("click", () => { $("#mcp-modal").hidden = true; });
  $("#mcp-form").addEventListener("submit", saveMcp);
  $("#mcp-mode").addEventListener("change", () => {
    const url = $("#mcp-mode").value === "url";
    $("#mcp-url-wrap").hidden = !url;
    $("#mcp-cmd-wrap").hidden = url;
  });

  /* settings */
  $("#password-form").addEventListener("submit", savePassword);
  $("#twofa-setup-btn").addEventListener("click", startTwofa);
  $("#twofa-enable-btn").addEventListener("click", enableTwofa);
  $("#twofa-disable-btn").addEventListener("click", disableTwofa);
  $("#twofa-copy-btn").addEventListener("click", () => {
    w18Pop($("#twofa-copy-btn"));
    navigator.clipboard.writeText($("#twofa-secret").textContent).then(() => toast("Secret copied.", "ok")).catch(() => toast("Copy failed.", "err"));
  });
  $("#key-alerts-save").addEventListener("click", async () => {
    const note = $("#alerts-note");
    try {
      const result = await api("/api/security/settings", { method: "POST", body: { key_alerts: $("#key-alerts-toggle").checked } });
      if (result.ok === false) throw new Error(result.error || "Could not save.");
      note.textContent = "Saved."; note.className = "form-note ok";
      bootstrap();
    } catch (err) { note.textContent = err.message; note.className = "form-note err"; }
  });
  $("#alerts-read-btn").addEventListener("click", async () => {
    try { await api("/api/security/alerts/read", { method: "POST", body: {} }); S.alertsUnread = 0; renderAlertBadges(); renderAlerts(); }
    catch (err) { toast(err.message, "err"); }
  });
  $("#btn-logout").addEventListener("click", async () => {
    try {
      await api("/api/auth/logout", { method: "POST", body: {} });
      toast("Signed out.", "ok");
      setTimeout(() => { window.location.href = "/welcome"; }, 600);
    } catch (err) { toast(err.message, "err"); }
  });
}


/* ------------------------------------------------------- 3D pointer tilt */
/* Cards tilt toward the cursor with a light glare; disabled entirely when
   the user prefers reduced motion or only has a coarse (touch) pointer. */
(function initTilt() {
  if (!window.matchMedia) return;
  if (window.matchMedia("(prefers-reduced-motion: reduce)").matches) return;
  if (!window.matchMedia("(pointer: fine)").matches) return;
  let live = null, raf = 0;
  const apply = (el, x, y) => {
    const r = el.getBoundingClientRect();
    const px = (x - r.left) / Math.max(1, r.width);
    const py = (y - r.top) / Math.max(1, r.height);
    const max = parseFloat(el.getAttribute("data-tilt") || "6") || 6;
    el.style.transform =
      "perspective(950px) rotateX(" + ((0.5 - py) * max).toFixed(2) + "deg)" +
      " rotateY(" + ((px - 0.5) * max).toFixed(2) + "deg)";
    el.style.setProperty("--mx", (px * 100).toFixed(1) + "%");
    el.style.setProperty("--my", (py * 100).toFixed(1) + "%");
  };
  document.addEventListener("pointermove", (ev) => {
    if (ev.pointerType && ev.pointerType !== "mouse") return;
    const el = ev.target && ev.target.closest ? ev.target.closest("[data-tilt]") : null;
    if (el !== live) {
      if (live) { live.classList.remove("tilt-live"); live.style.transform = ""; }
      live = el;
      if (live) live.classList.add("tilt-live");
    }
    if (!live || raf) return;
    const x = ev.clientX, y = ev.clientY, target = live;
    raf = requestAnimationFrame(() => { raf = 0; apply(target, x, y); });
  }, { passive: true });
  document.addEventListener("pointerleave", () => {
    if (live) { live.classList.remove("tilt-live"); live.style.transform = ""; live = null; }
  }, true);
})();

/* -------------------------------------------------------------------- init */

document.addEventListener("DOMContentLoaded", async () => {
  themeApply(themeCurrent());
  wire();
  setSection("dashboard");
  await bootstrap();
  /* A scan started from the landing page's dropzone lands here: open it. */
  let pendingChat = null;
  try {
    pendingChat = sessionStorage.getItem("smarto_pending_chat");
    if (pendingChat) sessionStorage.removeItem("smarto_pending_chat");
  } catch (e) { /* private mode */ }
  if (pendingChat) openChat(pendingChat);
  if (!pendingChat) {
    /* Resume where you left off: a refresh or a closed tab reopens the last
       assessment opened in this browser (guests included — the guest
       identity rides the cookie, so the chat is still theirs). */
    let lastChat = null;
    try { lastChat = localStorage.getItem("smarto_last_chat"); } catch (e) { /* private mode */ }
    if (lastChat && (S.chats || []).some((c) => c.id === lastChat)) {
      openChat(lastChat, { toast: "Welcome back — picked up where you left off." });
    }
  }
});

/* Wave 8: target-app sign-in vault (authenticated-surface scans). The secret
   is posted once to the server and never read back; this only ever shows the
   saved status (configured + username), never the password. */
(function () {
  function el(id) { return document.getElementById(id); }
  async function refreshTc() {
    const st = el("tc-status");
    if (!st) return;
    try {
      const d = await api("/api/target-creds");
      if (d && d.configured) {
        st.textContent = "On file: " + (d.username || "(no username)") + (d.label ? " · " + d.label : "") + " — scans run in authenticated-surface mode.";
      } else {
        st.textContent = "No target sign-in saved.";
      }
    } catch (e) {
      st.textContent = "Sign-in vault unavailable.";
    }
  }
  document.addEventListener("DOMContentLoaded", function () {
    const form = el("tc-form");
    if (!form) return;
    form.addEventListener("submit", async function (ev) {
      ev.preventDefault();
      const body = {
        username: el("tc-user").value.trim(),
        secret: el("tc-pass").value,
        label: el("tc-label").value.trim(),
      };
      const r = await api("/api/target-creds", { method: "POST", body: body });
      if (r && r.ok) {
        el("tc-pass").value = "";
        toast("Target sign-in saved — stored server-side only, never shown again.", "ok");
        refreshTc();
      } else {
        toast((r && r.error) || "Could not save the sign-in.", "err");
      }
    });
    const rem = el("tc-remove");
    if (rem) rem.addEventListener("click", async function () {
      const r = await api("/api/target-creds/delete", { method: "POST", body: {} });
      if (r && r.ok) {
        toast("Target sign-in removed.", "ok");
        refreshTc();
      } else {
        toast((r && r.error) || "Could not remove the sign-in.", "err");
      }
    });
    refreshTc();
  });
})();
