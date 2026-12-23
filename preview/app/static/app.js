const $ = (sel) => document.querySelector(sel);
const $$ = (sel) => Array.from(document.querySelectorAll(sel));

const S = {
  chats: [],
  chat: null,
  settings: null,
  providers: [],
  preflight: null,
  provider: null,
  me: null,
  view: "scan",
  swarm: null,
  plan: null,
  swarmTimer: null,
  swarmOpened: false,
  connectors: [],
  connPresets: [],
  connRuns: [],
  mcpPreset: "",
  mcpEditingTools: [],
  tokens: [],
  pollTimer: null,
  sideSig: "",
  acctSig: "",
  threadSig: "",
  adding: false,
  busy: false,
  ratingShown: false,
  ratingBusy: false,
  onboardingStep: 1,
  skills: [],
  roster: [],
  subagents: 0,
};

const SEV_ORDER = ["critical", "high", "medium", "low", "info"];

/* ------------------------------------------------------------------ theme */
/* One design, several inks. The palette lives in themes.css; this only
   swaps html[data-theme] and remembers the choice. */

const THEMES = [
  { id: "ink",      name: "Ink",      paper: "#f6f6f3", ink: "#161616" },
  { id: "carbon",   name: "Carbon",   paper: "#111110", ink: "#f1f1ec" },
  { id: "paper",    name: "Paper",    paper: "#f2ecdf", ink: "#2b2118" },
  { id: "grove",    name: "Grove",    paper: "#edf1e8", ink: "#1e3d2a" },
  { id: "ember",    name: "Ember",    paper: "#f6efe6", ink: "#7c2d12" },
  { id: "midnight", name: "Midnight", paper: "#0e141d", ink: "#e8edf5" },
];
const THEME_KEY = "smartoai.theme";

function themeCurrent() {
  let id = "ink";
  try { id = localStorage.getItem(THEME_KEY) || "ink"; } catch (error) { id = "ink"; }
  return THEMES.some((t) => t.id === id) ? id : "ink";
}

function themeApply(id) {
  const theme = THEMES.find((t) => t.id === id) || THEMES[0];
  document.documentElement.dataset.theme = theme.id;
  try { localStorage.setItem(THEME_KEY, theme.id); } catch (error) { /* private mode */ }
  const meta = $("#meta-theme-color");
  if (meta) meta.setAttribute("content", theme.paper);
  const name = $("#theme-name");
  if (name) name.textContent = theme.name;
  const swatch = $("#theme-swatch");
  if (swatch) {
    swatch.style.setProperty("--dot-paper", theme.paper);
    swatch.style.setProperty("--dot-ink", theme.ink);
  }
  renderThemeDots();
  renderThemeMenu();
}

function themeDotStyle(theme) {
  return `--dot-paper:${theme.paper};--dot-ink:${theme.ink}`;
}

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
  menu.innerHTML = `<span class="side-label">Colour theme</span>` + THEMES.map((t) =>
    `<button type="button" class="theme-opt" role="menuitemradio" data-theme="${t.id}"`
    + ` aria-checked="${t.id === current}">`
    + `<span class="t-swatch" style="${themeDotStyle(t)}"></span>${t.name}`
    + `<span class="t-check">${t.id === current ? "current" : ""}</span></button>`).join("");
}

function setThemeMenu(open) {
  const menu = $("#theme-menu");
  const btn = $("#btn-theme");
  if (!menu || !btn) return;
  menu.hidden = !open;
  btn.setAttribute("aria-expanded", open ? "true" : "false");
}
const API_ORIGIN = window.location.origin;

/* ------------------------------------------------------------------- utils */

async function api(path, opts = {}, retried = false) {
  const headers = { "Content-Type": "application/json", ...(opts.headers || {}) };
  const res = await fetch(path, { ...opts, headers });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    if (res.status === 403 && data.code === "two_factor_required" && !retried) {
      const code = window.prompt(data.error || "Enter your 2FA code to continue.");
      if (code && code.trim()) {
        return api(path, { ...opts, headers: { ...headers, "X-2FA-Code": code.trim() } }, true);
      }
    }
    if (res.status === 401) {
      window.location.replace("/app");
    }
    const error = new Error(data.error || res.statusText || "Request failed");
    error.code = data.code || "";
    error.status = res.status;
    throw error;
  }
  return data;
}

function esc(text) {
  return String(text ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function rich(text) {
  return esc(text)
    .replace(/`([^`]+)`/g, "<code>$1</code>")
    .replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>");
}

function timeAgo(ts) {
  if (!ts) return "";
  const diff = Math.max(0, Date.now() / 1000 - ts);
  if (diff < 60) return "just now";
  if (diff < 3600) return `${Math.floor(diff / 60)} min ago`;
  if (diff < 86400) return `${Math.floor(diff / 3600)} h ago`;
  return `${Math.floor(diff / 86400)} d ago`;
}

function bytes(n) {
  if (!n) return "0 B";
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(0)} KB`;
  if (n < 1024 * 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(1)} MB`;
  return `${(n / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

let toastTimer = null;
function toast(message, ms = 3600) {
  const el = $("#toast");
  el.textContent = message;
  el.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => (el.hidden = true), ms);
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
      $("#confirm-yes").removeEventListener("click", yes);
      $("#confirm-no").removeEventListener("click", no);
      modal.removeEventListener("click", outside);
      resolve(value);
    };
    const yes = () => done(true);
    const no = () => done(false);
    const outside = (event) => { if (event.target === modal) done(false); };
    $("#confirm-yes").addEventListener("click", yes);
    $("#confirm-no").addEventListener("click", no);
    modal.addEventListener("click", outside);
  });
}

function severityCounts(findings) {
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  (findings || []).forEach((f) => {
    const sev = String(f.severity || "info").toLowerCase();
    counts[sev] = (counts[sev] || 0) + 1;
  });
  return counts;
}

/* --------------------------------------------------------------- bootstrap */

async function bootstrap() {
  const data = await api("/api/bootstrap");
  S.settings = data.settings;
  S.providers = data.providers || [];
  S.preflight = data.preflight;
  S.me = data.me || null;
  S.twoFactor = data.two_factor || null;
  S.chats = data.chats || [];
  S.skills = data.skills || [];
  S.roster = data.roster || [];
  S.subagents = Number(data.subagents || (data.features && data.features.subagents) || 0);
  await refreshConnectorData();
  renderAlertBadge(data.alerts_unread || 0);
  renderAccount();
  renderProviderPill();
  renderChecks();
  if (!S.chats.length) {
    const chat = await api("/api/chats", { method: "POST" });
    S.chats = [summaryOf(chat)];
    S.chat = chat;
  } else {
    await openChat(S.chats[0].id, { silent: true });
  }
  renderAll();
  // No sign-in wall and no key form: the app works the moment it opens.
  // Key setup stays available in Settings for anyone who wants AI review.
  if (data.show_rating) setTimeout(() => showRating(), 1400);
}

function summaryOf(chat) {
  return {
    id: chat.id,
    title: chat.title || "New scan",
    updated_at: chat.updated_at || Date.now() / 1000,
    status: (chat.run || {}).status || "idle",
    files: (chat.source || {}).files || 0,
    findings: (chat.findings || []).length,
  };
}

async function refreshChats() {
  try {
    const data = await api("/api/bootstrap");
    S.chats = data.chats || [];
    S.settings = data.settings;
    S.preflight = data.preflight;
    S.mcp = data.mcp || [];
    renderSidebar();
    renderProviderPill();
    renderChecks();
  } catch (error) { /* keep the last list */ }
}

async function refreshConnectorData() {
  try {
    const data = await api("/api/connectors");
    applyConnectorsPayload(data);
    return data;
  } catch (error) {
    return null;
  }
}

/* ------------------------------------------------------------------ render */

function renderAlertBadge(count) {
  const badge = $("#alerts-badge");
  if (!badge) return;
  const n = Number(count) || 0;
  badge.textContent = String(n);
  badge.hidden = n <= 0;
}

function renderAll() {
  renderSidebar();
  renderHeader();
  renderThread();
  renderProviderPill();
  renderChecks();
  renderAccount();
  renderTabs();
}

function sidebarSig() {
  return S.chats.map((c) => `${c.id}:${c.title}:${c.status}:${c.files}:${c.findings}:${Math.round((c.updated_at || 0) / 60)}`).join("|")
    + "|" + (S.chat ? S.chat.id : "") + "|" + (S.mcp ? S.mcp.length : 0);
}

function renderSidebar() {
  const sig = sidebarSig();
  if (sig !== S.sideSig) {
    S.sideSig = sig;
    const list = $("#chat-list");
    list.innerHTML = "";
    if (!S.chats.length) {
      list.innerHTML = '<p class="empty small-empty">No scans yet. Start one above.</p>';
    }
    S.chats.forEach((chat) => {
      const item = document.createElement("button");
      item.type = "button";
      item.className = "chat-item" + (S.chat && chat.id === S.chat.id ? " active" : "");
      item.dataset.id = chat.id;
      item.innerHTML = `
        <span class="status ${esc(chat.status || "idle")}"></span>
        <span class="txt">
          <b>${esc(chat.title || "New scan")}</b>
          <small>${timeAgo(chat.updated_at)}${chat.files ? ` · ${chat.files} files` : ""}${chat.findings ? ` · ${chat.findings} findings` : ""}</small>
        </span>
        <span class="del" role="button" title="Delete chat" aria-label="Delete chat">✕</span>`;
      list.appendChild(item);
    });
  }
  const mcpCount = (S.mcp || []).filter((c) => c.kind === "mcp" || c.kind === "http").length;
  const badge = $("#mcp-badge");
  if (badge) badge.textContent = String(mcpCount);
}

function renderHeader() {
  const chat = S.chat;
  const title = S.view === "posture" ? "Security posture" : S.view === "preview" ? "Preview" : (chat ? chat.title || "New scan" : "New scan");
  $("#chat-title").textContent = title;
  const bits = [];
  if (S.view === "scan") {
    if (chat && chat.target) bits.push(`<span>${esc(chat.target)}</span>`);
    if (chat && chat.source && chat.source.files) bits.push(`<span>${chat.source.files} files · ${bytes(chat.source.bytes)}</span>`);
    const route = S.settings && S.settings.active ? S.settings.providers[S.settings.active] : null;
    if (route) bits.push(`<span>${esc(route.model)}</span>`);
    if (chat && (chat.run || {}).status === "running") bits.push("<span>scan running</span>");
  } else if (S.view === "posture") {
    bits.push("<span>read from your real findings</span>");
  } else {
    bits.push("<span>live home page of this app</span>");
  }
  $("#chat-meta").innerHTML = bits.join("");
  const running = chat && chat.run && chat.run.status === "running";
  $("#btn-stop").hidden = !(running && S.view === "scan");
  $("#btn-send").disabled = !!running || S.busy;
  if (document.activeElement !== $("#target")) $("#target").value = (chat && chat.target) || "";
  const chip = $("#source-chip");
  if (chat && chat.source && chat.source.files) {
    chip.hidden = false;
    chip.textContent = `${chat.source.files} file(s) · ${bytes(chat.source.bytes)}`;
  } else {
    chip.hidden = true;
  }
  const mode = S.preflight && S.preflight.mode;
  if (S.preflight) {
    $("#hintline").textContent = {
      local: "No Docker on this machine: chat scans use the local engine, and Swarm uses rules + AI + MCP. Test only systems you are allowed to test.",
      host: "The full agent runs on the host in its own workspace. Swarm adds rules + AI + MCP. Test only systems you are allowed to test.",
      sandbox: "Scans use the Docker sandbox. Swarm adds rules + AI + MCP. Test only systems you are allowed to test.",
    }[mode] || "Test only systems you are allowed to test.";
  }
}

function renderChecks() {
  const box = $("#checks");
  if (!box) return;
  const checks = (S.preflight && S.preflight.checks) || [];
  box.innerHTML = checks.map((c) => {
    const cls = c.ok ? "ok" : (c.required ? "bad" : "warn");
    return `<div class="check ${cls}"><span class="dot"></span><b>${esc(c.label)}</b>${c.ok ? "" : `<span>${esc(c.detail || "")}</span>`}</div>`;
  }).join("");
}

function renderProviderPill() {
  const route = S.settings && S.settings.active ? S.settings.providers[S.settings.active] : null;
  const dot = $("#provider-dot");
  const text = $("#provider-text");
  if (route && (route.has_key || S.settings.active === "ollama" || S.settings.active === "lmstudio" || S.settings.active === "vllm")) {
    dot.classList.add("ok");
    text.textContent = `${S.settings.active} · ${route.model}`;
  } else {
    dot.classList.remove("ok");
    text.textContent = "No AI key yet";
  }
}

function renderAccount() {
  const av = $("#acct-av");
  const name = $("#acct-name");
  const sub = $("#acct-sub");
  if (!name) return;
  name.textContent = "Local operator";
  if (av) av.textContent = "◎";
  if (sub) sub.textContent = "No account needed";
}

function renderTabs() {
  $$(".vtab").forEach((tab) => tab.classList.toggle("active", tab.dataset.view === S.view));
  $$(".nav-item[data-view]").forEach((item) => item.classList.toggle("active", item.dataset.view === S.view));
  $("#view-scan").classList.toggle("active", S.view === "scan");
  $("#view-posture").classList.toggle("active", S.view === "posture");
  $("#view-preview").classList.toggle("active", S.view === "preview");
  $("#view-foundation").classList.toggle("active", S.view === "foundation");
}

function setView(view) {
  S.view = view;
  renderTabs();
  renderHeader();
  if (view === "posture") loadPosture();
  if (view === "preview" && !$("#preview-frame").getAttribute("src")) refreshPreview();
  closeMobileSidebar();
}

/* ------------------------------------------------------------------ thread */

function renderThread(force = false) {
  const thread = $("#thread");
  const chat = S.chat;
  const sig = JSON.stringify([
    chat && chat.id, chat && chat.updated_at, (chat && chat.messages || []).length,
    (chat && chat.findings || []).length, (chat && chat.source || {}).files,
    chat && chat.run && chat.run.status, chat && chat.run && (chat.run.log || []).length,
  ]);
  if (!force && sig === S.threadSig) return;
  S.threadSig = sig;
  if (!chat) {
    thread.innerHTML = '<p class="empty">Loading…</p>';
    return;
  }
  const messages = chat.messages || [];
  const findings = chat.findings || [];
  const run = chat.run;
  const hasSource = chat.source && chat.source.files;
  const parts = [];

  if (!messages.length && !run && !hasSource) {
    parts.push(`
      <div class="hero-empty">
        <span class="eyebrow">Autonomous white hat</span>
        <h2>Point Smartoai.code at real code. It finds what is exploitable, then waits for your yes to fix it.</h2>
        <p>Add a zip, a folder, or a live URL. Chat scans use the local engine. The Swarm panel combines the built-in rules, your AI key, your MCP server and auto-sized agents in one pass.</p>
        <div class="empty-actions">
          <button class="primary" type="button" data-empty="add">Add code</button>
          <button class="ghost" type="button" data-empty="mcp">Connect MCP</button>
          <button class="ghost" type="button" data-empty="swarm">Open swarm</button>
        </div>
        <div class="safe-note">Sessions are isolated. Only your account can open these chats, files and findings.</div>
      </div>`);
  }

  if (hasSource) {
    const names = chat.source.names || [];
    parts.push(`
      <div class="source-card">
        <div>
          <span class="side-label">Source attached</span>
          <b>${chat.source.files} file(s) · ${bytes(chat.source.bytes)}</b>
          <small>${esc(names.slice(0, 4).join(", ") || chat.source.path || "")}${names.length > 4 ? ` +${names.length - 4} more` : ""}</small>
        </div>
        <button class="ghost tiny" type="button" data-empty="swarm">Run combined swarm</button>
      </div>`);
  }

  messages.forEach((msg) => {
    const role = msg.role || "agent";
    parts.push(`
      <div class="msg ${esc(role)}">
        <div class="msg-role">${role === "user" ? "You" : role === "system" ? "Notice" : "Smartoai.code"} · ${timeAgo(msg.ts)}</div>
        <div class="msg-body">${rich(msg.text || "")}</div>
      </div>`);
  });

  if (run) {
    const status = run.status || "idle";
    const log = (run.log || []).slice(-60).join("\n");
    parts.push(`
      <div class="run-card ${esc(status)}">
        <div class="run-head">
          <div><b>${esc(run.engine || "Scan")}</b><small>${esc(run.model || "")} · ${status}</small></div>
          <span class="pill ${esc(status)}">${esc(status)}</span>
        </div>
        ${run.hint ? `<p class="run-hint">${esc(run.hint)}</p>` : ""}
        ${log ? `<details class="run-log"><summary>Engine log (${(run.log || []).length} lines)</summary><pre>${esc(log)}</pre></details>` : ""}
      </div>`);
  }

  if (findings.length) {
    const counts = severityCounts(findings);
    const id = chat.id;
    parts.push(`
      <div class="local-findings">
        <div class="findings-head">
          <b>${findings.length} finding(s)</b>
          <span>${SEV_ORDER.filter((s) => counts[s]).map((s) => `${counts[s]} ${s}`).join(" · ")}</span>
          <button class="ghost tiny" type="button" id="copy-fix-prompt-btn">Copy fix prompt</button>
          <a class="ghost tiny" href="/api/swarm/fix-prompt?chat=${esc(id)}" download="fix-prompt.md">Download fix-prompt.md</a>
        </div>
        ${findings.map((f) => `
          <div class="finding-card sev-${esc(String(f.severity || "info").toLowerCase())}">
            <div class="finding-top"><span class="sev ${esc(String(f.severity || "info").toLowerCase())}">${esc(f.severity || "info")}</span><b>${esc(f.title || "Finding")}</b></div>
            <small>${esc(f.endpoint || "")}</small>
            ${f.description ? `<p>${esc(f.description)}</p>` : ""}
            ${f.remediation ? `<p class="fix-text"><b>Fix:</b> ${esc(f.remediation)}</p>` : ""}
            ${f.fix_status ? `<span class="pill">${esc(f.fix_status)}</span>` : ""}
          </div>`).join("")}
      </div>`);
  }

  thread.innerHTML = parts.join("");
}

async function openChat(id, opts = {}) {
  try {
    S.chat = await api(`/api/chats/${id}`);
    S.threadSig = "";
    renderHeader();
    renderThread(true);
    renderSidebar();
    if (S.swarmOpened) refreshSwarm();
    if (!opts.silent) closeMobileSidebar();
  } catch (error) {
    toast(error.message, 5000);
    await refreshChats();
  }
}

async function newChat() {
  try {
    const chat = await api("/api/chats", { method: "POST" });
    S.chats.unshift(summaryOf(chat));
    S.chat = chat;
    S.threadSig = "";
    setView("scan");
    renderAll();
    $("#prompt").focus();
    closeMobileSidebar();
  } catch (error) {
    toast(error.message, 5000);
  }
}

async function removeChat(id) {
  const ok = await askConfirm("Delete this scan?", "The chat, its source copy, findings and patches from this chat are removed.", "Delete scan");
  if (!ok) return;
  try {
    const data = await api(`/api/chats/${id}`, { method: "DELETE" });
    S.chats = data.chats || [];
    if (S.chat && S.chat.id === id) {
      if (S.chats.length) await openChat(S.chats[0].id, { silent: true });
      else await newChat();
    }
    S.sideSig = "";
    renderSidebar();
    renderHeader();
    renderThread(true);
    toast("Scan deleted.");
  } catch (error) {
    toast(error.message, 5000);
  }
}

/* ------------------------------------------------------------- scan actions */

async function sendMessage() {
  if (!S.chat || S.busy) return;
  const prompt = $("#prompt").value.trim();
  const target = $("#target").value.trim();
  if (!prompt) { toast("Tell Smartoai.code what to test."); return; }
  S.busy = true;
  $("#btn-send").disabled = true;
  try {
    const chat = await api(`/api/chats/${S.chat.id}/message`, {
      method: "POST", body: JSON.stringify({ text: prompt, target }),
    });
    S.chat = chat;
    $("#prompt").value = "";
    S.threadSig = "";
    renderThread(true);
    renderHeader();
    await refreshChats();
    startPolling();
  } catch (error) {
    toast(error.message, 6000);
  } finally {
    S.busy = false;
    $("#btn-send").disabled = false;
  }
}

async function stopScan() {
  if (!S.chat) return;
  try {
    const data = await api(`/api/chats/${S.chat.id}/stop`, { method: "POST" });
    S.chat = data.chat || S.chat;
    S.threadSig = "";
    renderThread(true);
    renderHeader();
    toast("Scan stopped.");
  } catch (error) { toast(error.message, 5000); }
}

const MAX_UPLOAD = 8 * 1024 * 1024 * 1024;

async function uploadOne(file, displayName) {
  if (file.size > MAX_UPLOAD) throw new Error(`${displayName} is larger than 8 GB.`);
  const name = encodeURIComponent(displayName || file.name);
  const res = await fetch(`/api/chats/${S.chat.id}/upload`, {
    method: "POST",
    headers: { "Content-Type": "application/octet-stream", "X-Filename": name },
    body: file,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `Upload failed (${res.status})`);
  return data;
}

async function uploadFiles(files) {
  if (!S.chat) await newChat();
  if (!files || !files.length || S.adding) return;
  S.adding = true;
  const note = toast;
  let done = 0;
  try {
    for (const file of files) {
      const display = file.webkitRelativePath || file.name;
      note(`Uploading ${display} (${done + 1}/${files.length})…`, 6000);
      const chat = await uploadOne(file, display);
      S.chat = chat;
      done += 1;
      S.threadSig = "";
      renderThread(true);
      renderHeader();
    }
    await refreshChats();
    toast(`Added ${done} file(s).`);
  } catch (error) {
    toast(`Upload failed: ${error.message}`, 8000);
  } finally {
    S.adding = false;
    $("#file-input").value = "";
    $("#folder-input").value = "";
  }
}

function openPicker(sel) {
  const input = $(sel);
  if (!input) return;
  input.value = "";
  input.click();
}

function startPolling() {
  clearInterval(S.pollTimer);
  S.pollTimer = setInterval(async () => {
    if (document.hidden || !S.chat) return;
    const running = S.chat.run && S.chat.run.status === "running";
    const swarmLive = S.swarm && S.swarm.run && ["running", "starting"].includes(S.swarm.run.status);
    if (!running && !swarmLive && !S.swarmOpened) return;
    if (running) {
      try {
        const fresh = await api(`/api/chats/${S.chat.id}`);
        if (fresh.id === S.chat.id) {
          S.chat = fresh;
          renderThread();
          renderHeader();
          renderSidebar();
          if (fresh.run && fresh.run.status !== "running") refreshChats();
        }
      } catch (error) { /* next tick */ }
    }
    if (S.swarmOpened || swarmLive) refreshSwarm();
  }, 2600);
}

/* -------------------------------------------------------------- provider UI */

function openDrawer() {
  closeSwarm(); closeMcp(); closeTokens(); closeSecurity();
  const panel = $("#drawer");
  panel.hidden = false;
  panel.setAttribute("aria-hidden", "false");
  setBackdrop(true);
  renderProviderGrid();
}

function closeDrawer() {
  const panel = $("#drawer");
  if (!panel || panel.hidden) return;
  panel.hidden = true;
  panel.setAttribute("aria-hidden", "true");
  syncBackdrop();
}

function setBackdrop(show) {
  $("#scrim").hidden = !show;
}

function syncBackdrop() {
  const anyOpen = ["#drawer", "#swarm-panel", "#mcp-panel", "#tokens-panel", "#security-panel"].some((sel) => {
    const el = $(sel);
    return el && !el.hidden;
  });
  $("#scrim").hidden = !anyOpen;
}

function renderProviderGrid() {
  const grid = $("#provider-grid");
  if (!grid) return;
  const active = S.settings && S.settings.active;
  grid.innerHTML = (S.providers || []).map((p) => {
    const entry = (S.settings && S.settings.providers[p.id]) || {};
    const ready = (entry.has_key || p.kind === "local") && entry.model;
    return `<button type="button" class="provider-card ${S.provider === p.id ? "active" : ""}" data-pid="${esc(p.id)}">
      <b>${esc(p.name)}</b><small>${esc(p.kind)}${ready ? " · saved" : ""}${active === p.id ? " · active" : ""}</small>
    </button>`;
  }).join("");
  $$("#provider-grid .provider-card").forEach((btn) => {
    btn.addEventListener("click", () => selectProvider(btn.dataset.pid));
  });
}

function selectProvider(id) {
  const p = (S.providers || []).find((x) => x.id === id);
  if (!p) return;
  S.provider = id;
  renderProviderGrid();
  const entry = (S.settings && S.settings.providers[id]) || {};
  $("#form-title").textContent = p.name;
  $("#form-tag").textContent = p.kind;
  $("#field-model").value = entry.model || p.default_model || "";
  $("#model-hint").textContent = p.prefix ? `Model id: ${p.prefix}${entry.model || p.default_model}` : (p.note || "Type the full model id.");
  $("#field-key").value = "";
  $("#key-hint").textContent = entry.has_key ? "A key is saved on this machine. Leave empty to keep it." : (p.note || "Paste the provider API key.");
  $("#field-base-wrap").hidden = !p.needs_base;
  $("#field-base").value = entry.api_base || "";
  $("#base-hint").textContent = p.base_hint || "";
  $("#field-mode").value = (S.settings && S.settings.scan_mode) || "quick";
  $("#field-budget").value = (S.settings && S.settings.max_budget) || 10;
  $("#field-engine").value = (S.settings && S.settings.engine) || "auto";
  $("#field-power").value = (S.settings && S.settings.power) || "saver";
  $("#form-note").textContent = "";
  $("#form-note").className = "form-note";
}

async function testProvider() {
  const note = $("#form-note");
  if (!S.provider) return;
  note.className = "form-note";
  note.textContent = "Sending one small request…";
  try {
    const data = await api("/api/provider/test", {
      method: "POST",
      body: JSON.stringify({
        provider: S.provider,
        model: $("#field-model").value.trim(),
        api_key: $("#field-key").value.trim() || undefined,
        api_base: $("#field-base").value.trim() || undefined,
      }),
    });
    note.className = "form-note " + (data.ok ? "ok" : "err");
    note.textContent = data.detail || (data.ok ? "The key works." : "The test failed.");
  } catch (error) {
    note.className = "form-note err";
    note.textContent = error.message;
  }
}

async function saveProvider(event) {
  event.preventDefault();
  if (!S.provider) return;
  const note = $("#form-note");
  note.className = "form-note";
  note.textContent = "Saving…";
  try {
    const data = await api("/api/settings", {
      method: "POST",
      body: JSON.stringify({
        provider: S.provider,
        model: $("#field-model").value.trim(),
        api_key: $("#field-key").value.trim() || undefined,
        api_base: $("#field-base").value.trim(),
        scan_mode: $("#field-mode").value,
        max_budget: Number($("#field-budget").value) || 10,
        engine: $("#field-engine").value,
        power: $("#field-power").value,
      }),
    });
    S.settings = data.settings;
    S.preflight = data.preflight;
    renderProviderPill();
    renderChecks();
    renderHeader();
    note.className = "form-note ok";
    note.textContent = "Saved to your account only. The key is never sent back.";
    toast("AI provider saved.");
  } catch (error) {
    note.className = "form-note err";
    note.textContent = error.message;
  }
}

/* -------------------------------------------------------------- onboarding */

function onboardList() {
  return (S.providers || []).filter((p) => p.needs_key && !p.needs_base);
}

function openOnboard(step = 1) {
  const modal = $("#onboard");
  if (!modal) return;
  S.onboardingStep = step;
  const list = onboardList();
  const sel = $("#onboard-provider");
  sel.innerHTML = list.map((p) => `<option value="${esc(p.id)}">${esc(p.name)}</option>`).join("");
  const active = S.settings && S.settings.active;
  if (list.some((p) => p.id === active)) sel.value = active;
  else if (list.length) sel.value = list[0].id;
  fillOnboardProvider();
  $("#onboard-key").value = "";
  showOnboardStep(step);
  modal.hidden = false;
  if (step === 1) setTimeout(() => $("#onboard-key").focus(), 60);
}

function showOnboardStep(step) {
  S.onboardingStep = step;
  const mcp = step === 2;
  $("#onboard-step1").hidden = mcp;
  $("#onboard-step2").hidden = !mcp;
  $("#onboard-title").textContent = mcp ? "One optional boost for better results" : "Add your API key";
  $("#onboard-sub").textContent = mcp
    ? "Step 2 of 2. Your key is saved. Now you can add the MCP of the coding agent that built your app. It is optional."
    : "Smartoai.code needs your own AI key to read your code and run agents. It is saved to your account only; other accounts cannot see or use it. You can change it later in AI key.";
}

function fillOnboardProvider() {
  const sel = $("#onboard-provider");
  const p = onboardList().find((x) => x.id === sel.value);
  if (!p) return;
  $("#onboard-model").value = p.default_model || "";
  $("#onboard-model-hint").textContent = p.prefix ? `Model id: ${p.prefix}${p.default_model}` : "Type the full model id.";
  $("#onboard-hint").textContent = p.note || "Use Test key to check it before you save.";
  $("#onboard-note").textContent = "";
  $("#onboard-note").className = "form-note";
}

function closeOnboard() {
  $("#onboard").hidden = true;
}

function rememberSkip(which) {
  if (!S.me) return;
  localStorage.setItem(which === "key" ? `vigil.keySkip.${S.me.id}` : `vigil.mcpSkip.${S.me.id}`, "1");
}

async function testOnboard() {
  const note = $("#onboard-note");
  const key = $("#onboard-key").value.trim();
  if (!key) { note.className = "form-note err"; note.textContent = "Paste your API key first."; return; }
  note.className = "form-note";
  note.textContent = "Sending one small request…";
  try {
    const data = await api("/api/provider/test", {
      method: "POST",
      body: JSON.stringify({
        provider: $("#onboard-provider").value,
        model: $("#onboard-model").value.trim(),
        api_key: key,
      }),
    });
    note.className = "form-note " + (data.ok ? "ok" : "err");
    note.textContent = data.detail || (data.ok ? "The key works." : "The test failed.");
  } catch (error) { note.className = "form-note err"; note.textContent = error.message; }
}

async function saveOnboard(event) {
  event.preventDefault();
  const note = $("#onboard-note");
  const pid = $("#onboard-provider").value;
  const key = $("#onboard-key").value.trim();
  const provider = onboardList().find((p) => p.id === pid);
  if (!provider) { note.className = "form-note err"; note.textContent = "Pick a provider first."; return; }
  if (!key) { note.className = "form-note err"; note.textContent = "Paste your API key first."; return; }
  note.className = "form-note";
  note.textContent = "Saving…";
  try {
    const data = await api("/api/settings", {
      method: "POST",
      body: JSON.stringify({
        provider: pid,
        model: $("#onboard-model").value.trim() || provider.default_model,
        api_key: key,
        scan_mode: (S.settings && S.settings.scan_mode) || "quick",
        max_budget: (S.settings && S.settings.max_budget) || 10,
        engine: (S.settings && S.settings.engine) || "auto",
        power: (S.settings && S.settings.power) || "saver",
      }),
    });
    S.settings = data.settings;
    S.preflight = data.preflight;
    if (S.me) localStorage.removeItem(`vigil.keySkip.${S.me.id}`);
    renderProviderPill();
    renderChecks();
    renderHeader();
    renderCombo();
    note.className = "form-note ok";
    note.textContent = `${provider.name} is ready.`;
    toast("API key saved.");
    // Step 2: optional MCP boost. This is the only question after the key.
    showOnboardStep(2);
  } catch (error) {
    note.className = "form-note err";
    note.textContent = error.message;
  }
}

async function saveOnboardMcp(event) {
  event.preventDefault();
  const note = $("#ob-mcp-note");
  const name = $("#ob-mcp-name").value.trim();
  const url = $("#ob-mcp-url").value.trim();
  const key = $("#ob-mcp-key").value.trim();
  if (!name) { note.className = "form-note err"; note.textContent = "Give this MCP connection a name."; return; }
  if (!/^https?:\/\//i.test(url)) { note.className = "form-note err"; note.textContent = "Paste the full URL that starts with http:// or https://."; return; }
  if (!key) { note.className = "form-note err"; note.textContent = "The wrapper key is required. Use the same key you passed to the wrapper."; return; }
  note.className = "form-note";
  note.textContent = "Testing the MCP endpoint…";
  try {
    const data = await api("/api/connectors", {
      method: "POST",
      body: JSON.stringify({
        name, kind: "http", url, method: "POST", api_key: key,
        description: "Agent MCP endpoint (wrapper). The coding agent that built this app.",
        timeout: 180,
      }),
    });
    applyConnectorsPayload(data);
    if (data.ok) {
      if (S.me) localStorage.removeItem(`vigil.mcpSkip.${S.me.id}`);
      note.className = "form-note ok";
      note.textContent = "MCP connected. It will join your next combined pass.";
      closeOnboard();
      await refreshChats();
      await refreshConnectorData();
      renderSidebar();
      renderCombo();
      toast("MCP connected.");
    } else {
      note.className = "form-note err";
      note.textContent = (data.test && data.test.detail) || data.error || "The endpoint did not answer. Check the URL and key.";
    }
  } catch (error) {
    note.className = "form-note err";
    note.textContent = error.message;
  }
}

function skipOnboardMcp() {
  rememberSkip("mcp");
  closeOnboard();
}

/* ------------------------------------------------------------------ swarm */

function closeSwarm() {
  const panel = $("#swarm-panel");
  if (!panel || panel.hidden) return;
  panel.hidden = true;
  panel.setAttribute("aria-hidden", "true");
  clearInterval(S.swarmTimer);
  S.swarmTimer = null;
  S.swarmOpened = false;
  syncBackdrop();
}

async function openSwarm() {
  closeDrawer(); closeMcp(); closeTokens(); closeSecurity();
  const panel = $("#swarm-panel");
  panel.hidden = false;
  panel.setAttribute("aria-hidden", "false");
  setBackdrop(true);
  S.swarmOpened = true;
  S.autoSig = "";
  await refreshConnectorData();
  fillSwarmWorkers();
  renderAutoChoices();
  await loadPlan();
  await refreshSwarm();
  clearInterval(S.swarmTimer);
  S.swarmTimer = setInterval(() => {
    if (!document.hidden && S.swarmOpened) refreshSwarm();
  }, 3000);
}

function workerLabel(c) {
  if (c.kind === "mcp") return `MCP: ${c.name}`;
  if (c.kind === "http") return `Agent wrapper: ${c.name}`;
  if (c.kind === "agent") return `Coding agent: ${c.name}`;
  return `${c.name}`;
}

function fillSwarmWorkers() {
  const sel = $("#swarm-worker");
  const keep = sel.value;
  const workers = (S.connectors || []).filter((c) => c.status === "connected");
  const readyMcp = workers.filter((c) => c.kind === "mcp");
  const def = readyMcp.length
    ? `Built-in AI + MCP ${readyMcp[0].name} (auto)`
    : "Built-in white hat (AI model)";
  sel.innerHTML = `<option value="">${esc(def)}</option>` + workers.map((c) =>
    `<option value="${esc(c.id)}">${esc(workerLabel(c))}</option>`).join("");
  const runWorker = (S.swarm && S.swarm.run && S.swarm.run.connector) || "";
  const wanted = keep || runWorker;
  sel.value = workers.some((c) => c.id === wanted) ? wanted : "";
}

async function loadPlan() {
  if (!S.chat) return;
  try {
    S.plan = await api(`/api/swarm/plan?chat=${S.chat.id}`);
  } catch (error) {
    S.plan = null;
  }
  renderPlan();
}

function renderPlan() {
  if (!S.plan) return;
  $("#swarm-auto").value = `${S.plan.auto_size} agent(s)`;
  $("#swarm-hint").textContent = `Auto reads ${S.plan.files} text file(s), ${bytes(S.plan.bytes)}, about ${S.plan.chunks} review part(s). Cap on this machine: ${S.plan.cap}.`;
  renderCombo();
}

function renderCombo() {
  const ai = $("#comb-ai-sub");
  const route = S.settings && S.settings.active ? S.settings.providers[S.settings.active] : null;
  if (ai) ai.textContent = route ? (route.model || route.model || S.settings.active) : "no key yet";
  const mcp = (S.connectors || []).filter((c) => (c.kind === "mcp" || c.kind === "http") && c.status === "connected");
  const mcpBox = $("#comb-mcp");
  const mcpStatus = $("#swarm-mcp-status");
  if (mcpBox && mcpStatus) {
    const ready = (S.swarm && S.swarm.mcp_ready) || mcp;
    if (ready.length) {
      mcpBox.classList.add("on");
      const first = ready[0];
      const tools = (first.tools || []).length;
      mcpStatus.textContent = `${first.name}${tools ? ` · ${tools} tools` : ""}`;
    } else {
      mcpBox.classList.remove("on");
      mcpStatus.textContent = "not connected";
    }
  }
  const sub = $("#comb-swarm-sub");
  if (sub) sub.textContent = S.plan ? `${S.plan.auto_size} agents dispatched` : "whole roster, lens by lens";
  const roster = (S.swarm && S.swarm.roster) || S.roster || [];
  const count = (S.swarm && S.swarm.roster_count) || roster.length;
  const line = $("#roster-line");
  if (line && count) {
    const subs = (S.swarm && S.swarm.subagent_count) || S.subagents || 0;
    line.textContent = `${count} named specialist agents and ${subs} named subagents are in the roster. ` +
      "Every file part is reviewed lens by lens: each task goes to a specialist whose lens matches it, " +
      "and that agent's subagents add their own focus checks. No API key is needed.";
  }
}

async function refreshSwarm() {
  if (!S.chat) return;
  try {
    const data = await api(`/api/swarm?chat=${S.chat.id}`);
    S.swarm = data;
    renderSwarm();
    if (data.auto) { S.plan = data.auto; renderPlan(); }
  } catch (error) { /* keep the last view */ }
}

function findingFixable(item) {
  return !!(item.fix && String(item.fix).trim()) && !["verified"].includes(item.status);
}

function renderSwarm() {
  const data = S.swarm;
  const stats = $("#swarm-stats");
  const agents = $("#agent-list");
  const findings = $("#swarm-findings");
  if (!data) {
    stats.innerHTML = '<p class="empty">No swarm pass yet.</p>';
    agents.innerHTML = "";
    findings.innerHTML = "";
    return;
  }
  renderCombo();
  const run = data.run || {};
  const tasks = data.tasks || {};
  const state = run.status || "idle";
  const live = data.agents_live || 0;
  const floor = data.floor || {};
  const counts = floor.counts || {};
  const progress = floor.progress || { done: tasks.done || 0, total: 0, percent: 0 };
  const rosterCount = data.roster_count || 0;
  const subCount = data.subagent_count || 0;
  stats.innerHTML = `
    <div class="stat"><b>${counts.working || live}</b><small>agents working</small></div>
    <div class="stat"><b>${counts.done || 0}</b><small>agents done</small></div>
    <div class="stat"><b>${rosterCount}</b><small>specialists in roster</small></div>
    <div class="stat"><b>${subCount}</b><small>subagents</small></div>
    <div class="stat"><b>${(data.findings || []).length}</b><small>findings</small></div>
    <div class="stat"><b>${data.patched || 0}</b><small>fixes applied</small></div>
    <div class="progress-line">
      <div class="progress-track"><i style="width:${progress.percent}%"></i></div>
      <span>${progress.done} / ${progress.total} review tasks · ${progress.percent}%</span>
    </div>
    <p class="swarm-state ${esc(state)}">${
      state === "running" ? "The combined swarm is running — every task is worked by a specialist whose lens matches it."
        : state === "starting" ? "The combined swarm is starting."
        : state === "error" ? "The swarm stopped with an error."
        : state === "stopped" ? "The swarm is stopped."
        : "The swarm is not running."
    }${live ? ` ${live} agent(s) live.` : ""}${run.mcp_name ? ` MCP: ${esc(run.mcp_name)}.` : ""}${run.model ? ` Model: ${esc(run.model)}.` : ""}</p>
    ${run.note && state !== "running" ? `<p class="swarm-note-line">${esc(run.note)}</p>` : ""}`;

  const floorAgents = floor.agents || [];
  const worked = floorAgents.filter((a) => a.status === "working" || a.status === "done");
  const rest = floorAgents.filter((a) => a.status !== "working" && a.status !== "done");
  const chip = (a) => `
    <div class="floor-agent ${esc(a.status)}">
      <span class="agent-dot ${a.status === "working" ? "live" : a.status === "done" ? "done" : "off"}"></span>
      <div class="floor-txt">
        <b>${esc(a.name || "Agent " + a.n)}</b>
        <small>${a.status === "working" ? esc(a.task || "working…") : a.status === "done" ? `${a.findings || 0} finding(s)` : "waiting"}</small>
      </div>
      ${a.findings ? `<span class="floor-count">${a.findings}</span>` : ""}
    </div>`;
  agents.innerHTML = floorAgents.length
    ? `<div class="floor-note">${counts.working || 0} working · ${counts.done || 0} done · ${counts.ready || 0} of ${counts.total || rosterCount} waiting — each specialist runs its own lens checks, and its subagents add their own focus.</div>
       <div class="floor-grid">${worked.slice(0, 60).map(chip).join("")}</div>
       ${rest.length ? `<details class="floor-rest"><summary>${rest.length} more agent(s) ready</summary><div class="floor-grid">${rest.slice(0, 120).map(chip).join("")}</div></details>` : ""}`
    : '<p class="empty">Start a combined pass. The whole roster — every specialist and subagent — works your code.</p>';

  const statusLabel = (s, hasFix) => ({
    found: hasFix ? "waiting for your yes" : "needs a person",
    patched: "patch written — needs a look",
    verified: "fix applied and syntax checked", "needs-person": "needs a person",
  }[s] || s);
  const list = data.findings || [];
  findings.innerHTML = list.length ? list.slice(0, 120).map((item) => {
    const sev = String(item.severity || "info").toLowerCase();
    const fixable = findingFixable(item);
    let src = item.source && item.source !== "agent" ? item.source : "AI agent";
    if (src === "keyless") src = "keyless agent";
    else if (src === "lens") src = "lens engine";
    else if (src.startsWith("subagent:")) src = src.slice(9) + " (subagent)";
    const who = item.agent_name ? `${item.agent_name} found this` : "";
    return `<div class="swarm-finding sev-${esc(sev)} ${esc(item.status || "")}">
      <div class="finding-top">
        <span class="sev ${esc(sev)}">${esc(sev)}</span>
        <b>${esc(item.title || "Finding")}</b>
        <span class="src-badge">${esc(src)}</span>
        ${who ? `<span class="src-badge agent-badge">${esc(who)}</span>` : ""}
      </div>
      <small>${esc(item.path)}:${esc(item.line || "?")} · ${esc(statusLabel(item.status, !!(item.fix && String(item.fix).trim())))}</small>
      ${item.why ? `<p>${esc(item.why)}</p>` : ""}
      ${item.fix ? `<pre class="fix-line">${esc(item.fix)}</pre>` : ""}
      <div class="finding-actions">
        ${fixable ? `<button class="primary tiny" type="button" data-fix-id="${item.id}">Approve this fix</button>` : ""}
        ${!item.fix ? '<span class="muted">No automatic single-line fix. Read the guidance and patch it by hand.</span>' : ""}
        ${item.status === "verified" ? '<span class="pill ok">fixed</span>' : ""}
      </div>
    </div>`;
  }).join("") : '<p class="empty">No findings yet. Findings from rules, AI and MCP appear here. Nothing changes until you approve a fix.</p>';

  const fixable = list.filter(findingFixable);
  const withFix = list.filter((f) => f.fix && String(f.fix).trim());
  const btn = $("#fix-all-btn");
  const solveBtn = $("#solve-all-btn");
  const bar = $("#fix-bar");
  fillFixWorkers(data.solvers);
  if (fixable.length) {
    btn.hidden = false;
    btn.textContent = `Approve ${fixable.length} fix${fixable.length === 1 ? "" : "es"}`;
    if (solveBtn) {
      solveBtn.hidden = false;
      solveBtn.textContent = withFix.length ? `Solve ${withFix.length} by itself` : "Solve by itself";
    }
    bar.hidden = false;
    bar.innerHTML = `<b>${withFix.length}</b> finding(s) have a suggested line. <b>${list.length - withFix.length}</b> need a person. Nothing is patched until you agree. Pick a worker and approve, or click <b>Solve all by itself</b> and Smartoai.code picks a connected MCP or an installed free agent.`;
  } else {
    btn.hidden = true;
    if (solveBtn) solveBtn.hidden = true;
    bar.hidden = true;
  }

  const links = $("#swarm-links");
  const id = data.chat_id || (S.chat && S.chat.id);
  const failed = tasks.error || 0;
  links.innerHTML = id && (list.length || data.patched || failed)
    ? `<a class="ghost tiny" href="/api/swarm/report.md?chat=${esc(id)}">Report .md</a>
       <a class="ghost tiny" href="/api/swarm/patches.diff?chat=${esc(id)}">Patches .diff</a>
       <a class="ghost tiny" href="/api/swarm/sarif?chat=${esc(id)}">SARIF</a>
       ${failed && state !== "running" ? `<button class="ghost tiny" type="button" id="retry-errors-btn">Retry ${failed} failed task${failed === 1 ? "" : "s"}</button>` : ""}`
    : "";
  fillAutopilot(data.autopilot);
  renderAutopilotNote(data.autopilot);
}

function fillFixWorkers(solvers) {
  const sel = $("#fix-worker");
  if (!sel) return;
  const keep = sel.value;
  const info = solvers || (S.swarm && S.swarm.solvers) || { workers: [], free_agents: [] };
  let html = '<option value="">Auto — connected MCP first, then a free coding agent</option>';
  (info.workers || []).forEach((w) => {
    html += `<option value="${esc(w.id)}">${esc(w.name)} (${esc(w.label || w.kind)}${w.preset ? `, ${esc(w.preset)}` : ""})</option>`;
  });
  (info.free_agents || []).filter((a) => a.installed).forEach((a) => {
    html += `<option value="free:${esc(a.preset)}">Free: ${esc(a.name)} (installed, no key)</option>`;
  });
  sel.innerHTML = html;
  if (Array.from(sel.options).some((o) => o.value === keep)) sel.value = keep;
  const hint = $("#fix-worker-hint");
  if (hint) {
    const names = (info.free_agents || []).map((a) => `${a.name}: ${a.installed ? "installed" : "not installed"}`).join(" · ");
    hint.textContent = "Auto picks a connected MCP first, then an installed free coding agent (OpenCode, Muse Code, Crush or Goose). "
      + (names ? `${names}. ` : "") + "No changes run until you approve.";
  }
}

function renderAutoChoices() {
  const skillSel = $("#auto-skill");
  if (skillSel) {
    const keep = skillSel.value || "general";
    const skills = S.skills || [];
    if (skills.length) {
      skillSel.innerHTML = skills.map((s) => `<option value="${esc(s.id)}">${esc(s.name)}</option>`).join("");
      skillSel.value = skills.some((s) => s.id === keep) ? keep : "general";
    }
  }
  const sec = $("#auto-worker");
  if (sec) {
    const keep = sec.value;
    const main = $("#swarm-worker");
    sec.innerHTML = main ? main.innerHTML.replace("Built-in white hat (AI model)", "Auto: built-in AI + any connected MCP") : '<option value="">Auto: built-in AI + any connected MCP</option>';
    if (keep && Array.from(sec.options).some((o) => o.value === keep)) sec.value = keep;
  }
}

function fillAutopilot(auto) {
  const on = $("#auto-on");
  const interval = $("#auto-interval");
  const sig = auto ? JSON.stringify([auto.enabled, auto.interval_min, auto.skill || "", auto.connector_id || ""]) : "none";
  renderAutoChoices();
  // Do not reset a choice the user is making while the 3 s refresh runs.
  if (S.autoSig === sig && auto && $("#auto-worker") && $("#auto-worker").value) return;
  if (S.autoSig === sig && !auto) return;
  S.autoSig = sig;
  if (!auto) {
    on.checked = false;
    interval.value = 60;
    const skill = $("#auto-skill"); if (skill) skill.value = "general";
    const worker = $("#auto-worker"); if (worker) worker.value = "";
    return;
  }
  on.checked = !!auto.enabled;
  interval.value = auto.interval_min || 60;
  const skill = $("#auto-skill");
  if (skill && auto.skill) skill.value = auto.skill;
  const worker = $("#auto-worker");
  if (worker) {
    const wanted = auto.connector_id || "";
    worker.value = Array.from(worker.options).some((o) => o.value === wanted) ? wanted : "";
  }
}

function renderAutopilotNote(auto) {
  const note = $("#auto-note");
  if (!note) return;
  if (!auto) {
    note.className = "form-note";
    note.textContent = "Autopilot is off. Pick the options above, turn it on, then save.";
    return;
  }
  if (auto.enabled) {
    const now = (S.swarm && S.swarm.now) || Date.now() / 1000;
    const left = Math.max(0, Math.round((Number(auto.next_run_at || 0) - now) / 60));
    note.className = "form-note ok";
    note.textContent = `Autopilot is on. Next pass in about ${left} min. Runs so far: ${auto.runs || 0}. Last: ${auto.last_status || "on"}.`;
  } else {
    note.className = "form-note";
    note.textContent = `Autopilot is off. ${auto.last_status || ""}`;
  }
}

async function startSwarm(retryErrors = false) {
  if (!S.chat) await newChat();
  if (!S.chat) return;
  const note = $("#swarm-note");
  note.className = "form-note";
  note.textContent = retryErrors ? "Retrying failed tasks…" : "Starting the combined pass…";
  try {
    const raw = Number($("#swarm-size").value);
    const data = await api("/api/swarm/start", {
      method: "POST",
      body: JSON.stringify({
        chat_id: S.chat.id,
        size: Number.isFinite(raw) && raw > 0 ? raw : 0,
        instruction: $("#swarm-extra").value.trim(),
        connector_id: $("#swarm-worker").value || "",
        retry_errors: retryErrors,
      }),
    });
    if (!data.ok) {
      note.className = "form-note err";
      note.textContent = data.error || "The swarm did not start.";
      return;
    }
    note.className = "form-note ok";
    note.textContent = data.message || "The swarm started.";
    S.swarm = data.swarm;
    renderSwarm();
    maybeRating();
  } catch (error) {
    note.className = "form-note err";
    note.textContent = error.message;
  }
}

async function stopSwarm() {
  if (!S.chat) return;
  const note = $("#swarm-note");
  note.className = "form-note";
  note.textContent = "Stopping the agents…";
  try {
    const data = await api("/api/swarm/stop", {
      method: "POST", body: JSON.stringify({ chat_id: S.chat.id }),
    });
    S.swarm = data.swarm;
    renderSwarm();
    fillAutopilot(data.swarm && data.swarm.autopilot);
    note.className = "form-note ok";
    note.textContent = "The swarm stopped. Autopilot is paused for this chat.";
  } catch (error) {
    note.className = "form-note err";
    note.textContent = error.message;
  }
}

async function saveAutopilot() {
  if (!S.chat) return;
  const note = $("#auto-note");
  note.className = "form-note";
  note.textContent = "Saving…";
  try {
    const raw = Number($("#swarm-size").value);
    const data = await api("/api/autopilot", {
      method: "POST",
      body: JSON.stringify({
        chat_id: S.chat.id,
        enabled: $("#auto-on").checked,
        interval_min: Number($("#auto-interval").value) || 60,
        size: Number.isFinite(raw) && raw > 0 ? raw : 0,
        instruction: $("#swarm-extra").value.trim(),
        connector_id: ($("#auto-worker") && $("#auto-worker").value) || $("#swarm-worker").value || "",
        skill: ($("#auto-skill") && $("#auto-skill").value) || "general",
      }),
    });
    if (!data.ok) {
      note.className = "form-note err";
      note.textContent = data.error || "Autopilot was not saved.";
      return;
    }
    S.swarm = data.swarm;
    fillAutopilot(data.autopilot);
    renderSwarm();
    toast("Autopilot saved.");
  } catch (error) {
    note.className = "form-note err";
    note.textContent = error.message;
  }
}

async function approveFixes(ids, auto = false) {
  if (!S.chat) return;
  const list = (S.swarm && S.swarm.findings) || [];
  const chosen = ids ? list.filter((f) => ids.includes(Number(f.id))) : list.filter(findingFixable);
  const count = chosen.length;
  const withLine = (ids ? chosen : list.filter(findingFixable)).filter((f) => f.fix && String(f.fix).trim()).length;
  const noAuto = ids ? 0 : list.length - list.filter((f) => f.fix && String(f.fix).trim()).length;
  const pick = ($("#fix-worker") && $("#fix-worker").value) || "";
  const worker = pick || (($("#swarm-worker") && $("#swarm-worker").value) || "");
  const autoText = auto
    ? `Smartoai.code will try to solve ${count} finding(s) by itself, using your selected worker or auto-picking a connected MCP first and then an installed free coding agent (OpenCode, Muse Code, Crush or Goose). It changes only this chat's patched working copy, checks Syntax, and puts a file back if it breaks. The uploaded source stays unchanged.${noAuto ? ` ${noAuto} finding(s) still need a person.` : ""}`
    : `You agree to apply ${count} suggested fix line(s) to this chat's patched working copy. The uploaded source stays unchanged, and each patched file is syntax-checked again.${noAuto ? ` ${noAuto} finding(s) still need a person.` : ""}`;
  const ok = await askConfirm(auto ? "Let Smartoai.code solve these findings?" : "Do you agree to fix these findings?", autoText, auto ? `Yes, solve ${count} by itself` : `Yes, apply ${count} fix${count === 1 ? "" : "es"}`);
  if (!ok) return;
  try {
    const data = await api("/api/swarm/fix", {
      method: "POST",
      body: JSON.stringify({
        chat_id: S.chat.id, approve: true, finding_ids: ids || undefined,
        auto_solve: auto,
        connector_id: auto ? (worker || undefined) : (worker || undefined),
      }),
    });
    if (!data.ok) {
      if (data.need_worker) {
        if (data.solvers) { S.swarm = { ...(S.swarm || {}), solvers: data.solvers }; fillFixWorkers(data.solvers); }
        toast(data.error || "No worker is ready. Connect an MCP or install a free agent.", 9000);
      } else {
        toast(data.error || "The fix did not run.", 6000);
      }
      return;
    }
    const r = data.result || {};
    const cf = r.connector_fix || {};
    S.swarm = data.swarm;
    renderSwarm();
    toast(data.report || (`Fix run: ${r.checked || 0} checked, ${r.verified || 0} verified, ${r.manual || 0} need a person.` +
      (cf.ran ? ` ${cf.name || "Worker"} fixed ${(cf.changed || []).length} file(s)${(cf.rejected || []).length ? `, ${(cf.rejected || []).length} put back` : ""}.` : "")), 9000);
    if (S.chat) await openChat(S.chat.id, { silent: true });
    loadPosture();
  } catch (error) {
    toast(error.message, 6000);
  }
}

/* -------------------------------------------------------------------- MCP */

function applyConnectorsPayload(data) {
  if (!data) return;
  if (Array.isArray(data.connectors)) S.connectors = data.connectors;
  if (Array.isArray(data.presets)) S.connPresets = data.presets;
  if (Array.isArray(data.runs)) S.connRuns = data.runs;
  S.mcp = (S.connectors || []).filter((c) => c.kind === "mcp" || c.kind === "http");
}

function closeMcp() {
  const panel = $("#mcp-panel");
  if (!panel || panel.hidden) return;
  panel.hidden = true;
  panel.setAttribute("aria-hidden", "true");
  syncBackdrop();
}

async function openMcp() {
  closeDrawer(); closeSwarm(); closeTokens(); closeSecurity();
  const panel = $("#mcp-panel");
  panel.hidden = false;
  panel.setAttribute("aria-hidden", "false");
  setBackdrop(true);
  renderMcpForm();
  renderMcp();
  await refreshConnectorData();
  renderMcp();
}

function mcpConnections() {
  return (S.connectors || []).filter((c) => c.kind === "mcp" || c.kind === "http");
}

function renderMcp() {
  const list = mcpConnections();
  const box = $("#mcp-list");
  if (!list.length) {
    box.innerHTML = '<p class="empty">No MCP connection yet. Add the wrapper URL of your coding agent below, or a local MCP server.</p>';
  } else {
    box.innerHTML = list.map((c) => {
      const tools = c.tools || [];
      const status = c.status || "new";
      return `<div class="mcp-card">
        <div class="mcp-card-top">
          <div><b>${esc(c.name)}</b><small>${c.kind === "mcp" ? "MCP server" : "Agent wrapper URL"} · ${esc(c.url || c.command || "")}</small></div>
          <span class="pill ${esc(status)}">${esc({ connected: "ready", missing: "not installed", error: "needs a look", new: "not tested" }[status] || status)}</span>
        </div>
        ${c.detail ? `<p class="mcp-detail">${esc(c.detail)}</p>` : ""}
        ${tools.length ? `<div class="tool-chips">${tools.slice(0, 8).map((t) => `<span>${esc(t.name)}</span>`).join("")}${tools.length > 8 ? `<span>+${tools.length - 8}</span>` : ""}</div>` : ""}
        <div class="row-actions">
          <button class="ghost tiny" type="button" data-mcp-test="${esc(c.id)}">Test</button>
          <button class="ghost tiny danger" type="button" data-mcp-del="${esc(c.id)}">Delete</button>
        </div>
      </div>`;
    }).join("");
  }
  renderMcpUse();
  renderMcpRuns();
  const badge = $("#mcp-badge");
  if (badge) badge.textContent = String(mcpConnections().length);
}

function renderMcpForm() {
  const mode = $("#mcp-mode").value;
  $("#mcp-url-wrap").hidden = mode !== "url";
  $("#mcp-cmd-wrap").hidden = mode !== "command";
  const presets = (S.connPresets || []).filter((p) => p.kind === "mcp");
  const sel = $("#mcp-preset");
  sel.innerHTML = '<option value="">Custom command</option>' + presets.map((p) => `<option value="${esc(p.preset)}">${esc(p.name)}</option>`).join("");
}

function fillMcpPreset() {
  const preset = (S.connPresets || []).find((p) => p.preset === $("#mcp-preset").value);
  if (!preset) return;
  $("#mcp-command").value = preset.command || "npx";
  $("#mcp-args").value = (preset.args || []).join(" ");
  if (!$("#mcp-name").value.trim()) $("#mcp-name").value = preset.name || "";
  const hint = $("#mcp-key-hint");
  if (hint) hint.textContent = preset.key_optional
    ? "This MCP server is free. The key is optional. Add one only if the server asks for it."
    : (preset.auth || "Add the key this server needs. It stays on this machine.");
}

function fillMcpFromJson() {
  const raw = $("#mcp-json").value.trim();
  try {
    const data = JSON.parse(raw);
    const servers = data.mcpServers || data.servers || data;
    const key = Object.keys(servers)[0];
    const entry = servers[key];
    if (!entry || !entry.command) throw new Error("No server with a command was found.");
    $("#mcp-mode").value = "command";
    renderMcpForm();
    $("#mcp-preset").value = "";
    $("#mcp-name").value = key;
    $("#mcp-command").value = entry.command;
    $("#mcp-args").value = (entry.args || []).join(" ");
    $("#mcp-env").value = Object.entries(entry.env || {}).map(([k, v]) => `${k}=${v}`).join("\n");
    $("#mcp-note").className = "form-note ok";
    $("#mcp-note").textContent = "Filled from the pasted MCP config. Add the API key, then save.";
  } catch (error) {
    $("#mcp-note").className = "form-note err";
    $("#mcp-note").textContent = `Could not read the JSON: ${error.message}`;
  }
}

function resetMcpForm() {
  $("#mcp-name").value = "";
  $("#mcp-url").value = "";
  $("#mcp-key").value = "";
  $("#mcp-command").value = "";
  $("#mcp-args").value = "";
  $("#mcp-env").value = "";
  $("#mcp-json").value = "";
  $("#mcp-preset").value = "";
  $("#mcp-note").textContent = "";
  $("#mcp-note").className = "form-note";
  S.mcpPreset = "";
}

async function saveMcp(event) {
  event.preventDefault();
  const note = $("#mcp-note");
  const name = $("#mcp-name").value.trim();
  const key = $("#mcp-key").value.trim();
  const mode = $("#mcp-mode").value;
  if (!name) { note.className = "form-note err"; note.textContent = "Give this MCP connection a name."; return; }
  const preset = (S.connPresets || []).find((p) => p.preset === $("#mcp-preset").value);
  const keyOptional = mode === "command" && ((preset && preset.key_optional) || !$("#mcp-preset").value);
  if (!key && !keyOptional) { note.className = "form-note err"; note.textContent = "Add the required API key for this MCP connection."; return; }
  let payload;
  if (mode === "url") {
    const url = $("#mcp-url").value.trim();
    if (!/^https?:\/\//i.test(url)) { note.className = "form-note err"; note.textContent = "Add a full wrapper URL that starts with http:// or https://."; return; }
    payload = { name, kind: "http", url, method: "POST", api_key: key, description: "Agent MCP endpoint (wrapper)", timeout: 180 };
  } else {
    const command = $("#mcp-command").value.trim();
    if (!command) { note.className = "form-note err"; note.textContent = "Add the command that starts the MCP server, for example npx."; return; }
    payload = {
      name, kind: "mcp", preset: $("#mcp-preset").value || "", command,
      args: $("#mcp-args").value.trim(), env: $("#mcp-env").value, api_key: key, timeout: 180,
    };
  }
  note.className = "form-note";
  note.textContent = mode === "url" ? "Testing the wrapper URL…" : "Starting the MCP server and listing its tools…";
  try {
    const data = await api("/api/connectors", { method: "POST", body: JSON.stringify(payload) });
    applyConnectorsPayload(data);
    renderMcp();
    if (data.ok) {
      note.className = "form-note ok";
      note.textContent = (data.test && data.test.detail) || "MCP is ready.";
      resetMcpFormKeepingNote(note.textContent);
      await refreshChats();
      renderSidebar();
      await openSwarmIfNeeded();
    } else {
      note.className = "form-note err";
      note.textContent = (data.test && data.test.detail) || data.error || "The MCP connection is saved, but it did not answer.";
    }
  } catch (error) {
    note.className = "form-note err";
    note.textContent = error.message;
  }
}

function resetMcpFormKeepingNote(text) {
  resetMcpForm();
  $("#mcp-note").className = "form-note ok";
  $("#mcp-note").textContent = text;
}

async function openSwarmIfNeeded() {
  if (S.swarmOpened) { await refreshConnectorData(); fillSwarmWorkers(); await refreshSwarm(); }
}

async function testMcp(id) {
  try {
    const data = await api("/api/connectors/test", { method: "POST", body: JSON.stringify({ id }) });
    applyConnectorsPayload(data);
    renderMcp();
    toast((data.test && data.test.detail) || (data.ok ? "MCP is ready." : "MCP test failed."), 5000);
  } catch (error) { toast(error.message, 5000); }
}

async function deleteMcp(id) {
  const ok = await askConfirm("Remove this MCP connection?", "Its saved key and run history are deleted from your account.", "Remove MCP");
  if (!ok) return;
  try {
    const data = await api("/api/connectors/delete", { method: "POST", body: JSON.stringify({ id }) });
    applyConnectorsPayload(data);
    renderMcp();
    await refreshChats();
    toast("MCP connection removed.");
  } catch (error) { toast(error.message, 5000); }
}

function selectedMcpUse() {
  const id = $("#mcp-use-select").value;
  return mcpConnections().find((c) => c.id === id) || null;
}

function renderMcpUse() {
  const list = mcpConnections();
  const sel = $("#mcp-use-select");
  const keep = sel.value;
  if (!list.length) {
    sel.innerHTML = '<option value="">No MCP connection yet</option>';
    $("#mcp-tool-wrap").hidden = true;
    $("#mcp-args-wrap").hidden = true;
    $("#mcp-prompt-wrap").hidden = true;
    return;
  }
  sel.innerHTML = list.map((c) => `<option value="${esc(c.id)}">${esc(c.name)} (${c.kind === "mcp" ? "MCP server" : "agent wrapper"})</option>`).join("");
  if (list.some((c) => c.id === keep)) sel.value = keep;
  fillMcpUseFields();
}

function fillMcpUseFields() {
  const c = selectedMcpUse();
  if (!c) return;
  const isMcp = c.kind === "mcp";
  $("#mcp-tool-wrap").hidden = !isMcp;
  $("#mcp-args-wrap").hidden = !isMcp;
  $("#mcp-prompt-wrap").hidden = isMcp;
  if (isMcp) {
    const sel = $("#mcp-tool-select");
    const tools = c.tools || [];
    sel.innerHTML = tools.length ? tools.map((t) => `<option value="${esc(t.name)}">${esc(t.name)}</option>`).join("") : '<option value="">No tools listed. Test the server first.</option>';
    fillMcpToolArgs();
  }
}

function fillMcpToolArgs() {
  const c = selectedMcpUse();
  if (!c) return;
  const tool = (c.tools || []).find((t) => t.name === $("#mcp-tool-select").value);
  const schema = tool && (tool.input_schema || tool.inputSchema || {});
  const props = (schema && schema.properties) || {};
  const args = {};
  Object.keys(props).forEach((k) => {
    if (k === "path" || k === "directory" || k === "file") args[k] = "{source}";
  });
  $("#mcp-tool-args").value = Object.keys(args).length ? JSON.stringify(args) : "{}";
  $("#mcp-tool-hint").textContent = tool && tool.description ? tool.description.slice(0, 220) : "Use {source} to point the tool at this chat's code folder.";
}

function renderMcpRuns() {
  const box = $("#mcp-runs");
  const runs = (S.connRuns || []).slice(0, 6);
  if (!runs.length) {
    box.innerHTML = '<p class="empty">No MCP run yet.</p>';
    return;
  }
  box.innerHTML = runs.map((r) => `<div class="run-row ${r.ok ? "ok" : "bad"}">
    <b>${esc(r.connector_name || "MCP")}</b>
    <span>${esc(r.action || "")} · ${r.ok ? "ok" : "failed"} · ${Number(r.duration || 0).toFixed(1)}s</span>
    <small>${esc(String(r.error || r.output || "").slice(0, 150))}</small>
  </div>`).join("");
}

async function runMcpOnChat() {
  const c = selectedMcpUse();
  const note = $("#mcp-run-note");
  const out = $("#mcp-output");
  if (!S.chat) { note.className = "form-note err"; note.textContent = "Open a chat first."; return; }
  if (!c) { note.className = "form-note err"; note.textContent = "Add an MCP connection first."; return; }
  const payload = { id: c.id, chat_id: S.chat.id };
  if (c.kind === "mcp") {
    payload.tool = $("#mcp-tool-select").value;
    payload.args = $("#mcp-tool-args").value.trim() || "{}";
  } else {
    payload.prompt = $("#mcp-prompt").value.trim();
  }
  note.className = "form-note";
  note.textContent = c.kind === "mcp" ? "Calling the MCP tool…" : `Running ${c.name} on a copy of this chat's code…`;
  out.hidden = true;
  $("#mcp-run").disabled = true;
  try {
    const data = await api("/api/connectors/run", { method: "POST", body: JSON.stringify(payload) });
    applyConnectorsPayload(data);
    if (data.ok || data.output) {
      note.className = "form-note " + (data.ok ? "ok" : "err");
      let text = data.ok ? `${c.name} finished in ${Number(data.duration || 0).toFixed(1)}s.` : `${c.name} returned a problem. ${data.error || ""}`.trim();
      if (data.ok && (data.changed || []).length) text += ` Changed files in the working copy: ${data.changed.join(", ")}.`;
      note.textContent = text;
      out.hidden = false;
      out.textContent = (data.output || data.error || "No output.") + (data.diff ? `\n\n--- changes in the working copy ---\n${data.diff}` : "");
    } else {
      note.className = "form-note err";
      note.textContent = data.error || "The MCP connection did not run.";
    }
    renderMcp();
    if (S.chat && data.chat_id) {
      S.chat = await api(`/api/chats/${S.chat.id}`);
      S.threadSig = "";
      renderThread(true);
    }
    await refreshChats();
  } catch (error) {
    note.className = "form-note err";
    note.textContent = error.message;
  } finally {
    $("#mcp-run").disabled = false;
  }
}

/* ---------------------------------------------------------------- posture */

async function loadPosture() {
  const box = $("#posture");
  if (!box) return;
  box.innerHTML = '<p class="empty pad">Reading your real findings…</p>';
  try {
    const [d, a] = await Promise.all([api("/api/dashboard"), api("/api/activity?limit=40")]);
    renderPosture(d, a.activity || []);
  } catch (error) {
    box.innerHTML = `<p class="empty pad">Could not load posture: ${esc(error.message)}</p>`;
  }
}

function renderPosture(d, activity) {
  const score = d.score;
  const scoreText = score === null ? "—" : String(score);
  const sevMax = Math.max(1, ...SEV_ORDER.map((s) => d.by_severity[s] || 0));
  const sevRows = SEV_ORDER.map((s) => {
    const n = d.by_severity[s] || 0;
    return `<div class="sev-row"><span class="sev ${s}">${s}</span><div class="sev-track"><i class="${s}" style="width:${Math.round((n / sevMax) * 100)}%"></i></div><b>${n}</b></div>`;
  }).join("");
  const srcNames = { rules: "Built-in rules", agent: "AI agents", mcp: "MCP" };
  const srcRows = Object.keys(d.by_source || {}).length
    ? Object.entries(d.by_source).map(([k, n]) => `<div class="kv"><span>${esc(srcNames[k] || k)}</span><b>${n}</b></div>`).join("")
    : '<p class="empty">No findings yet. Nothing is seeded.</p>';
  const files = (d.top_files || []).length
    ? d.top_files.map((f) => `<div class="file-row"><code>${esc(f.path)}</code><b>${f.count}</b></div>`).join("")
    : '<p class="empty">Run a scan to see files that need the most attention.</p>';
  const acts = activity.length
    ? activity.map((item) => `<div class="act-row"><span class="act-dot ${esc(item.kind || "")}"></span><div><b>${esc(item.text)}</b><small>${timeAgo(item.created_at)} · ${esc(item.kind || "event")}</small></div></div>`).join("")
    : '<p class="empty">No activity yet. Real actions appear here as you work.</p>';
  const mcp = d.mcp || [];
  const cloud = d.cloud || {};
  $("#posture").innerHTML = `
    <div class="posture-grid">
      <div class="posture-card score-card">
        <span class="side-label">Security posture</span>
        <div class="score-ring" style="--score:${score === null ? 0 : score}">
          <div><b>${scoreText}</b><small>${score === null ? "no data yet" : "risk score"}</small></div>
        </div>
        <p>${score === null ? "No findings yet. Run a combined pass to get a real score." : "This score comes from open findings in this account. Fixed findings stop lowering it."}</p>
        <div class="score-stats">
          <div><b>${d.total}</b><small>findings</small></div>
          <div><b>${d.open}</b><small>open</small></div>
          <div><b>${d.fixed}</b><small>fixed</small></div>
          <div><b>${d.scans}</b><small>passes</small></div>
        </div>
      </div>
      <div class="posture-card">
        <span class="side-label">Findings by severity</span>
        ${sevRows}
        <span class="side-label" style="margin-top:16px">Where they came from</span>
        ${srcRows}
      </div>
      <div class="posture-card">
        <span class="side-label">Files that need attention</span>
        ${files}
      </div>
      <div class="posture-card">
        <span class="side-label">MCP used in this project</span>
        ${mcp.length
          ? mcp.map((c) => `<div class="kv"><span>${esc(c.name)}</span><b>${(c.tools || []).length} tools</b></div>`).join("")
          : '<p class="empty">No MCP connected yet. Add one in MCP to make the combined pass stronger.</p>'}
        <span class="side-label" style="margin-top:16px">Storage backend</span>
        <div class="kv"><span>${esc(cloud.provider || "local disk")}</span><b>${cloud.enabled ? "cloud on" : "local"}</b></div>
        <p class="tiny-note">${esc(cloud.detail || "")}</p>
        <span class="side-label" style="margin-top:16px">Isolation</span>
        <p class="tiny-note">Chats, source files, findings, MCP connections and API tokens belong to one account. Another account cannot open them by id.</p>
      </div>
    </div>
    <div class="posture-card activity-card">
      <div class="side-label-row"><span class="side-label">Activity</span><button class="ghost tiny" type="button" id="posture-refresh">Refresh</button></div>
      <div class="activity-list">${acts}</div>
    </div>`;
  const btn = $("#posture-refresh");
  if (btn) btn.addEventListener("click", loadPosture);
}

/* ---------------------------------------------------------------- preview */

function refreshPreview() {
  const frame = $("#preview-frame");
  frame.src = `/welcome?pv=${Date.now()}`;
}

function setPreviewSize(size) {
  const wrap = $("#preview-frame-wrap");
  wrap.classList.remove("size-tablet", "size-phone");
  if (size === "tablet") wrap.classList.add("size-tablet");
  if (size === "phone") wrap.classList.add("size-phone");
  $$(".preview-tools [data-size]").forEach((b) => b.classList.toggle("active", b.dataset.size === size));
}

/* ----------------------------------------------------------------- tokens */

function closeTokens() {
  const panel = $("#tokens-panel");
  if (!panel || panel.hidden) return;
  panel.hidden = true;
  panel.setAttribute("aria-hidden", "true");
  syncBackdrop();
}

async function openTokens() {
  closeDrawer(); closeSwarm(); closeMcp(); closeSecurity();
  const panel = $("#tokens-panel");
  panel.hidden = false;
  panel.setAttribute("aria-hidden", "false");
  setBackdrop(true);
  $("#token-note").textContent = "";
  const sample = $("#api-sample");
  sample.textContent = `curl -X POST ${API_ORIGIN}/api/v1/scan \\\n  -H "Authorization: Bearer vg_..." \\\n  -H "Content-Type: application/json" \\\n  -d '{"chat_id":"${S.chat ? S.chat.id : "YOUR_CHAT_ID"}"}'`;
  try {
    const data = await api("/api/tokens");
    S.tokens = data.tokens || [];
    renderTokens();
  } catch (error) {
    $("#token-note").textContent = error.message;
  }
}

function renderTokens() {
  const box = $("#token-list");
  if (!S.tokens.length) {
    box.innerHTML = '<p class="empty">No API token yet.</p>';
    return;
  }
  box.innerHTML = S.tokens.map((t) => `<div class="token-row ${t.revoked ? "revoked" : ""}">
    <div><b>${esc(t.name)}</b><small>${esc(t.prefix)}… · created ${timeAgo(t.created_at)}${t.last_used_at ? ` · last used ${timeAgo(t.last_used_at)}` : " · never used"}${t.revoked ? " · revoked" : ""}</small></div>
    ${t.revoked ? "" : `<button class="ghost tiny danger" type="button" data-revoke="${esc(t.id)}">Revoke</button>`}
  </div>`).join("");
}

async function createToken(event) {
  event.preventDefault();
  const note = $("#token-note");
  note.className = "form-note";
  note.textContent = "Creating…";
  try {
    const data = await api("/api/tokens", { method: "POST", body: JSON.stringify({ name: $("#token-name").value.trim() || "CI token" }) });
    S.tokens = data.tokens || [];
    $("#token-value").textContent = data.token.token;
    $("#token-new").hidden = false;
    $("#token-name").value = "";
    renderTokens();
    note.className = "form-note ok";
    note.textContent = "Token created. Copy it now.";
  } catch (error) {
    note.className = "form-note err";
    note.textContent = error.message;
  }
}

async function revokeToken(id) {
  const ok = await askConfirm("Revoke this token?", "Requests with this token will be refused from now on.", "Revoke token");
  if (!ok) return;
  try {
    const data = await api("/api/tokens/revoke", { method: "POST", body: JSON.stringify({ id }) });
    S.tokens = data.tokens || [];
    renderTokens();
    toast("Token revoked.");
  } catch (error) { toast(error.message, 5000); }
}

/* ----------------------------------------------------------------- rating */

function paintRatingStars(stars) {
  $$("#rate-stars [data-star]").forEach((btn) => btn.classList.toggle("on", Number(btn.dataset.star) <= stars));
}

function showRating(force) {
  if (!force && (S.ratingShown || S.ratingDone)) return;
  S.ratingShown = true;
  paintRatingStars(S.ratingDone || 0);
  $("#rate-card").hidden = false;
}

function hideRating() { $("#rate-card").hidden = true; }

async function sendRating(stars) {
  if (S.ratingBusy) return;
  S.ratingBusy = true;
  paintRatingStars(stars);
  try {
    const data = await api("/api/rating", { method: "POST", body: JSON.stringify({ stars }) });
    S.ratingDone = data.stars || stars;
    $("#rate-note").textContent = `Thank you. You gave ${S.ratingDone} star(s).`;
    setTimeout(hideRating, 1400);
  } catch (error) { $("#rate-note").textContent = error.message; }
  finally { S.ratingBusy = false; }
}

async function dismissRating() {
  hideRating();
  try { await api("/api/rating/dismiss", { method: "POST" }); } catch (error) { /* keep closed */ }
}

async function maybeRating() {
  if (S.ratingShown || S.ratingDone) return;
  try {
    const data = await api("/api/auth/me");
    if (data.show_rating) showRating();
  } catch (error) { /* not important */ }
}

/* --------------------------------------------------------------- sidebar */

function isMobile() { return window.innerWidth <= 900; }

function syncSidebarBackdrop() {
  const open = isMobile() && $("#sidebar").classList.contains("open");
  $("#side-backdrop").hidden = !open;
}

function closeMobileSidebar() {
  $("#sidebar").classList.remove("open");
  syncSidebarBackdrop();
}

function toggleSidebar() {
  if (isMobile()) {
    const open = $("#sidebar").classList.toggle("open");
    syncSidebarBackdrop();
    return;
  }
  const shell = $("#shell");
  const hidden = shell.classList.toggle("sidebar-collapsed");
  localStorage.setItem("vigil.sidebar", hidden ? "hidden" : "shown");
  renderHeader();
}

function hideSidebar() {
  if (isMobile()) { closeMobileSidebar(); return; }
  $("#shell").classList.add("sidebar-collapsed");
  localStorage.setItem("vigil.sidebar", "hidden");
}

/* --------------------------------------------------------------- security */

function closeSecurity() {
  const panel = $("#security-panel");
  if (!panel || panel.hidden) return;
  panel.hidden = true;
  panel.setAttribute("aria-hidden", "true");
  syncBackdrop();
}

async function openSecurity() {
  closeDrawer(); closeSwarm(); closeMcp(); closeTokens();
  const panel = $("#security-panel");
  panel.hidden = false;
  panel.setAttribute("aria-hidden", "false");
  setBackdrop(true);
  $("#twofa-note").textContent = "";
  $("#alerts-note").textContent = "";
  await refreshSecurity();
}

async function refreshSecurity() {
  try {
    const data = await api("/api/security");
    S.security = data;
    renderAlertBadge(data.unread || 0);
    renderSecurity();
  } catch (error) {
    $("#twofa-status").textContent = `Could not load security: ${error.message}`;
  }
}

function renderSecurity() {
  const d = S.security;
  if (!d) return;
  const tf = d.two_factor || {};
  $("#twofa-status").textContent = tf.enabled
    ? `2FA is on. Backup codes left: ${tf.backup_codes_left || 0}. Login and important actions ask for a code or a backup code.`
    : "2FA is off. Turn it on to protect AI keys, API tokens, MCP changes, fixes and other sensitive actions.";
  $("#twofa-setup-btn").hidden = !!tf.enabled;
  $("#twofa-disable-btn").hidden = !tf.enabled;
  $("#twofa-setup-box").hidden = !(S.twofaSetupSecret && !tf.enabled);
  $("#twofa-backup-box").hidden = !(S.twofaBackupCodes && S.twofaBackupCodes.length);
  if (S.twofaSetupSecret && !tf.enabled) $("#twofa-secret").textContent = S.twofaSetupSecret;
  if (S.twofaBackupCodes && S.twofaBackupCodes.length) $("#twofa-backup-codes").textContent = S.twofaBackupCodes.join("\n");
  $("#key-alerts-toggle").checked = !!d.key_alerts;
  const box = $("#alert-list");
  const alerts = d.alerts || [];
  box.innerHTML = alerts.length ? alerts.map((a) => `
    <div class="alert-row ${a.read_at ? "read" : ""}">
      <div class="finding-top"><span class="sev ${esc(String(a.severity || "high").toLowerCase())}">${esc(a.severity || "high")}</span><b>${esc(a.title)}</b></div>
      <small>${timeAgo(a.created_at)}${a.path ? ` · ${esc(a.path)}:${esc(a.line || 1)}` : ""}</small>
      <p>${esc(a.reason)}</p>
    </div>`).join("")
    : '<p class="empty">No security alerts yet. Leaked saved keys, leaked API tokens and hardcoded secrets in uploads appear here with the file, line and reason.</p>';
}

async function startTwofa() {
  const note = $("#twofa-note");
  note.className = "form-note";
  note.textContent = "Making a secret…";
  try {
    const data = await api("/api/security/twofa/setup", { method: "POST", body: "{}" });
    S.twofaSetupSecret = data.secret;
    S.twofaBackupCodes = null;
    $("#twofa-code").value = "";
    note.className = "form-note ok";
    note.textContent = data.message || "Add the secret to your authenticator app.";
    await refreshSecurity();
  } catch (error) {
    note.className = "form-note err";
    note.textContent = error.message;
  }
}

async function enableTwofa() {
  const note = $("#twofa-note");
  const code = $("#twofa-code").value.trim();
  if (!/^\d{6}$/.test(code)) { note.className = "form-note err"; note.textContent = "Type the 6 digit code from your authenticator app."; return; }
  try {
    const data = await api("/api/security/twofa/enable", { method: "POST", body: JSON.stringify({ code }) });
    S.twofaSetupSecret = "";
    S.twofaBackupCodes = data.backup_codes || [];
    S.security = data;
    renderAlertBadge(data.unread || 0);
    renderSecurity();
    note.className = "form-note ok";
    note.textContent = "2FA is on. Save the backup codes now.";
    toast("2FA is on.");
  } catch (error) {
    note.className = "form-note err";
    note.textContent = error.message;
  }
}

async function disableTwofa() {
  const ok = await askConfirm("Turn off 2FA?", "Sensitive actions will only need this session, with no second factor when changing keys or deleting data.", "Turn off 2FA");
  if (!ok) return;
  const note = $("#twofa-note");
  try {
    const data = await api("/api/security/twofa/disable", { method: "POST", body: "{}" });
    S.security = data;
    S.twofaBackupCodes = null;
    note.className = "form-note ok";
    note.textContent = "2FA is off.";
    renderSecurity();
  } catch (error) {
    note.className = "form-note err";
    note.textContent = error.message;
  }
}

async function saveAlertSetting() {
  const note = $("#alerts-note");
  try {
    const data = await api("/api/security/settings", {
      method: "POST", body: JSON.stringify({ key_alerts: $("#key-alerts-toggle").checked }),
    });
    S.security = data;
    note.className = "form-note ok";
    note.textContent = data.key_alerts ? "Key-leak alerts are on." : "Key-leak alerts are off. Your own leaked keys are still revoked.";
    renderSecurity();
  } catch (error) {
    note.className = "form-note err";
    note.textContent = error.message;
  }
}

async function markAlertsRead() {
  try {
    const data = await api("/api/security/alerts/read", { method: "POST", body: "{}" });
    S.security = data;
    renderAlertBadge(data.unread || 0);
    renderSecurity();
  } catch (error) { toast(error.message, 5000); }
}

/* ------------------------------------------------------------------- wire */

function wire() {
  $("#new-chat").addEventListener("click", newChat);
  $("#menu-btn").addEventListener("click", toggleSidebar);
  $("#side-hide").addEventListener("click", hideSidebar);
  $("#side-backdrop").addEventListener("click", closeMobileSidebar);
  $("#refresh-chats").addEventListener("click", async () => { await refreshChats(); toast("Chat history refreshed."); });
  $$(".vtab, .nav-item[data-view]").forEach((el) => el.addEventListener("click", () => setView(el.dataset.view)));
  $("#side-mcp").addEventListener("click", openMcp);
  $("#btn-mcp").addEventListener("click", openMcp);
  $("#side-tokens").addEventListener("click", openTokens);
  $("#side-security").addEventListener("click", openSecurity);
  $("#btn-swarm").addEventListener("click", openSwarm);
  $("#btn-settings").addEventListener("click", openDrawer);
  $("#provider-pill").addEventListener("click", openDrawer);

  // Theme: dots in the sidebar, menu in the top bar
  themeApply(themeCurrent());
  $("#btn-theme").addEventListener("click", (event) => {
    event.stopPropagation();
    const menu = $("#theme-menu");
    setThemeMenu(menu ? menu.hidden : false);
  });
  $("#theme-dots").addEventListener("click", (event) => {
    const dot = event.target.closest(".theme-dot");
    if (dot) themeApply(dot.dataset.theme);
  });
  $("#theme-menu").addEventListener("click", (event) => {
    const opt = event.target.closest(".theme-opt");
    if (!opt) return;
    themeApply(opt.dataset.theme);
    setThemeMenu(false);
  });
  document.addEventListener("click", (event) => {
    if (!event.target.closest("#theme-wrap")) setThemeMenu(false);
  });

  // Security
  $("#security-close").addEventListener("click", closeSecurity);
  $("#twofa-setup-btn").addEventListener("click", startTwofa);
  $("#twofa-enable-btn").addEventListener("click", enableTwofa);
  $("#twofa-disable-btn").addEventListener("click", disableTwofa);
  $("#twofa-copy-btn").addEventListener("click", async () => {
    try { await navigator.clipboard.writeText($("#twofa-secret").textContent); toast("Secret copied."); }
    catch (error) { toast("Select the secret and copy it."); }
  });
  $("#key-alerts-save").addEventListener("click", saveAlertSetting);
  $("#alerts-read-btn").addEventListener("click", markAlertsRead);

  // Chat list
  $("#chat-list").addEventListener("click", (event) => {
    const item = event.target.closest(".chat-item");
    if (!item) return;
    if (event.target.closest(".del")) { removeChat(item.dataset.id); return; }
    openChat(item.dataset.id);
  });

  // Thread empty actions + fix prompt
  $("#thread").addEventListener("click", async (event) => {
    const copyFix = event.target.closest("#copy-fix-prompt-btn");
    if (copyFix) {
      const id = (S.chat && S.chat.id) || "";
      if (!id) return;
      copyFix.disabled = true;
      try {
        const res = await fetch(`/api/swarm/fix-prompt?chat=${encodeURIComponent(id)}`);
        if (!res.ok) throw new Error("Could not build the fix prompt.");
        const text = await res.text();
        await navigator.clipboard.writeText(text);
        toast("Fix prompt copied — paste it into your coding agent to fix every finding.");
      } catch (error) {
        toast(error.message || "Could not copy the fix prompt.", 5000);
      } finally {
        copyFix.disabled = false;
      }
      return;
    }
    const act = event.target.closest("[data-empty]");
    if (!act) return;
    if (act.dataset.empty === "add") { openPicker("#file-input"); }
    if (act.dataset.empty === "mcp") openMcp();
    if (act.dataset.empty === "swarm") openSwarm();
  });

  // Composer
  $("#btn-send").addEventListener("click", sendMessage);
  $("#btn-stop").addEventListener("click", stopScan);
  $("#prompt").addEventListener("keydown", (event) => {
    if (event.key === "Enter" && !event.shiftKey) { event.preventDefault(); sendMessage(); }
  });
  $("#prompt").addEventListener("input", (event) => {
    const el = event.target;
    el.style.height = "auto";
    el.style.height = `${Math.min(el.scrollHeight, 150)}px`;
  });
  $("#target").addEventListener("change", async (event) => {
    if (!S.chat) return;
    try {
      S.chat = await api(`/api/chats/${S.chat.id}/rename`, { method: "POST", body: JSON.stringify({ target: event.target.value.trim() }) });
      renderHeader();
    } catch (error) { toast(error.message); }
  });
  const addBtn = $("#add-btn");
  const addMenu = $("#add-menu");
  const setAddMenu = (open) => {
    addMenu.hidden = !open;
    addBtn.setAttribute("aria-expanded", open ? "true" : "false");
  };
  addBtn.addEventListener("click", (event) => { event.stopPropagation(); setAddMenu(addMenu.hidden); });
  addMenu.addEventListener("click", (event) => {
    const opt = event.target.closest(".add-opt");
    if (!opt) return;
    setAddMenu(false);
    openPicker(opt.dataset.input === "folder-input" ? "#folder-input" : "#file-input");
  });
  document.addEventListener("pointerdown", (event) => {
    if (!addMenu.hidden && !event.target.closest("#add-wrap")) setAddMenu(false);
  });
  $("#file-input").addEventListener("change", (event) => uploadFiles(Array.from(event.target.files || [])));
  $("#folder-input").addEventListener("change", (event) => uploadFiles(Array.from(event.target.files || [])));

  // Drag and drop
  let dragDepth = 0;
  const hasFiles = (event) => Array.from((event.dataTransfer && event.dataTransfer.types) || []).includes("Files");
  window.addEventListener("dragenter", (event) => { if (!hasFiles(event)) return; dragDepth += 1; $("#drop-overlay").hidden = false; });
  window.addEventListener("dragover", (event) => { if (hasFiles(event)) event.preventDefault(); });
  window.addEventListener("dragleave", () => { dragDepth = Math.max(0, dragDepth - 1); if (!dragDepth) $("#drop-overlay").hidden = true; });
  window.addEventListener("drop", (event) => {
    if (!hasFiles(event)) return;
    event.preventDefault();
    dragDepth = 0;
    $("#drop-overlay").hidden = true;
    const files = Array.from(event.dataTransfer.files || []);
    if (files.length) uploadFiles(files);
  });

  // Provider drawer
  $("#drawer-close").addEventListener("click", closeDrawer);
  $("#provider-form").addEventListener("submit", saveProvider);
  $("#test-provider").addEventListener("click", testProvider);
  $("#scrim").addEventListener("click", () => { closeDrawer(); closeSwarm(); closeMcp(); closeTokens(); closeSecurity(); });

  // Onboarding
  $("#onboard-provider").addEventListener("change", fillOnboardProvider);
  $("#onboard-form").addEventListener("submit", saveOnboard);
  $("#onboard-test").addEventListener("click", testOnboard);
  $("#onboard-skip").addEventListener("click", () => { rememberSkip("key"); closeOnboard(); });
  $("#ob-mcp-form").addEventListener("submit", saveOnboardMcp);
  $("#ob-mcp-skip").addEventListener("click", skipOnboardMcp);

  // Swarm
  $("#swarm-close").addEventListener("click", closeSwarm);
  $("#swarm-start").addEventListener("click", startSwarm);
  $("#swarm-stop").addEventListener("click", stopSwarm);
  $("#auto-save").addEventListener("click", saveAutopilot);
  $("#swarm-size").addEventListener("input", () => {
    const v = Number($("#swarm-size").value);
    if (S.plan) $("#swarm-auto").value = v > 0 ? `${Math.min(v, S.plan.cap)} agent(s), manual` : `${S.plan.auto_size} agent(s)`;
  });
  $("#fix-all-btn").addEventListener("click", () => approveFixes(null, false));
  $("#solve-all-btn").addEventListener("click", () => approveFixes(null, true));
  $("#swarm-links").addEventListener("click", (event) => {
    if (event.target.closest("#retry-errors-btn")) startSwarm(true);
  });
  $("#swarm-findings").addEventListener("click", (event) => {
    const btn = event.target.closest("[data-fix-id]");
    if (btn) approveFixes([Number(btn.dataset.fixId)]);
  });

  // MCP
  $("#mcp-close").addEventListener("click", closeMcp);
  $("#mcp-mode").addEventListener("change", renderMcpForm);
  $("#mcp-preset").addEventListener("change", fillMcpPreset);
  $("#mcp-fill").addEventListener("click", fillMcpFromJson);
  $("#mcp-form").addEventListener("submit", saveMcp);
  $("#mcp-reset").addEventListener("click", resetMcpForm);
  $("#mcp-use-select").addEventListener("change", fillMcpUseFields);
  $("#mcp-tool-select").addEventListener("change", fillMcpToolArgs);
  $("#mcp-run").addEventListener("click", runMcpOnChat);
  $("#mcp-list").addEventListener("click", (event) => {
    const t = event.target.closest("[data-mcp-test]");
    if (t) { testMcp(t.dataset.mcpTest); return; }
    const d = event.target.closest("[data-mcp-del]");
    if (d) deleteMcp(d.dataset.mcpDel);
  });

  // Tokens
  $("#tokens-close").addEventListener("click", closeTokens);
  $("#token-form").addEventListener("submit", createToken);
  $("#token-copy").addEventListener("click", async () => {
    try { await navigator.clipboard.writeText($("#token-value").textContent); toast("Token copied."); }
    catch (error) { toast("Select the token and copy it."); }
  });
  $("#token-list").addEventListener("click", (event) => {
    const btn = event.target.closest("[data-revoke]");
    if (btn) revokeToken(btn.dataset.revoke);
  });

  // Preview
  $$(".preview-tools [data-size]").forEach((btn) => btn.addEventListener("click", () => setPreviewSize(btn.dataset.size)));
  $("#pv-refresh").addEventListener("click", refreshPreview);

  // Rating
  $("#rate-stars").addEventListener("click", (event) => {
    const btn = event.target.closest("[data-star]");
    if (btn) sendRating(Number(btn.dataset.star));
  });
  $("#rate-close").addEventListener("click", dismissRating);

  // Keys and resizing
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape") {
      setAddMenu(false);
      setThemeMenu(false);
      closeDrawer(); closeSwarm(); closeMcp(); closeTokens(); closeSecurity(); closeMobileSidebar();
      const ob = $("#onboard");
      if (ob && !ob.hidden) closeOnboard();
    }
    if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === "k") {
      event.preventDefault();
      setView("scan");
      $("#prompt").focus();
    }
  });
  window.addEventListener("resize", () => {
    if (!isMobile()) closeMobileSidebar();
  });
}

if (localStorage.getItem("vigil.sidebar") === "hidden") $("#shell").classList.add("sidebar-collapsed");
wire();
startPolling();
bootstrap().catch((error) => {
  document.body.innerHTML = `<pre style="padding:24px;color:#d92d3a">Could not load the app: ${esc(error.message)}</pre>`;
});
