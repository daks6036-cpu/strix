const $ = (sel) => document.querySelector(sel);

const S = {
  chats: [],
  chat: null,
  settings: null,
  providers: [],
  preflight: null,
  provider: null,
  timer: null,
  consoleOpen: false,
  busy: false,
  sevFilter: null,
  openFindings: new Set(),
  sideSig: "",
};

const SEV_ORDER = ["critical", "high", "medium", "low", "info"];

/* ------------------------------------------------------------------- utils */

async function api(path, opts = {}) {
  const headers = { "Content-Type": "application/json", ...(opts.headers || {}) };
  const res = await fetch(path, { ...opts, headers });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || res.statusText);
  return data;
}

function esc(text) {
  return String(text ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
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

function elapsed(run) {
  if (!run || !run.started_at) return "";
  const end = run.finished_at || Date.now() / 1000;
  const secs = Math.max(0, Math.round(end - run.started_at));
  if (secs < 60) return `${secs}s`;
  if (secs < 3600) return `${Math.floor(secs / 60)}m ${secs % 60}s`;
  return `${Math.floor(secs / 3600)}h ${Math.floor((secs % 3600) / 60)}m`;
}

function bytes(n) {
  if (!n) return "0 B";
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(0)} KB`;
  if (n < 1024 * 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(1)} MB`;
  return `${(n / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

/* A patch is shown as text. Colour the - and + lines, but keep the text. */
function diffHtml(diff) {
  return String(diff || "")
    .split("\n")
    .slice(0, 40)
    .map((line) => {
      if (line.startsWith("+++") || line.startsWith("---") || line.startsWith("@@")) {
        return `<span class="meta">${esc(line)}</span>`;
      }
      if (line.startsWith("+")) return `<span class="add">${esc(line)}</span>`;
      if (line.startsWith("-")) return `<span class="del">${esc(line)}</span>`;
      return esc(line);
    })
    .join("");
}

let toastTimer = null;
function toast(message, ms = 3200) {
  const el = $("#toast");
  el.textContent = message;
  el.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => (el.hidden = true), ms);
}

/* ---------------------------------------------------------------- bootstrap */

async function bootstrap() {
  const data = await api("/api/bootstrap");
  S.chats = data.chats;
  S.settings = data.settings;
  S.providers = data.providers;
  S.preflight = data.preflight;
  if (!S.chats.length) {
    const chat = await api("/api/chats", { method: "POST" });
    S.chats = [{ id: chat.id, title: chat.title, updated_at: chat.updated_at, status: "idle", files: 0, findings: 0 }];
    S.chat = chat;
  } else {
    await openChat(S.chats[0].id, { silent: true });
  }
  renderAll();
}

async function refreshChats() {
  const data = await api("/api/bootstrap");
  S.chats = data.chats;
  S.settings = data.settings;
  S.preflight = data.preflight;
  renderSidebar();
  renderChecks();
  renderProviderPill();
}

/* ------------------------------------------------------------------ render */

function renderAll() {
  renderSidebar();
  renderHeader();
  renderThread();
  renderChecks();
  renderProviderPill();
}

function sidebarSig() {
  const rows = S.chats.map(
    (chat) => `${chat.id}:${chat.title}:${chat.status}:${chat.files}:${chat.findings}:${Math.round((chat.updated_at || 0) / 60)}`
  );
  return rows.join("|") + "|" + (S.chat ? S.chat.id : "");
}

function renderSidebar() {
  const sig = sidebarSig();
  if (sig === S.sideSig) return;
  S.sideSig = sig;
  const list = $("#chat-list");
  list.innerHTML = "";
  S.chats.forEach((chat, index) => {
    const item = document.createElement("button");
    item.className = "chat-item" + (S.chat && chat.id === S.chat.id ? " active" : "");
    item.style.animationDelay = `${Math.min(index * 25, 300)}ms`;
    item.innerHTML = `
      <span class="status ${esc(chat.status || "idle")}"></span>
      <span class="txt">
        <b>${esc(chat.title || "New scan")}</b>
        <small>${timeAgo(chat.updated_at)}${chat.files ? ` · ${chat.files} files` : ""}${
          chat.findings ? ` · ${chat.findings} findings` : ""
        }</small>
      </span>
      <span class="del" role="button" title="Delete chat">✕</span>`;
    item.addEventListener("click", (event) => {
      if (event.target.classList.contains("del")) {
        event.stopPropagation();
        removeChat(chat.id);
        return;
      }
      openChat(chat.id);
      closeSidebarOnMobile();
    });
    list.appendChild(item);
  });
}

function renderHeader() {
  const chat = S.chat;
  $("#chat-title").textContent = chat ? chat.title || "New scan" : "New scan";
  const bits = [];
  if (chat && chat.target) bits.push(`<span>${esc(chat.target)}</span>`);
  if (chat && chat.source && chat.source.files) {
    bits.push(`<span>${chat.source.files} files · ${bytes(chat.source.bytes)}</span>`);
  }
  const route = S.settings && S.settings.active ? S.settings.providers[S.settings.active] : null;
  if (route) bits.push(`<span>${esc(route.model)}</span>`);
  if (S.settings) {
    const mode = S.preflight && S.preflight.mode;
    const label = mode === "local" ? "local engine" : mode === "host" ? "host engine" : `${S.settings.scan_mode} mode`;
    bits.push(`<span>${esc(label)}</span>`);
  }
  const hint = $("#hintline");
  if (hint && S.preflight) {
    hint.textContent = {
      local: "This machine has no Docker, so scans use the local engine and write Strix run files. Test only systems you are allowed to test.",
      host: "This machine has no Docker, so the full agent runs on the host in its own workspace. Test only systems you are allowed to test.",
      sandbox: "Scans use the Docker sandbox and your AI provider. Test only systems you are allowed to test.",
    }[S.preflight.mode] || "Test only systems you are allowed to test.";
  }
  $("#chat-meta").innerHTML = bits.join("");
  const running = chat && chat.run && chat.run.status === "running";
  $("#btn-stop").hidden = !running;
  $("#btn-send").disabled = !!running || S.busy;
  if (document.activeElement !== $("#target")) {
    $("#target").value = (chat && chat.target) || "";
  }
  const chip = $("#source-chip");
  if (chat && chat.source && chat.source.files) {
    chip.hidden = false;
    chip.textContent = `${chat.source.files} file(s) ready`;
  } else {
    chip.hidden = true;
  }
}

function renderChecks() {
  const box = $("#checks");
  box.innerHTML = "";
  if (!S.preflight) return;
  S.preflight.checks.forEach((check) => {
    const row = document.createElement("div");
    row.className =
      "check " + (check.ok ? "ok" : check.required === false ? "warn" : "bad");
    row.innerHTML = `<span class="dot"></span><b>${esc(check.label)}</b>`;
    if (!check.ok && check.action === "install") {
      const btn = document.createElement("button");
      btn.textContent = S.preflight.engine_setup && S.preflight.engine_setup.status === "running"
        ? "Installing…"
        : "Install";
      btn.addEventListener("click", installEngine);
      row.appendChild(btn);
    }
    if (!check.ok && check.action === "provider") {
      const btn = document.createElement("button");
      btn.textContent = "Set up";
      btn.addEventListener("click", openDrawer);
      row.appendChild(btn);
    }
    row.title = check.detail || "";
    box.appendChild(row);
  });
}

function renderProviderPill() {
  const dot = $("#provider-dot");
  const text = $("#provider-text");
  const active = S.settings && S.settings.active;
  const saved = S.settings && S.settings.providers[active];
  if (active && saved) {
    const provider = S.providers.find((p) => p.id === active);
    dot.classList.add("ok");
    text.textContent = `${provider ? provider.name : active} · ${saved.model}`;
  } else {
    dot.classList.remove("ok");
    text.textContent = "No provider set up";
  }
}

function severityCounts(findings) {
  const counts = {};
  findings.forEach((finding) => {
    const sev = (finding.severity || "info").toLowerCase();
    counts[sev] = (counts[sev] || 0) + 1;
  });
  return counts;
}

function findingId(finding) {
  return finding.id || `${finding.title}|${finding.endpoint || ""}`;
}

function findingCard(finding) {
  const sev = (finding.severity || "info").toLowerCase();
  const id = findingId(finding);
  const open = S.openFindings.has(id) ? " open" : "";
  const parts = [];
  if (finding.description) parts.push(`<p>${rich(finding.description)}</p>`);
  if (finding.remediation) parts.push(`<p class="fix"><b>Fix</b> ${rich(finding.remediation)}</p>`);
  if (finding.fix_diff) {
    const state = finding.fix_status === "patched" ? "patch ready" : "check this patch";
    parts.push(
      `<div class="patch"><b>Patch</b> <span class="fix-state ${esc(finding.fix_status)}">${esc(state)}</span>` +
        `<pre>${diffHtml(finding.fix_diff)}</pre></div>`
    );
  } else if (finding.fix_note) {
    parts.push(`<p class="fix"><b>Patch</b> ${rich(finding.fix_note)}</p>`);
  }
  if (!parts.length) parts.push("<p>No extra detail was written for this finding.</p>");
  return `<details class="finding sev-${esc(sev)}" data-fid="${esc(id)}"${open}>
    <summary>
      <span class="sev ${esc(sev)}">${esc(sev)}</span>
      <span class="f-text">
        <b>${esc(finding.title)}</b>
        <small>${finding.endpoint ? esc(finding.endpoint) : "no location"}${
          finding.cvss ? ` · CVSS ${esc(finding.cvss)}` : ""
        }</small>
      </span>
      <span class="f-chev">›</span>
    </summary>
    <div class="f-detail">${parts.join("")}</div>
  </details>`;
}

function severityMeter(findings) {
  if (!findings.length) return "";
  const counts = severityCounts(findings);
  const segs = SEV_ORDER.filter((sev) => counts[sev])
    .map(
      (sev) =>
        `<span class="meter-seg ${sev}" style="flex:${counts[sev]}" title="${counts[sev]} ${sev}"></span>`
    )
    .join("");
  const legend = SEV_ORDER.filter((sev) => counts[sev])
    .map((sev) => `<span class="legend-item"><i class="sev-dot ${sev}"></i>${counts[sev]} ${sev}</span>`)
    .join("");
  return `<div class="summary">
    <div class="score"><b>${findings.length}</b><small>${findings.length === 1 ? "finding" : "findings"}</small></div>
    <div class="summary-main">
      <div class="sev-meter">${segs}</div>
      <div class="legend">${legend}</div>
    </div>
  </div>`;
}

function severityBar(findings) {
  if (!findings.length) return "";
  const counts = severityCounts(findings);
  const chips = SEV_ORDER.filter((sev) => counts[sev])
    .map(
      (sev) => `<button class="sev-chip${S.sevFilter === sev ? " on" : ""}" data-sev="${sev}">
        <span class="sev ${sev}">${sev}</span><b>${counts[sev]}</b>
      </button>`
    )
    .join("");
  return `<div class="sev-bar">
    <button class="sev-chip${S.sevFilter ? "" : " on"}" data-sev=""><b>All ${findings.length}</b></button>
    ${chips}
  </div>`;
}

function findingsText(chat) {
  const lines = [`# ${chat.title || "Security scan"}`, ""];
  (chat.findings || []).forEach((finding, index) => {
    lines.push(`${index + 1}. [${(finding.severity || "info").toUpperCase()}] ${finding.title}`);
    if (finding.endpoint) lines.push(`   Where: ${finding.endpoint}`);
    if (finding.description) lines.push(`   Why: ${finding.description}`);
    if (finding.remediation) lines.push(`   Fix: ${finding.remediation}`);
    lines.push("");
  });
  return lines.join("\n");
}

async function copyReport() {
  if (!S.chat) return;
  const text = findingsText(S.chat);
  try {
    await navigator.clipboard.writeText(text);
    toast("Findings copied to the clipboard.");
  } catch (error) {
    toast("The browser did not allow a copy. Select the text in the report file instead.");
  }
}

function runCard(chat) {
  const run = chat.run;
  if (!run) return "";
  const status = run.status || "running";
  const allFindings = (chat.findings || [])
    .slice()
    .sort((a, b) => SEV_ORDER.indexOf((a.severity || "").toLowerCase()) - SEV_ORDER.indexOf((b.severity || "").toLowerCase()));
  const findings = S.sevFilter
    ? allFindings.filter((f) => (f.severity || "info").toLowerCase() === S.sevFilter)
    : allFindings;
  const log = (run.log || []).slice(-160);
  return `<div class="run-card">
    <div class="run-head">
      <span class="label">Pentest run</span>
      <span class="pill ${esc(status)}"><span class="d"></span>${esc(status)}</span>
      <span class="spacer"></span>
      ${allFindings.length ? '<button class="ghost tiny" id="copy-report" type="button">Copy report</button>' : ""}
      <span class="meta"><span>${elapsed(run)}</span></span>
    </div>
    ${status === "running" ? '<div class="progress"><i></i></div>' : ""}
    <div class="run-body">
      <div class="run-grid">
        <div><small>Model</small><b>${esc(run.model || "—")}</b></div>
        <div><small>Engine</small><b>${esc(run.engine || "Docker sandbox")}</b></div>
        <div><small>Mode</small><b>${esc(run.mode || "quick")}</b></div>
        <div><small>Target</small><b>${esc(run.target || "—")}</b></div>
        <div><small>Findings</small><b>${allFindings.length}</b></div>
      </div>
      ${run.hint ? `<div class="hint-box">${esc(run.hint)}</div>` : ""}
      ${fixBar(chat, allFindings)}
      ${severityMeter(allFindings)}
      ${severityBar(allFindings)}
      ${findings.length ? `<div class="findings">${findings.map(findingCard).join("")}</div>` : ""}
      ${allFindings.length && !findings.length ? '<p class="empty-filter">No finding with this severity.</p>' : ""}
    </div>
    <details class="console" ${S.consoleOpen || status === "running" ? "open" : ""} id="console">
      <summary>Engine output${run.run_name ? ` · ${esc(run.run_name)}` : ""}</summary>
      <div class="console-log" data-count="${log.length}">${
        log.length
          ? log.map((line) => `<div>${esc(line)}</div>`).join("")
          : "<div>Waiting for the engine…</div>"
      }</div>
    </details>
  </div>`;
}

function fixBar(chat, findings) {
  if (!findings.length) return "";
  const fixes = chat.fixes || [];
  const patched = fixes.filter((f) => f.status === "patched" || f.status === "check");
  if (!patched.length) return "";
  return `<div class="fixbar">
    <b>White hat</b>
    <span>${patched.length} patch(es) written. The uploaded source is not changed.</span>
    <span class="grow"></span>
    <a href="/api/chats/${esc(chat.id)}/fixes.diff">Download patches</a>
    <a href="/api/chats/${esc(chat.id)}/FIXES.md">Full fix report</a>
  </div>`;
}

function renderThread() {
  const thread = $("#thread");
  const chat = S.chat;
  S.consoleOpen = !!document.querySelector("details.console")?.open;
  const nearBottom = thread.scrollHeight - thread.scrollTop - thread.clientHeight < 140;
  thread.innerHTML = "";

  if (!chat) return;

  const messages = chat.messages || [];
  const hasUser = messages.some((message) => message.role === "user");
  if (!hasUser && !chat.run) {
    const hero = document.createElement("div");
    hero.className = "hero";
    hero.innerHTML = `
      <div class="radar"><i></i><i></i><i></i><b></b></div>
      <h2>Point Strix at <em>your code</em> or your live app.</h2>
      <p>Strix finds a bug and writes the patch that closes it. Add a zip, add a whole
         folder, or type a URL. Each finding names the file, the line, and the fix.</p>
      <div class="hero-actions">
        <label class="big-act act-file" for="file-input" role="button" tabindex="0">
          <span class="act-ico" aria-hidden="true">
            <svg viewBox="0 0 24 24" width="18" height="18"><path d="M13 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V9z" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round"/><path d="M13 3v6h6M12 12v6M9.5 15.5L12 18l2.5-2.5" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/></svg>
          </span>
          <span><b>Add file</b><small>zip, tar.gz or any file · up to 8 GB</small></span>
        </label>
        <label class="big-act act-src" for="folder-input" role="button" tabindex="0">
          <span class="act-ico" aria-hidden="true">
            <svg viewBox="0 0 24 24" width="18" height="18"><path d="M3 7.5A1.5 1.5 0 0 1 4.5 6H9l2 2h8.5A1.5 1.5 0 0 1 21 9.5v8A1.5 1.5 0 0 1 19.5 19h-15A1.5 1.5 0 0 1 3 17.5z" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round"/><path d="M12 10.5v5M9.8 12.7L12 10.5l2.2 2.2" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/></svg>
          </span>
          <span><b>Add source</b><small>a whole folder, with its tree</small></span>
        </label>
      </div>
      <p class="dropnote">You can also drop files anywhere on this page.</p>
      <div class="feat-row">
        <div class="feat"><b>Finds and fixes</b><span>Each bug comes with a patch.</span></div>
        <div class="feat"><b>Reads big files</b><span>Long files are split and read in parts.</span></div>
        <div class="feat"><b>Live run log</b><span>Watch each engine step as it works.</span></div>
      </div>
      <div class="examples">
        <button data-fill="Find injection and authentication bugs. Prove each one, then write the patch.">Injection and auth</button>
        <button data-fill="Review this source for broken access control and secret leaks, and fix each one.">Access control</button>
        <button data-fill="Test the API for IDOR and missing authorization, and fix it.">API / IDOR</button>
        <button data-fill="Run a quick OWASP Top 10 pass, rank what you find, and fix the safe ones.">OWASP Top 10</button>
      </div>`;
    thread.appendChild(hero);
    hero.querySelectorAll("[data-fill]").forEach((button) => {
      button.addEventListener("click", () => {
        $("#prompt").value = button.dataset.fill;
        $("#prompt").focus();
      });
    });
  }

  messages.forEach((message, index) => {
    const wrap = document.createElement("div");
    wrap.className = `msg ${message.role}`;
    wrap.style.animationDelay = `${Math.min(index * 35, 260)}ms`;
    if (message.role === "system") {
      wrap.innerHTML = `<div class="bubble">${rich(message.text)}</div>`;
    } else if (message.role === "user") {
      wrap.innerHTML = `<div class="avatar">▸</div><div class="bubble">${rich(message.text)}</div>`;
    } else {
      wrap.innerHTML = `<div class="avatar">◈</div><div class="bubble">${rich(message.text)}</div>`;
    }
    thread.appendChild(wrap);
  });

  if (chat.run) {
    const holder = document.createElement("div");
    holder.innerHTML = runCard(chat);
    thread.appendChild(holder.firstElementChild);
    thread.querySelectorAll(".sev-chip").forEach((chip) => {
      chip.addEventListener("click", () => {
        S.sevFilter = chip.dataset.sev || null;
        renderThread();
      });
    });
    thread.querySelectorAll("details.finding").forEach((row) => {
      row.addEventListener("toggle", () => {
        if (row.open) S.openFindings.add(row.dataset.fid);
        else S.openFindings.delete(row.dataset.fid);
      });
    });
    const copyBtn = thread.querySelector("#copy-report");
    if (copyBtn) copyBtn.addEventListener("click", copyReport);
    const consoleEl = thread.querySelector("details.console");
    if (consoleEl) {
      const logEl = consoleEl.querySelector(".console-log");
      logEl.scrollTop = logEl.scrollHeight;
      consoleEl.addEventListener("toggle", () => {
        S.consoleOpen = consoleEl.open;
      });
    }
  }
  if (nearBottom) thread.scrollTop = thread.scrollHeight;
  renderHeader();
}

/* ------------------------------------------------------------------- actions */

async function openChat(id, opts = {}) {
  const chat = await api(`/api/chats/${id}`);
  S.chat = chat;
  S.sevFilter = null;
  S.openFindings = new Set();
  if (!opts.silent) {
    renderAll();
    startPolling(chat);
  } else {
    renderThread();
  }
}

async function newChat() {
  const chat = await api("/api/chats", { method: "POST" });
  S.chats.unshift({ id: chat.id, title: chat.title, updated_at: chat.updated_at, status: "idle", files: 0, findings: 0 });
  S.chat = chat;
  renderAll();
  $("#prompt").focus();
  closeDrawer();
}

async function removeChat(id) {
  if (!confirm("Delete this chat and its uploaded source?")) return;
  const data = await api(`/api/chats/${id}`, { method: "DELETE" });
  S.chats = data.chats;
  if (S.chat && S.chat.id === id) {
    S.chat = null;
    if (S.chats.length) await openChat(S.chats[0].id);
    else await newChat();
  }
  renderAll();
}

async function installEngine() {
  toast("Installing the engine. This can take a minute.");
  try {
    S.preflight = await api("/api/engine/install", { method: "POST" });
    renderChecks();
    const poll = setInterval(async () => {
      S.preflight = await api("/api/preflight");
      renderChecks();
      if (S.preflight.engine_setup.status !== "running") {
        clearInterval(poll);
        toast(
          S.preflight.engine_setup.status === "done"
            ? "Engine installed."
            : "Install failed. See the engine output."
        );
      }
    }, 2500);
  } catch (error) {
    toast(error.message);
  }
}

async function sendMessage() {
  const prompt = $("#prompt");
  const text = prompt.value.trim();
  if (!text || S.busy) return;
  if (!S.chat) await newChat();
  S.busy = true;
  $("#btn-send").disabled = true;
  $("#btn-send").classList.add("loading");
  const target = $("#target").value.trim();
  try {
    const chat = await api(`/api/chats/${S.chat.id}/message`, {
      method: "POST",
      body: JSON.stringify({ text, target }),
    });
    S.chat = chat;
    prompt.value = "";
    prompt.style.height = "auto";
    renderThread();
    renderSidebar();
    startPolling(chat);
    await refreshChats();
  } catch (error) {
    toast(error.message);
  } finally {
    S.busy = false;
    $("#btn-send").classList.remove("loading");
    renderHeader();
  }
}

const MAX_UPLOAD = 8 * 1024 * 1024 * 1024; // the server takes up to 8 GB per file
const UPLOAD_WORKERS = 3;

async function uploadFiles(fileList) {
  /* A FileList from an input or a DataTransfer is live: it becomes empty when
   * the input resets or the drop event returns. Copy it before the first
   * await, or the upload below sends nothing. */
  const files = Array.from(fileList || []);
  if (!files.length) return;
  if (!S.chat) await newChat();
  if (!S.chat) {
    toast("Could not start a scan. Reload the page and try again.", 5000);
    return;
  }
  const chatId = S.chat.id;
  const total = files.length;
  let added = 0;
  let failed = 0;
  let index = 0;
  let firstError = "";
  toast(total === 1 ? `Adding ${files[0].name}…` : `Adding ${total} files…`, 60000);

  async function one(file) {
    if (file.size > MAX_UPLOAD) {
      throw new Error(`larger than 8 GB`);
    }
    /* A folder upload keeps its tree: the relative path goes in the header. */
    const rel = file.webkitRelativePath || file.name;
    const res = await fetch(`/api/chats/${chatId}/upload`, {
      method: "POST",
      headers: { "Content-Type": "application/octet-stream", "X-Filename": encodeURIComponent(rel) },
      body: file,
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || res.statusText);
  }

  const worker = async () => {
    while (index < total) {
      const file = files[index];
      index += 1;
      try {
        await one(file);
        added += 1;
      } catch (error) {
        failed += 1;
        if (!firstError) firstError = `${file.name}: ${error.message}`;
      }
      if (total > 1) toast(`Adding files… ${added + failed}/${total}`, 60000);
    }
  };
  await Promise.all(Array.from({ length: Math.min(UPLOAD_WORKERS, total) }, worker));

  try {
    S.chat = await api(`/api/chats/${chatId}`);
  } catch (error) {
    /* the list below still shows the totals */
  }
  renderAll();
  await refreshChats();
  if (failed) {
    toast(`${added} added, ${failed} failed. ${firstError}`, 7000);
    return;
  }
  if (added && S.chat && S.chat.source && S.chat.source.files) {
    toast(`${S.chat.source.files} file(s) in the workspace, ${bytes(S.chat.source.bytes)}.`);
  } else if (added) {
    toast(`${added} file(s) added.`);
  }
}

/* A drop anywhere on the page must add the file. The browser opens a dropped
 * file by default, which takes the user out of the app, so every drag event is
 * caught here. */
let dragDepth = 0;

function dragHasFiles(event) {
  const types = event.dataTransfer && event.dataTransfer.types;
  return !!types && Array.from(types).includes("Files");
}

function showDropOverlay(show) {
  const el = $("#drop-overlay");
  if (!el) return;
  el.hidden = !show;
  el.setAttribute("aria-hidden", show ? "false" : "true");
  document.body.classList.toggle("dragging", show);
}

function wireDrop() {
  window.addEventListener("dragenter", (event) => {
    if (!dragHasFiles(event)) return;
    event.preventDefault();
    dragDepth += 1;
    showDropOverlay(true);
  });
  window.addEventListener("dragover", (event) => {
    if (!dragHasFiles(event)) return;
    event.preventDefault();
    if (event.dataTransfer) event.dataTransfer.dropEffect = "copy";
    showDropOverlay(true);
  });
  window.addEventListener("dragleave", (event) => {
    if (!dragHasFiles(event)) return;
    dragDepth = Math.max(0, dragDepth - 1);
    if (!dragDepth) showDropOverlay(false);
  });
  window.addEventListener("drop", (event) => {
    if (!dragHasFiles(event)) return;
    event.preventDefault();
    dragDepth = 0;
    showDropOverlay(false);
    uploadFiles(event.dataTransfer && event.dataTransfer.files);
  });
  // A drop that ends on the address bar or outside the window leaves the
  // overlay on, so clear it when the window loses focus.
  window.addEventListener("blur", () => {
    dragDepth = 0;
    showDropOverlay(false);
  });
}

async function stopScan() {
  if (!S.chat) return;
  await api(`/api/chats/${S.chat.id}/stop`, { method: "POST" });
  await openChat(S.chat.id);
  await refreshChats();
}

function threadSig(chat) {
  if (!chat) return "";
  return [
    (chat.messages || []).length,
    chat.run ? chat.run.status : "-",
    (chat.findings || []).length,
    (chat.fixes || []).length,
    S.sevFilter || "-",
    chat.title || "",
  ].join("|");
}

/** Update the live parts of the run card in place. Rebuilding the whole thread
 * every few seconds makes a long scan feel slow. */
function patchLive(chat) {
  const card = document.querySelector(".run-card");
  if (!card || !chat.run) {
    renderThread();
    return;
  }
  const timeEl = card.querySelector(".run-head .meta span");
  if (timeEl) timeEl.textContent = elapsed(chat.run);
  const logEl = card.querySelector(".console-log");
  if (logEl) {
    const log = (chat.run.log || []).slice(-160);
    const shown = Number(logEl.dataset.count || 0);
    if (log.length > shown) {
      for (let i = shown; i < log.length; i += 1) {
        const row = document.createElement("div");
        row.textContent = log[i];
        logEl.appendChild(row);
      }
      logEl.dataset.count = String(log.length);
      logEl.scrollTop = logEl.scrollHeight;
    }
  }
}

function startPolling(chat) {
  clearInterval(S.timer);
  if (!chat || !chat.run || chat.run.status !== "running") return;
  S.timer = setInterval(async () => {
    /* A hidden tab does no work, so a background scan costs no paint. */
    if (!S.chat || document.hidden) return;
    try {
      const fresh = await api(`/api/chats/${S.chat.id}`);
      const running = fresh.run && fresh.run.status === "running";
      const before = threadSig(S.chat);
      S.chat = fresh;
      if (threadSig(fresh) !== before) renderThread();
      else patchLive(fresh);
      renderSidebar();
      if (!running) {
        clearInterval(S.timer);
        renderThread();
        await refreshChats();
      }
    } catch (error) {
      /* keep polling on a blip */
    }
  }, 2000);
}

/* -------------------------------------------------------------------- drawer */

function openDrawer() {
  renderProviderGrid();
  selectProvider(S.settings && S.settings.active ? S.settings.active : "openrouter");
  $("#drawer").hidden = false;
  $("#drawer").setAttribute("aria-hidden", "false");
  $("#scrim").hidden = false;
}

function closeDrawer() {
  $("#drawer").hidden = true;
  $("#drawer").setAttribute("aria-hidden", "true");
  $("#scrim").hidden = true;
}

function renderProviderGrid() {
  const grid = $("#provider-grid");
  grid.innerHTML = "";
  S.providers.forEach((provider) => {
    const saved = S.settings && S.settings.providers[provider.id];
    const card = document.createElement("button");
    card.type = "button";
    card.className = "provider-card" + (S.provider === provider.id ? " sel" : "");
    card.dataset.id = provider.id;
    card.innerHTML = `
      ${saved ? '<span class="saved"></span>' : ""}
      <b>${esc(provider.name)}</b>
      <small>${provider.kind === "local" ? "local" : "cloud"}</small>`;
    card.addEventListener("click", () => selectProvider(provider.id));
    grid.appendChild(card);
  });
}

function selectProvider(id) {
  const provider = S.providers.find((p) => p.id === id) || S.providers[0];
  if (!provider) return;
  S.provider = provider.id;
  document.querySelectorAll(".provider-card").forEach((card) => {
    card.classList.toggle("sel", card.dataset.id === provider.id);
  });
  const saved = (S.settings && S.settings.providers[provider.id]) || {};
  $("#form-title").textContent = provider.name;
  const tag = $("#form-tag");
  tag.textContent = provider.kind === "local" ? "local" : "cloud";
  tag.className = "tag" + (provider.kind === "local" ? " local" : "");

  const model = $("#field-model");
  model.value = saved.model || provider.default_model;
  model.placeholder = provider.default_model;
  $("#model-hint").textContent = provider.prefix
    ? `Strix model id: ${provider.prefix}${saved.model || provider.default_model}`
    : "Type the full LiteLLM model id.";

  const keyWrap = $("#field-key-wrap");
  keyWrap.hidden = !provider.needs_key;
  if (provider.needs_key) {
    const key = $("#field-key");
    key.value = "";
    key.placeholder = saved.has_key ? "A key is saved. Type a new one to replace it." : "Paste the key";
    $("#key-hint").textContent = "The key stays on this machine. Use Test connection to check it.";
  }

  const baseWrap = $("#field-base-wrap");
  baseWrap.hidden = !provider.needs_base;
  if (provider.needs_base) {
    $("#field-base").value = saved.api_base || "";
    $("#field-base").placeholder = provider.base_hint || "http://localhost:11434";
    $("#base-hint").textContent = provider.note || "";
  }

  $("#field-mode").value = (S.settings && S.settings.scan_mode) || "quick";
  $("#field-budget").value = (S.settings && S.settings.max_budget) || 10;
  $("#field-engine").value = (S.settings && S.settings.engine) || "auto";
  const note = $("#form-note");
  note.className = "form-note";
  note.textContent = provider.note || "";
}

async function testProvider() {
  if (!S.provider) return;
  const note = $("#form-note");
  note.className = "form-note";
  note.textContent = "Sending one small request…";
  try {
    const data = await api("/api/provider/test", {
      method: "POST",
      body: JSON.stringify({
        provider: S.provider,
        model: $("#field-model").value.trim(),
        api_key: $("#field-key").value,
        api_base: $("#field-base").value.trim(),
      }),
    });
    note.className = "form-note " + (data.ok ? "ok" : "err");
    note.textContent = data.detail;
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
        api_key: $("#field-key").value,
        api_base: $("#field-base").value.trim(),
        scan_mode: $("#field-mode").value,
        max_budget: Number($("#field-budget").value),
        engine: $("#field-engine").value,
      }),
    });
    S.settings = data.settings;
    S.preflight = data.preflight;
    renderProviderGrid();
    selectProvider(S.provider);
    note.className = "form-note ok";
    note.textContent = "Saved. This provider is active.";
    renderChecks();
    renderProviderPill();
    renderHeader();
    toast("Provider saved.");
  } catch (error) {
    note.className = "form-note err";
    note.textContent = error.message;
  }
}

/* --------------------------------------------------------------- responsive */

function closeSidebarOnMobile() {
  if (window.innerWidth <= 860) document.querySelector(".sidebar").classList.remove("open");
}

/* ---------------------------------------------------------------------- init */

function wire() {
  wireDrop();
  $("#new-chat").addEventListener("click", newChat);
  $("#menu-btn").addEventListener("click", () => {
    if (window.innerWidth <= 860) {
      document.querySelector(".sidebar").classList.toggle("open");
      return;
    }
    const shell = document.querySelector(".shell");
    const hidden = shell.classList.toggle("collapsed");
    localStorage.setItem("strix.sidebar", hidden ? "hidden" : "shown");
  });
  $("#test-provider").addEventListener("click", testProvider);
  $("#btn-settings").addEventListener("click", openDrawer);
  $("#provider-pill").addEventListener("click", openDrawer);
  $("#drawer-close").addEventListener("click", closeDrawer);
  $("#scrim").addEventListener("click", closeDrawer);
  $("#provider-form").addEventListener("submit", saveProvider);
  $("#btn-send").addEventListener("click", sendMessage);
  $("#btn-stop").addEventListener("click", stopScan);
  /* Every add control is a label for its file input, so the browser opens the
   * picker itself. Labels that arrive later, such as the two in the hero, also
   * get the keyboard path: a click on the element it names opens the picker. */
  document.addEventListener("keydown", (event) => {
    if (event.key !== "Enter" && event.key !== " ") return;
    const label = event.target.closest && event.target.closest("label.pick, label.act, label.big-act");
    if (!label) return;
    const input = document.getElementById(label.getAttribute("for"));
    if (!input) return;
    event.preventDefault();
    input.click();
  });
  ["#file-input", "#folder-input"].forEach((sel) => {
    $(sel).addEventListener("change", (event) => {
      uploadFiles(event.target.files);
      event.target.value = "";
    });
  });
  $("#prompt").addEventListener("keydown", (event) => {
    if (event.key === "Enter" && !event.shiftKey) {
      event.preventDefault();
      sendMessage();
    }
  });
  $("#prompt").addEventListener("input", (event) => {
    const el = event.target;
    el.style.height = "auto";
    el.style.height = `${Math.min(el.scrollHeight, 150)}px`;
  });
  $("#target").addEventListener("change", async (event) => {
    if (!S.chat) return;
    const value = event.target.value.trim();
    try {
      S.chat = await api(`/api/chats/${S.chat.id}/rename`, {
        method: "POST",
        body: JSON.stringify({ target: value }),
      });
      renderHeader();
    } catch (error) {
      toast(error.message);
    }
  });
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape") closeDrawer();
    if ((event.metaKey || event.ctrlKey) && event.key === "k") {
      event.preventDefault();
      $("#prompt").focus();
    }
  });
  window.addEventListener("resize", () => {
    if (window.innerWidth > 860) document.querySelector(".sidebar").classList.remove("open");
  });
  document.querySelector(".brand").addEventListener("click", () => {
    if (window.innerWidth <= 860) document.querySelector(".sidebar").classList.toggle("open");
  });
}

wire();
if (localStorage.getItem("strix.sidebar") === "hidden") {
  document.querySelector(".shell").classList.add("collapsed");
}
bootstrap().catch((error) => {
  document.body.innerHTML = `<pre style="padding:24px;color:#ff8a95">Could not load the app: ${esc(
    error.message
  )}</pre>`;
});
