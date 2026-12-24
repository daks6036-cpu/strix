/* Smartoai.code landing — true counts, theme dots, live preview sizes and
   the sign in / create account dialog. All numbers come from the server. */
(function () {
  "use strict";

  function fmt(n) {
    if (typeof n !== "number" || !isFinite(n)) return null;
    return n.toLocaleString("en-US");
  }

  function fill(id, value) {
    var el = document.getElementById(id);
    if (el && value !== null) el.textContent = value;
  }

  fetch("/api/stats")
    .then(function (res) { return res.ok ? res.json() : null; })
    .then(function (data) {
      if (!data) return;
      fill("st-agents", fmt(data.agents));
      fill("st-lenses", fmt(data.lenses));
      fill("st-rules", fmt(data.rules));
    })
    .catch(function () { /* offline: the true defaults in the page stay */ });

  var year = document.getElementById("foot-year");
  if (year) year.textContent = "© " + new Date().getFullYear() + " Smartoai.code";

  /* -------------------------------------------------------------- theme */
  var THEMES = [
    { id: "cyber",    name: "Midnight Cyber",   paper: "#0a0f16", ink: "#22d3ee" },
    { id: "graphite", name: "Graphite",         paper: "#131519", ink: "#8b7cf6" },
    { id: "lightpro", name: "Light Professional", paper: "#f5f7fa", ink: "#0e7490" },
    { id: "ink",      name: "Ink",      paper: "#f6f6f3", ink: "#161616" },
    { id: "carbon",   name: "Carbon",   paper: "#111110", ink: "#f1f1ec" },
    { id: "paper",    name: "Paper",    paper: "#f2ecdf", ink: "#7c4a1e" },
    { id: "grove",    name: "Grove",    paper: "#edf1e8", ink: "#1e6b43" },
    { id: "ember",    name: "Ember",    paper: "#f6efe6", ink: "#b4430f" },
    { id: "midnight", name: "Midnight", paper: "#0e141d", ink: "#7dd3fc" },
  ];
  var THEME_KEY = "smartoai.theme";

  function currentTheme() {
    var id = "cyber";
    try { id = localStorage.getItem(THEME_KEY) || "cyber"; } catch (e) { /* private mode */ }
    for (var i = 0; i < THEMES.length; i++) if (THEMES[i].id === id) return id;
    return "cyber";
  }

  function dotStyle(t) { return "--dot-paper:" + t.paper + ";--dot-ink:" + t.ink; }

  function renderDots() {
    var current = currentTheme();
    var boxes = document.querySelectorAll("[data-theme-dots]");
    for (var b = 0; b < boxes.length; b++) {
      var html = "";
      for (var i = 0; i < THEMES.length; i++) {
        var t = THEMES[i];
        html += '<button type="button" class="theme-dot" role="radio" data-theme="' + t.id + '"'
          + ' aria-checked="' + (t.id === current) + '" title="' + t.name + '"'
          + ' aria-label="Theme: ' + t.name + '" style="' + dotStyle(t) + '"></button>';
      }
      boxes[b].innerHTML = html;
    }
  }

  function setTheme(id) {
    document.documentElement.dataset.theme = id;
    try { localStorage.setItem(THEME_KEY, id); } catch (e) { /* private mode */ }
    renderDots();
  }

  document.addEventListener("click", function (event) {
    var dot = event.target.closest ? event.target.closest(".theme-dot") : null;
    if (dot && dot.dataset.theme) setTheme(dot.dataset.theme);
  });
  renderDots();

  /* ------------------------------------------------------- preview sizes */
  var wrap = document.getElementById("preview-frame-wrap");
  var sizeButtons = document.querySelectorAll(".preview-tools [data-size]");
  for (var s = 0; s < sizeButtons.length; s++) {
    sizeButtons[s].addEventListener("click", function () {
      if (wrap) wrap.dataset.size = this.getAttribute("data-size");
    });
  }

  /* ---------------------------------------------------------- auth modal */
  var modal = document.getElementById("auth-modal");
  var title = document.getElementById("auth-title");
  var form = document.getElementById("auth-form");
  var note = document.getElementById("auth-note");
  var submit = document.getElementById("auth-submit");
  var registerFields = document.getElementById("register-fields");
  var tabSignin = document.getElementById("tab-signin");
  var tabRegister = document.getElementById("tab-register");
  var twofaWrap = document.getElementById("twofa-wrap");
  var mode = "signin";

  function setMode(next) {
    mode = next;
    var registering = mode === "register";
    title.textContent = registering ? "Create your account" : "Sign in";
    submit.textContent = registering ? "Create account" : "Sign in";
    registerFields.hidden = !registering;
    tabSignin.classList.toggle("active", !registering);
    tabRegister.classList.toggle("active", registering);
    note.textContent = "";
    note.className = "form-note";
    document.getElementById("auth-password").setAttribute(
      "autocomplete", registering ? "new-password" : "current-password");
  }

  function openModal(which) {
    if (!modal) return;
    setMode(which || "signin");
    modal.hidden = false;
    var first = document.getElementById(which === "register" ? "auth-name" : "auth-email");
    if (first) first.focus();
  }

  function closeModal() { if (modal) modal.hidden = true; }

  var navSignin = document.getElementById("nav-signin");
  if (navSignin) navSignin.addEventListener("click", function () { openModal("signin"); });
  ["hero-register", "cta-register"].forEach(function (id) {
    var el = document.getElementById(id);
    if (el) el.addEventListener("click", function () { openModal("register"); });
  });
  var closeBtn = document.getElementById("auth-close");
  if (closeBtn) closeBtn.addEventListener("click", closeModal);
  if (modal) modal.addEventListener("click", function (e) { if (e.target === modal) closeModal(); });
  tabSignin.addEventListener("click", function () { setMode("signin"); });
  tabRegister.addEventListener("click", function () { setMode("register"); });

  if (form) form.addEventListener("submit", function (event) {
    event.preventDefault();
    var body = {
      email: document.getElementById("auth-email").value.trim(),
      password: document.getElementById("auth-password").value,
    };
    if (mode === "register") {
      body.name = document.getElementById("auth-name").value.trim();
      body.age = document.getElementById("auth-age").value.trim();
    } else {
      var code = document.getElementById("auth-twofa").value.trim();
      if (code) body.two_factor_code = code;
    }
    submit.disabled = true;
    note.textContent = mode === "register" ? "Creating your account…" : "Signing in…";
    note.className = "form-note";
    fetch(mode === "register" ? "/api/auth/register" : "/api/auth/login", {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    })
      .then(function (res) { return res.json().then(function (data) { return { status: res.status, data: data }; }); })
      .then(function (result) {
        if (result.data && result.data.ok) {
          note.textContent = "Done. Opening your console…";
          note.className = "form-note ok";
          window.location.href = result.data.next || "/app";
          return;
        }
        if (result.data && result.data.two_factor_required) twofaWrap.hidden = false;
        note.textContent = (result.data && result.data.error) || "That did not work. Try again.";
        note.className = "form-note err";
        submit.disabled = false;
      })
      .catch(function () {
        note.textContent = "The server is not reachable.";
        note.className = "form-note err";
        submit.disabled = false;
      });
  });
})();
