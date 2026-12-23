/* Smartoai.code landing — live counts and the colour theme.
   The page is static HTML/CSS; this fills the roster numbers from the
   running server, the year, and wires the theme dots. The theme choice is
   stored in localStorage under the same key the app reads, so switching
   here also re-colours /app. */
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
      fill("st-agents", fmt(data.specialists || data.agents));
      fill("st-agents-2", fmt(data.specialists || data.agents));
      fill("st-sub", fmt(data.subagents));
      fill("st-rules", fmt(data.rules));
    })
    .catch(function () { /* offline: the defaults in the page stay */ });

  var year = document.getElementById("foot-year");
  if (year) year.textContent = "© " + new Date().getFullYear();

  /* -------------------------------------------------------------- theme */
  var THEMES = [
    { id: "ink",      name: "Ink",      paper: "#ffffff", ink: "#0a0a0a" },
    { id: "carbon",   name: "Carbon",   paper: "#111110", ink: "#f1f1ec" },
    { id: "paper",    name: "Paper",    paper: "#f2ecdf", ink: "#2b2118" },
    { id: "grove",    name: "Grove",    paper: "#edf1e8", ink: "#1e3d2a" },
    { id: "ember",    name: "Ember",    paper: "#f6efe6", ink: "#7c2d12" },
    { id: "midnight", name: "Midnight", paper: "#0e141d", ink: "#e8edf5" },
  ];
  var THEME_KEY = "smartoai.theme";

  function currentTheme() {
    var id = "ink";
    try { id = localStorage.getItem(THEME_KEY) || "ink"; } catch (e) { id = "ink"; }
    for (var i = 0; i < THEMES.length; i++) if (THEMES[i].id === id) return id;
    return "ink";
  }

  function dotStyle(t) {
    return "--dot-paper:" + t.paper + ";--dot-ink:" + t.ink;
  }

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
})();
