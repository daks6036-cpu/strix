/* Smartoai.code landing — live counts only. The page is static HTML/CSS;
   this fills the roster numbers from the running server and the year. */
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
})();
