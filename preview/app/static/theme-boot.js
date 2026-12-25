/* Apply the saved theme before first paint. Default: Midnight Cyber. */
(function () {
  var KEY = "smartoai.theme";
  var KNOWN = ["cyber", "graphite", "lightpro", "ink", "carbon", "paper", "grove", "ember", "midnight", "solar", "ultraviolet"];
  var id = "cyber";
  try {
    var saved = localStorage.getItem(KEY);
    if (saved && KNOWN.indexOf(saved) !== -1) id = saved;
  } catch (error) { /* private mode */ }
  document.documentElement.dataset.theme = id;
})();
