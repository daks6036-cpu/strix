/* Smartoai.code — applies the saved colour theme before first paint.
   A same-origin file so the server's CSP (script-src 'self') allows it;
   loaded synchronously in <head> so the page never flashes the wrong ink. */
try {
  var t = localStorage.getItem("smartoai.theme");
  if (t) document.documentElement.dataset.theme = t;
} catch (e) { /* private mode: the default Ink theme stays */ }
