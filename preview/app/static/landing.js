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
    if (el && value !== null && !el.dataset.counting) el.textContent = value;
  }

  fetch("/api/stats")
    .then(function (res) { return res.ok ? res.json() : null; })
    .then(function (data) {
      if (!data) return;
      fill("st-agents", fmt(data.agents));
      fill("st-lenses", fmt(data.lenses));
      fill("st-rules", fmt(data.rules));
      fill("st-swarm", fmt(data.swarm_agents));
      fill("st-legal", fmt(data.legal));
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
    { id: "solar", name: "Solar", paper: "#fbf4e6", ink: "#b45309" },
    { id: "ultraviolet", name: "Ultraviolet", paper: "#0d0a1a", ink: "#a78bfa" },
  ];
  var THEME_KEY = "smartoai.theme";

  function currentTheme() {
    var id = "ultraviolet";
    try { id = localStorage.getItem(THEME_KEY) || "ultraviolet"; } catch (e) { /* private mode */ }
    for (var i = 0; i < THEMES.length; i++) if (THEMES[i].id === id) return id;
    return "ultraviolet";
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
  if (tabSignin) tabSignin.addEventListener("click", function () { setMode("signin"); });
  if (tabRegister) tabRegister.addEventListener("click", function () { setMode("register"); });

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

  /* ------------------------------------------------- 3D hero: canvas sphere,
     pointer tilt cards, scroll parallax. All motion collapses when the user
     prefers reduced motion; tilt only applies to fine pointers. */
  var reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  var finePointer = window.matchMedia("(pointer: fine)").matches;

  (function initTilt() {
    if (reducedMotion || !finePointer) return;
    var live = null, raf = 0, lastX = 0, lastY = 0;
    function apply(el, x, y) {
      var r = el.getBoundingClientRect();
      var px = (x - r.left) / Math.max(1, r.width);
      var py = (y - r.top) / Math.max(1, r.height);
      var max = parseFloat(el.getAttribute("data-tilt") || "6") || 6;
      el.style.transform =
        "perspective(950px) rotateX(" + ((0.5 - py) * max).toFixed(2) + "deg)" +
        " rotateY(" + ((px - 0.5) * max).toFixed(2) + "deg)";
      el.style.setProperty("--mx", (px * 100).toFixed(1) + "%");
      el.style.setProperty("--my", (py * 100).toFixed(1) + "%");
      el.style.setProperty("--mxp", px.toFixed(3));
      el.style.setProperty("--myp", py.toFixed(3));
    }
    document.addEventListener("pointermove", function (ev) {
      if (ev.pointerType && ev.pointerType !== "mouse") return;
      lastX = ev.clientX; lastY = ev.clientY;
      var el = ev.target && ev.target.closest ? ev.target.closest("[data-tilt]") : null;
      if (el !== live) {
        if (live) { live.classList.remove("tilt-live"); live.style.transform = ""; }
        live = el;
        if (live) live.classList.add("tilt-live");
      }
      if (!live || raf) return;
      var x = ev.clientX, y = ev.clientY, target = live;
      raf = requestAnimationFrame(function () { raf = 0; apply(target, x, y); });
    }, { passive: true });
    function overLiveLayout() {
      // True when the last pointer position is inside live's layout box
      // (offset chain — unaffected by the tilt transform itself, which
      // would otherwise rotate the element out from under the pointer
      // and fire the very leave events that cancel the tilt).
      var x = lastX + window.scrollX, y = lastY + window.scrollY;
      var el = live, ox = 0, oy = 0;
      while (el) { ox += el.offsetLeft; oy += el.offsetTop; el = el.offsetParent; }
      return x >= ox && x <= ox + live.offsetWidth && y >= oy && y <= oy + live.offsetHeight;
    }
    document.addEventListener("pointerleave", function (ev) {
      // Only clear when the pointer has genuinely left the tilted element:
      // leave events for its children (or the synthetic chain a fast jump
      // produces) must not cancel a tilt that is still under the pointer.
      if (!live || ev.target !== live) return;
      if (overLiveLayout()) return;
      live.classList.remove("tilt-live"); live.style.transform = ""; live = null;
    }, true);
  })();

  /* ------------------------------------------------- fanned device cards:
     --fan on .hero goes 0.85 -> 1 as the hero scrolls away, opening the
     hand of readout cards behind the laptop screen; the stage parallaxes
     up. One static pose under reduced motion. */
  (function initFan() {
    var hero = document.querySelector(".hero");
    var par = document.querySelector(".device-par");
    if (!hero || !par) return;
    if (reducedMotion) { hero.style.setProperty("--fan", "0.85"); return; }
    var ticking = false;
    function update() {
      ticking = false;
      var rect = hero.getBoundingClientRect();
      var p = Math.min(1, Math.max(0, -rect.top / Math.max(1, rect.height)));
      hero.style.setProperty("--fan", (0.85 + 0.15 * p).toFixed(3));
      par.style.transform = "translateY(" + (p * 46).toFixed(1) + "px)";
    }
    function onScroll() {
      if (ticking) return;
      ticking = true;
      requestAnimationFrame(update);
    }
    window.addEventListener("scroll", onScroll, { passive: true });
    window.addEventListener("resize", onScroll);
    update();
  })();



  /* ------------------------------------------- motion: typewriter terminal
     lines, animated stat counters, scroll-reveal for below-fold rises. */
  (function initTermLines() {
    var body = document.querySelector(".term-body");
    if (!body) return;
    var lines = body.innerHTML.split("\n");
    body.innerHTML = lines.map(function (l, i) {
      return '<span class="tline" style="animation-delay:' + (i * 130) + 'ms">' + l + "</span>";
    }).join("");
  })();

  (function initCounters() {
    var strip = document.getElementById("stats");
    if (!strip || reducedMotion || !("IntersectionObserver" in window)) return;
    var io = new IntersectionObserver(function (entries) {
      if (!entries[0].isIntersecting) return;
      io.disconnect();
      ["st-agents", "st-lenses", "st-rules", "st-swarm", "st-legal"].forEach(function (id) {
        var el = document.getElementById(id);
        if (!el) return;
        var target = parseInt(el.textContent.replace(/\D/g, ""), 10);
        if (isNaN(target) || target <= 0) return;
        el.dataset.counting = "1";
        var t0 = null;
        function step(ts) {
          if (!t0) t0 = ts;
          var p = Math.min(1, (ts - t0) / 950);
          var e = 1 - Math.pow(1 - p, 3);
          el.textContent = String(Math.round(target * e));
          if (p < 1) requestAnimationFrame(step);
          else { el.textContent = String(target); delete el.dataset.counting; }
        }
        requestAnimationFrame(step);
      });
    }, { threshold: 0.35 });
    io.observe(strip);
  })();

  (function initMeters() {
    var cards = document.querySelectorAll(".meter-card");
    if (!cards.length) return;
    function run(card) {
      card.classList.add("in");
      var target = parseInt(card.getAttribute("data-value") || "0", 10);
      var valEl = card.querySelector(".meter-val");
      if (!valEl) return;
      if (reducedMotion) { valEl.textContent = String(target); return; }
      var t0 = null;
      function step(ts) {
        if (!t0) t0 = ts;
        var p = Math.min(1, (ts - t0) / 1400);
        var e = 1 - Math.pow(1 - p, 3);
        valEl.textContent = String(Math.round(target * e));
        if (p < 1) requestAnimationFrame(step);
      }
      requestAnimationFrame(step);
    }
    if (reducedMotion || !("IntersectionObserver" in window)) {
      cards.forEach(run);
      return;
    }
    var io = new IntersectionObserver(function (entries) {
      entries.forEach(function (en) {
        if (en.isIntersecting) { run(en.target); io.unobserve(en.target); }
      });
    }, { threshold: 0.3 });
    cards.forEach(function (c) { io.observe(c); });
  })();

  (function initDepthParallax() {
    if (reducedMotion) return;
    var panel = document.querySelector(".art-panel");
    var floor = document.querySelector(".floor-wrap");
    if (!panel && !floor) return;
    var mx = 0, my = 0, sy = 0, raf = null;
    function apply() {
      raf = null;
      if (panel) {
        panel.style.transform =
          "perspective(950px) rotateY(13deg) rotateX(4deg) translate3d(" +
          (mx * 16).toFixed(1) + "px," + (my * 11 - sy * 0.05).toFixed(1) + "px,0)";
      }
      if (floor) floor.style.transform = "translateY(" + (-sy * 0.05).toFixed(1) + "px)";
    }
    function queue() { if (!raf) raf = requestAnimationFrame(apply); }
    var hero = document.querySelector(".hero");
    if (hero) {
      hero.addEventListener("pointermove", function (e) {
        var r = hero.getBoundingClientRect();
        mx = (e.clientX - r.left) / Math.max(1, r.width) - 0.5;
        my = (e.clientY - r.top) / Math.max(1, r.height) - 0.5;
        queue();
      }, { passive: true });
    }
    window.addEventListener("scroll", function () { sy = window.scrollY || 0; queue(); }, { passive: true });
    apply();
  })();

  (function initCursorGlow() {
    if (reducedMotion || !window.matchMedia("(pointer: fine)").matches) return;
    var glow = document.createElement("div");
    glow.className = "cursor-glow";
    glow.setAttribute("aria-hidden", "true");
    document.body.appendChild(glow);
    var cx = -600, cy = -600, tx = cx, ty = cy, raf = null;
    function loop() {
      cx += (tx - cx) * 0.12;
      cy += (ty - cy) * 0.12;
      glow.style.transform = "translate3d(" + cx.toFixed(1) + "px," + cy.toFixed(1) + "px,0)";
      if (Math.abs(tx - cx) > 0.5 || Math.abs(ty - cy) > 0.5) { raf = requestAnimationFrame(loop); }
      else { raf = null; }
    }
    document.addEventListener("pointermove", function (e) {
      tx = e.clientX; ty = e.clientY;
      glow.classList.add("on");
      if (!raf) raf = requestAnimationFrame(loop);
    }, { passive: true });
  })();

  (function initMagnetic() {
    if (reducedMotion || !window.matchMedia("(pointer: fine)").matches) return;
    document.querySelectorAll(".hero-actions .btn, .cta-band .btn-primary").forEach(function (btn) {
      btn.addEventListener("pointermove", function (e) {
        var r = btn.getBoundingClientRect();
        var dx = e.clientX - (r.left + r.width / 2);
        var dy = e.clientY - (r.top + r.height / 2);
        btn.style.transform = "translate3d(" + (dx * 0.16).toFixed(1) + "px," + (dy * 0.22).toFixed(1) + "px,0)";
      });
      btn.addEventListener("pointerleave", function () { btn.style.transform = ""; });
    });
  })();

  (function initWordReveal() {
    if (reducedMotion || !("IntersectionObserver" in window)) return;
    document.querySelectorAll(".band h2, .cta-in h2").forEach(function (el) {
      var idx = 0;
      function wrap(node) {
        if (node.nodeType === 3) {
          var frag = document.createDocumentFragment();
          node.textContent.split(/(\s+)/).forEach(function (part) {
            if (!part) return;
            if (/^\s+$/.test(part)) { frag.appendChild(document.createTextNode(" ")); return; }
            var w = document.createElement("span"); w.className = "w";
            var wi = document.createElement("span"); wi.className = "wi";
            wi.textContent = part;
            wi.style.setProperty("--i", idx++);
            w.appendChild(wi);
            frag.appendChild(w);
          });
          node.parentNode.replaceChild(frag, node);
        } else if (node.nodeType === 1) {
          Array.prototype.slice.call(node.childNodes).forEach(wrap);
        }
      }
      Array.prototype.slice.call(el.childNodes).forEach(wrap);
      el.classList.remove("rise");
      var io = new IntersectionObserver(function (entries) {
        entries.forEach(function (en) {
          if (en.isIntersecting) { el.classList.add("in"); io.disconnect(); }
        });
      }, { threshold: 0.3 });
      io.observe(el);
    });
  })();

  (function initScrollFx() {
    var bar = document.querySelector(".scroll-progress");
    var cue = document.querySelector(".scroll-cue");
    var nav = document.querySelector(".nav");
    var ticking = false;
    function update() {
      ticking = false;
      var y = window.scrollY || 0;
      var max = document.documentElement.scrollHeight - window.innerHeight;
      if (bar) bar.style.width = (max > 0 ? (y / max) * 100 : 0).toFixed(2) + "%";
      if (nav) nav.classList.toggle("scrolled", y > 24);
      if (cue) cue.classList.toggle("gone", y > 80);
    }
    function queue() { if (!ticking) { ticking = true; requestAnimationFrame(update); } }
    window.addEventListener("scroll", queue, { passive: true });
    window.addEventListener("resize", queue);
    update();
  })();

  (function initSceneTilt() {
    if (reducedMotion) return;
    var wrap = document.querySelector(".scene-tilt");
    var hero = document.querySelector(".hero");
    if (!wrap || !hero) return;
    var trx = 0, tryY = 0, crx = 0, cry = 0, raf = null;
    function loop() {
      crx += (trx - crx) * 0.07;
      cry += (tryY - cry) * 0.07;
      wrap.style.transform = "rotateX(" + crx.toFixed(2) + "deg) rotateY(" + cry.toFixed(2) + "deg)";
      if (Math.abs(trx - crx) > 0.05 || Math.abs(tryY - cry) > 0.05) { raf = requestAnimationFrame(loop); }
      else { raf = null; }
    }
    function queue() { if (!raf) raf = requestAnimationFrame(loop); }
    hero.addEventListener("pointermove", function (e) {
      var r = hero.getBoundingClientRect();
      tryY = ((e.clientX - r.left) / Math.max(1, r.width) - 0.5) * 22;
      trx = -((e.clientY - r.top) / Math.max(1, r.height) - 0.5) * 14;
      queue();
    }, { passive: true });
    hero.addEventListener("pointerleave", function () { trx = 0; tryY = 0; queue(); });
  })();

  (function initMqSkew() {
    if (reducedMotion) return;
    var strips = document.querySelectorAll(".marquee");
    if (!strips.length) return;
    var lastY = window.scrollY || 0, vel = 0, raf = null;
    function loop() {
      vel *= 0.86;
      var sk = Math.max(-6, Math.min(6, vel * 0.04));
      strips.forEach(function (s) { s.style.transform = "skewX(" + sk.toFixed(2) + "deg)"; });
      if (Math.abs(vel) > 0.15) { raf = requestAnimationFrame(loop); }
      else {
        strips.forEach(function (s) { s.style.transform = ""; });
        raf = null;
      }
    }
    window.addEventListener("scroll", function () {
      var y = window.scrollY || 0;
      vel = y - lastY;
      lastY = y;
      if (!raf) raf = requestAnimationFrame(loop);
    }, { passive: true });
  })();

  (function initCursorRing() {
    if (reducedMotion || !window.matchMedia("(pointer: fine)").matches) return;
    var ring = document.createElement("div");
    ring.className = "cursor-ring";
    ring.setAttribute("aria-hidden", "true");
    document.body.appendChild(ring);
    var cx = -100, cy = -100, tx = cx, ty = cy, hot = false, raf = null;
    function loop() {
      cx += (tx - cx) * 0.16;
      cy += (ty - cy) * 0.16;
      ring.style.transform = "translate3d(" + cx.toFixed(1) + "px," + cy.toFixed(1) + "px,0) scale(" + (hot ? 1.7 : 1) + ")";
      if (Math.abs(tx - cx) > 0.4 || Math.abs(ty - cy) > 0.4) { raf = requestAnimationFrame(loop); }
      else { raf = null; }
    }
    document.addEventListener("pointermove", function (e) {
      tx = e.clientX; ty = e.clientY;
      ring.classList.add("on");
      if (!raf) raf = requestAnimationFrame(loop);
    }, { passive: true });
    document.addEventListener("pointerover", function (e) {
      var t = e.target;
      var hotNow = !!(t && t.closest && t.closest("a, button, [data-tilt], input"));
      if (hotNow !== hot) {
        hot = hotNow;
        ring.classList.toggle("hot", hot);
        if (!raf) raf = requestAnimationFrame(loop);
      }
    }, { passive: true });
  })();

  (function initReveal() {
    if (reducedMotion || !("IntersectionObserver" in window)) return;
    var vh = window.innerHeight || 800;
    var armed = [];
    document.querySelectorAll(".rise").forEach(function (el) {
      if (el.getBoundingClientRect().top > vh * 0.92) { el.classList.add("rv"); armed.push(el); }
    });
    if (!armed.length) return;
    var io = new IntersectionObserver(function (entries) {
      entries.forEach(function (en) {
        if (en.isIntersecting) { en.target.classList.remove("rv"); io.unobserve(en.target); }
      });
    }, { threshold: 0.06, rootMargin: "0px 0px -4% 0px" });
    armed.forEach(function (el) { io.observe(el); });
    setTimeout(function () { armed.forEach(function (el) { el.classList.remove("rv"); }); }, 4000);
  })();

  /* ------------------------------------------- wave 9: staggered reveals,
     scroll-drift ghost words, nav scrollspy, arsenal counters. */
  (function initStagger() {
    document.querySelectorAll(".stagger").forEach(function (group) {
      Array.prototype.slice.call(group.children).forEach(function (el, i) {
        if (el.classList.contains("rise")) el.style.setProperty("--sd", (i * 85) + "ms");
      });
    });
  })();

  (function initGhostDrift() {
    if (reducedMotion) return;
    var bands = Array.prototype.slice.call(document.querySelectorAll(".band"));
    if (!bands.length) return;
    var ticking = false;
    function update() {
      ticking = false;
      var vh = window.innerHeight || 800;
      bands.forEach(function (b) {
        var r = b.getBoundingClientRect();
        if (r.bottom < -120 || r.top > vh + 120) return;
        var p = (vh - r.top) / (vh + r.height);
        p = Math.max(0, Math.min(1, p));
        b.style.setProperty("--sp", p.toFixed(3));
      });
    }
    function queue() { if (!ticking) { ticking = true; requestAnimationFrame(update); } }
    window.addEventListener("scroll", queue, { passive: true });
    window.addEventListener("resize", queue);
    update();
  })();

  (function initScrollspy() {
    var links = document.querySelectorAll(".nav-links a");
    if (!links.length || !("IntersectionObserver" in window)) return;
    var map = {};
    links.forEach(function (a) { map[a.getAttribute("href")] = a; });
    var io = new IntersectionObserver(function (entries) {
      entries.forEach(function (en) {
        if (!en.isIntersecting) return;
        links.forEach(function (a) { a.classList.remove("active"); });
        var link = map["#" + en.target.id];
        if (link) link.classList.add("active");
      });
    }, { rootMargin: "-42% 0px -52% 0px" });
    ["how", "agents", "platform", "meters", "security", "foundation"].forEach(function (id) {
      var s = document.getElementById(id);
      if (s) io.observe(s);
    });
  })();

  (function initCountUps() {
    var els = document.querySelectorAll("[data-count]");
    if (!els.length) return;
    function run(el) {
      var target = parseInt(el.getAttribute("data-count") || "0", 10);
      if (isNaN(target)) return;
      if (reducedMotion || !("IntersectionObserver" in window)) { el.textContent = fmt(target); return; }
      var t0 = null;
      function step(ts) {
        if (!t0) t0 = ts;
        var p = Math.min(1, (ts - t0) / 1150);
        var e = 1 - Math.pow(1 - p, 3);
        el.textContent = fmt(Math.round(target * e));
        if (p < 1) requestAnimationFrame(step);
      }
      requestAnimationFrame(step);
    }
    if (!("IntersectionObserver" in window)) { els.forEach(run); return; }
    var io = new IntersectionObserver(function (entries) {
      entries.forEach(function (en) {
        if (en.isIntersecting) { run(en.target); io.unobserve(en.target); }
      });
    }, { threshold: 0.4 });
    els.forEach(function (el) { io.observe(el); });
  })();

})();
