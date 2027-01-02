/* Smartoai.code landing — shared theme dots (also used by the guide page)
   plus the Reviewfloor start panel: pick one of the seven agents, drop
   your code, and the scan starts as a guest straight into the app. */
(function () {
  "use strict";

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
    { id: "solar",    name: "Solar", paper: "#fbf4e6", ink: "#b45309" },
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

  /* ------------------------------------------------- reviewfloor start */
  var FOCUS = {
    clause: { label: "Clause — Legal", note: "Clause the lawyer reads it like a case file: only the 120 legal & compliance checks run, hunting issues you could actually win with." },
    shield: { label: "Shield — Security", note: "Shield the hacker boots your app in a sealed sandbox and attacks the running code — SQLi, XSS, traversal, login bypass — journaling every probe. Plus the 440-rule sweep." },
    spark:  { label: "Spark — Idea validation", note: "Spark the researcher checks the pitch, audience, money and competition — add the idea brief below and it simulates demand against your repo." },
    loop:   { label: "Loop — Functional testing", note: "Loop the chaos tester asks “what happens if we do THIS?” — huge inputs, malformed JSON, missing fields, boundary ids, shelled against the running app." },
    patch:  { label: "Patch — Build quality", note: "Patch the engineer reviews how it's actually built — CI, lockfiles, Docker pins, scripts — like a senior engineer reviewing a PR." },
    pixel:  { label: "Pixel — Look & AI slop", note: "Pixel the artist judges the app as art: AI-slop signals and a design-token audit, painter's eye on." },
    merge:  { label: "Merge — Overall", note: "the full crew runs — the 13-agent pipeline with the 1,500-agent swarm behind it, live hack and chaos shelling included. The clock is on screen the whole way." },
  };
  var NAME_TO_FOCUS = {
    Clause: "clause", Shield: "shield", Spark: "spark", Loop: "loop",
    Patch: "patch", Pixel: "pixel", Merge: "merge",
  };

  function initStartPanel() {
    var agentsBox = document.getElementById("rf-agents");
    if (!agentsBox) return;
    var dropzone = document.getElementById("rf-dropzone");
    var fileInput = document.getElementById("rf-files");
    var folderInput = document.getElementById("rf-folder");
    var fileList = document.getElementById("rf-file-list");
    var focusNote = document.getElementById("rf-focus-note");
    var startBtn = document.getElementById("rf-start");
    var dialog = document.getElementById("brief-dialog");
    var currentFocus = "merge";
    var picked = [];
    var busy = false;
    var userPicked = false;
    var lastTourId = null;

    function selectChip(id) {
      if (!FOCUS[id]) id = "merge";
      currentFocus = id;
      var btns = agentsBox.querySelectorAll(".rf-agent");
      for (var i = 0; i < btns.length; i++) {
        var on = btns[i].getAttribute("data-focus") === id;
        btns[i].classList.toggle("on", on);
        btns[i].setAttribute("aria-checked", on ? "true" : "false");
      }
      if (focusNote) {
        focusNote.innerHTML = "<b>" + FOCUS[id].label + ":</b> " + FOCUS[id].note;
      }
      /* Overall and Spark ask about the idea — Spark simulates demand from it. */
      var ideaBox = document.getElementById("rf-idea");
      if (ideaBox) ideaBox.hidden = !(id === "spark" || id === "merge");
      /* Wave 19: the MCQ quick questions ride along for Overall and Spark. */
      var mcqBox = document.getElementById("rf-mcq");
      if (mcqBox) mcqBox.hidden = !(id === "spark" || id === "merge");
      var runName = document.getElementById("rf-run-name");
      if (runName) runName.textContent = FOCUS[id].label.split(" — ")[0];
    }

    agentsBox.addEventListener("click", function (event) {
      var btn = event.target.closest ? event.target.closest(".rf-agent") : null;
      if (btn) { userPicked = true; selectChip(btn.getAttribute("data-focus")); }
    });

    function fmtSize(n) {
      if (n < 1024) return n + " B";
      if (n < 1024 * 1024) return Math.round(n / 1024) + " KB";
      return (n / (1024 * 1024)).toFixed(1) + " MB";
    }

    function renderFiles() {
      if (!fileList) return;
      fileList.innerHTML = "";
      var show = Math.min(picked.length, 6);
      for (var i = 0; i < show; i++) {
        var li = document.createElement("li");
        var rel = picked[i].webkitRelativePath || picked[i].name;
        li.textContent = rel;
        var size = document.createElement("span");
        size.textContent = fmtSize(picked[i].size);
        li.appendChild(size);
        fileList.appendChild(li);
      }
      if (picked.length > show) {
        var more = document.createElement("li");
        more.className = "rf-file-more";
        more.textContent = "…and " + (picked.length - show) + " more file(s)";
        fileList.appendChild(more);
      }
      if (startBtn) startBtn.disabled = !picked.length || busy;
    }

    function setFiles(list) {
      picked = Array.prototype.slice.call(list || []);
      renderFiles();
    }

    function openBrief() {
      if (dialog && dialog.open) return;
      var trigger = document.querySelector("[data-open-brief]");
      if (trigger) trigger.click();
    }

    if (fileInput) fileInput.addEventListener("change", function () { setFiles(fileInput.files); });
    if (folderInput) folderInput.addEventListener("change", function () { setFiles(folderInput.files); });
    var pickFiles = document.getElementById("rf-pick-files");
    var pickFolder = document.getElementById("rf-pick-folder");
    if (pickFiles) pickFiles.addEventListener("click", function (ev) { ev.stopPropagation(); if (fileInput) fileInput.click(); });
    if (pickFolder) pickFolder.addEventListener("click", function (ev) { ev.stopPropagation(); if (folderInput) folderInput.click(); });

    if (dropzone) {
      dropzone.addEventListener("click", function (ev) {
        if (ev.target.closest && ev.target.closest("button")) return;
        if (fileInput) fileInput.click();
      });
      ["dragenter", "dragover"].forEach(function (name) {
        dropzone.addEventListener(name, function (ev) { ev.preventDefault(); dropzone.classList.add("over"); });
      });
      ["dragleave", "drop"].forEach(function (name) {
        dropzone.addEventListener(name, function (ev) { ev.preventDefault(); dropzone.classList.remove("over"); });
      });
      dropzone.addEventListener("drop", function (ev) {
        if (ev.dataTransfer && ev.dataTransfer.files.length) setFiles(ev.dataTransfer.files);
      });
    }

    /* global drop anywhere on the landing → panel with the files ready */
    var overlay = document.createElement("div");
    overlay.id = "rf-drop-overlay";
    overlay.hidden = true;
    overlay.textContent = "Drop to start your scan";
    document.body.appendChild(overlay);
    var dragDepth = 0;
    window.addEventListener("dragenter", function (e) {
      e.preventDefault(); dragDepth += 1; overlay.hidden = false;
    });
    window.addEventListener("dragover", function (e) { e.preventDefault(); });
    window.addEventListener("dragleave", function () {
      dragDepth = Math.max(0, dragDepth - 1);
      if (!dragDepth) overlay.hidden = true;
    });
    window.addEventListener("drop", function (e) {
      e.preventDefault(); dragDepth = 0; overlay.hidden = true;
      if (e.dataTransfer && e.dataTransfer.files.length) {
        setFiles(e.dataTransfer.files);
        openBrief();
      }
    });

    /* keep the picker in sync with the studio/crew tour agent */
    function syncFromTitle(el) {
      if (!el || userPicked) return;
      var name = (el.textContent || "").trim().split(/\s+/)[0];
      var id = NAME_TO_FOCUS[name];
      if (id && id !== lastTourId) { lastTourId = id; selectChip(id); }
    }
    ["tour-title", "dossier-title"].forEach(function (id) {
      var el = document.getElementById(id);
      if (!el) return;
      var name0 = (el.textContent || "").trim().split(/\s+/)[0];
      var id0 = NAME_TO_FOCUS[name0];
      if (id0 && !lastTourId) lastTourId = id0;
      new MutationObserver(function () { syncFromTitle(el); })
        .observe(el, { childList: true, characterData: true, subtree: true });
    });
    /* the studio tour swaps title nodes as it scrolls — poll as a backstop */
    setInterval(function () {
      syncFromTitle(document.getElementById("tour-title"));
      syncFromTitle(document.getElementById("dossier-title"));
    }, 800);

    if (dialog) dialog.addEventListener("close", function () {
      userPicked = false;
      lastTourId = null;
      syncFromTitle(document.getElementById("tour-title"));
      syncFromTitle(document.getElementById("dossier-title"));
    });

    /* "Review with <agent>" button next to the tour's demo actions */
    var greet = document.getElementById("tour-greet");
    if (greet && !document.getElementById("rf-run-tour")) {
      var runBtn = document.createElement("button");
      runBtn.type = "button";
      runBtn.className = "action-button";
      runBtn.id = "rf-run-tour";
      runBtn.innerHTML = "<span>Review with </span><b id=\"rf-run-name\">Merge</b>";
      greet.after(runBtn);
      runBtn.addEventListener("click", function () { openBrief(); });
    }
    selectChip("merge");

    /* live rule count in the hero strip */
    var statRules = document.getElementById("rf-stat-rules");
    var reducedMotion = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    var fndCounted = false;
    function countUp(el) {
      var target = parseInt(el.getAttribute("data-count") || "0", 10);
      if (!target) return;
      if (reducedMotion || !window.requestAnimationFrame) {
        el.textContent = target.toLocaleString();
        return;
      }
      var t0 = null;
      function step(ts) {
        if (!t0) t0 = ts;
        var prog = Math.min(1, (ts - t0) / 1300);
        var eased = 1 - Math.pow(1 - prog, 3);
        el.textContent = Math.round(target * eased).toLocaleString();
        if (prog < 1) window.requestAnimationFrame(step);
      }
      window.requestAnimationFrame(step);
    }
    var foundation = document.getElementById("foundation");
    if (foundation && "IntersectionObserver" in window) {
      var fndObs = new IntersectionObserver(function (entries) {
        entries.forEach(function (en) {
          if (!en.isIntersecting) return;
          foundation.classList.add("fnd-in");
          if (!fndCounted) {
            fndCounted = true;
            foundation.querySelectorAll(".fnd-num").forEach(countUp);
          }
          fndObs.disconnect();
        });
      }, { threshold: 0.12 });
      fndObs.observe(foundation);
    } else if (foundation) {
      foundation.classList.add("fnd-in");
      fndCounted = true;
      foundation.querySelectorAll(".fnd-num").forEach(countUp);
    }
    if (window.fetch) {
      fetch("/api/stats", { credentials: "same-origin" })
        .then(function (r) { return r.ok ? r.json() : null; })
        .then(function (d) {
          if (!d) return;
          var rules = d.rules != null ? d.rules : d.rule_count;
          if (statRules && rules != null) {
            statRules.setAttribute("data-count", rules);
            countUp(statRules);
            var strip = statRules.closest(".hero-index");
            if (strip) strip.setAttribute("aria-label", "Seven agents, " + rules + " security rules, one launch verdict");
          }
          var FND = { visits: d.visits, visitors: d.visitors, agents: d.agents, swarm: d.swarm_agents, subagents: d.swarm_subagents, lenses: d.lenses, rules: d.rules, legal_checks: d.legal_checks, slop_checks: d.slop_checks, test_checks: d.test_checks, build_checks: d.build_checks, idea_checks: d.idea_checks, poc_rules: d.poc_rules, redteam_probes: d.redteam_probes };
          document.querySelectorAll("[data-fnd]").forEach(function (el) {
            var v = FND[el.getAttribute("data-fnd")];
            if (v != null) {
              el.setAttribute("data-count", v);
              if (fndCounted) el.textContent = Number(v).toLocaleString();
            }
          });
          document.querySelectorAll("[data-live]").forEach(function (el) {
            var v = FND[el.getAttribute("data-live")];
            if (v != null) el.textContent = Number(v).toLocaleString();
          });
        })
        .catch(function () { /* static counts stand */ });
    }

    function apiJson(method, url, body) {
      return fetch(url, {
        method: method, credentials: "same-origin",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body || {}),
      }).then(function (r) {
        return r.json().catch(function () { return {}; }).then(function (data) {
          if (!r.ok) throw new Error(data.error || ("Request failed (" + r.status + ")"));
          return data;
        });
      });
    }

    function uploadOne(chatId, file) {
      var rel = file.webkitRelativePath || file.name;
      return new Promise(function (resolve, reject) {
        var xhr = new XMLHttpRequest();
        xhr.open("POST", "/api/chats/" + chatId + "/upload?auto=1&name=" + encodeURIComponent(rel));
        xhr.setRequestHeader("X-Filename", encodeURIComponent(rel));
        xhr.onload = function () {
          if (xhr.status >= 200 && xhr.status < 300) resolve();
          else {
            var msg = "Upload failed.";
            try { msg = JSON.parse(xhr.responseText).error || msg; } catch (e) { /* default */ }
            reject(new Error(msg));
          }
        };
        xhr.onerror = function () { reject(new Error("The upload was interrupted.")); };
        xhr.send(file);
      });
    }

    function titleFromFiles() {
      if (!picked.length) return "New scan";
      var rel = picked[0].webkitRelativePath || picked[0].name || "";
      var first = rel.split("/")[0].replace(/\.(zip|tar\.gz|tgz|tar)$/i, "");
      return (first || "New scan").slice(0, 80);
    }

    if (startBtn) startBtn.addEventListener("click", function () {
      if (busy || !picked.length) return;
      busy = true;
      startBtn.disabled = true;
      if (focusNote) focusNote.textContent = "Creating your guest scan…";
      var body = { title: titleFromFiles() };
      if (currentFocus !== "merge") body.focus = currentFocus;
      var ideaBox = document.getElementById("rf-idea");
      if (ideaBox && !ideaBox.hidden) {
        var idea = {};
        [["name", "rf-idea-name"], ["problem", "rf-idea-problem"], ["audience", "rf-idea-audience"],
         ["monetisation", "rf-idea-money"], ["competitors", "rf-idea-rivals"], ["differentiation", "rf-idea-edge"]]
          .forEach(function (pair) {
            var el = document.getElementById(pair[1]);
            var v = el && el.value ? el.value.trim() : "";
            if (v) idea[pair[0]] = v;
          });
        /* Wave 19: MCQ answers fill the brief (typed text wins over taps). */
        var mcqBox2 = document.getElementById("rf-mcq");
        if (mcqBox2 && !mcqBox2.hidden) {
          [["purpose", "rf-mcq-purpose", false], ["audience", "rf-mcq-audience", true],
           ["monetisation", "rf-mcq-monetisation", true], ["priority", "rf-mcq-priority", false]]
            .forEach(function (spec) {
              var sel = document.querySelector('input[name="' + spec[1] + '"]:checked');
              if (sel && sel.value && !(spec[2] && idea[spec[0]])) idea[spec[0]] = sel.value;
            });
        }
        if (Object.keys(idea).length) body.idea = idea;
      }
      apiJson("POST", "/api/chats", body)
        .then(function (chat) {
          if (focusNote) focusNote.textContent = "Uploading " + picked.length + " file(s) — the scan starts as soon as they land…";
          var chain = Promise.resolve();
          picked.forEach(function (file) {
            chain = chain.then(function () { return uploadOne(chat.id, file); });
          });
          return chain.then(function () { return chat; });
        })
        .then(function (chat) {
          try { sessionStorage.setItem("smarto_pending_chat", chat.id); } catch (e) { /* private mode */ }
          window.location.href = "/app";
        })
        .catch(function (err) {
          busy = false;
          startBtn.disabled = !picked.length;
          if (focusNote) {
            focusNote.textContent = "Could not start the scan: " + (err && err.message ? err.message : err)
              + " — you can also open the app and drop the files there.";
          }
        });
    });
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initStartPanel);
  } else {
    initStartPanel();
  }
})();

/* ------------------------------------------------ wave 16: 3D fx layer */
/* Pointer-tilt cards (mirrors the app console's engine) plus a gentle
   depth parallax on the hero copy: each layer already sits on its own
   translateZ plane in landing.css, and the pointer swings the stack.
   Disabled entirely for reduced-motion and coarse (touch) pointers. */
(function initFx3d() {
  "use strict";
  if (!window.matchMedia) return;
  if (window.matchMedia("(prefers-reduced-motion: reduce)").matches) return;
  if (!window.matchMedia("(pointer: fine)").matches) return;

  var TAGS = [[".expert-card", "7"], [".handoff-card", "6"], [".fnd-source-card", "6"]];
  TAGS.forEach(function (pair) {
    document.querySelectorAll(pair[0]).forEach(function (el) {
      if (!el.hasAttribute("data-tilt")) el.setAttribute("data-tilt", pair[1]);
      el.classList.add("tilt-glare");
    });
  });

  var live = null, raf = 0;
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
  }
  document.addEventListener("pointermove", function (ev) {
    if (ev.pointerType && ev.pointerType !== "mouse") return;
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
  document.addEventListener("pointerleave", function () {
    if (live) { live.classList.remove("tilt-live"); live.style.transform = ""; live = null; }
  }, true);

  /* hero depth parallax: lerp toward the pointer, settle back to flat */
  var hero = document.querySelector(".hero");
  var copy = document.querySelector(".hero-copy");
  if (hero && copy) {
    var tx = 0, ty = 0, cx = 0, cy = 0, running = false;
    function loop() {
      cx += (tx - cx) * 0.08;
      cy += (ty - cy) * 0.08;
      copy.style.transform = "perspective(1400px) rotateY(" + cx.toFixed(2) + "deg) rotateX(" + cy.toFixed(2) + "deg)";
      if (Math.abs(tx - cx) > 0.01 || Math.abs(ty - cy) > 0.01) {
        requestAnimationFrame(loop);
      } else {
        copy.style.transform = "";
        running = false;
      }
    }
    function kick() { if (!running) { running = true; requestAnimationFrame(loop); } }
    hero.addEventListener("pointermove", function (ev) {
      if (ev.pointerType && ev.pointerType !== "mouse") return;
      var r = hero.getBoundingClientRect();
      tx = ((ev.clientX - r.left) / Math.max(1, r.width) - 0.5) * 5;
      ty = (0.5 - (ev.clientY - r.top) / Math.max(1, r.height)) * 3.5;
      kick();
    }, { passive: true });
    hero.addEventListener("pointerleave", function () { tx = 0; ty = 0; kick(); });
  }
})();

/* Wave 18: header shadow on scroll + launch-score tween. The score counts
   up the first time it scrolls into view, then pops; both effects are
   skipped entirely under reduced motion. */
(function initFx18() {
  try {
    var header = document.querySelector(".site-header");
    if (header) {
      var onScrollFx18 = function () {
        header.classList.toggle("scrolled", window.scrollY > 10);
      };
      window.addEventListener("scroll", onScrollFx18, { passive: true });
      onScrollFx18();
    }
    var scoreEl = document.getElementById("overall-score");
    if (scoreEl && "IntersectionObserver" in window) {
      var target = parseInt(scoreEl.textContent, 10) || 0;
      var done = false;
      var reduce = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
      var tween = function () {
        if (done) return;
        done = true;
        var wrap = scoreEl.closest ? scoreEl.closest(".score-number") : null;
        var finish = function () { if (wrap) wrap.classList.add("w18-scored"); };
        if (reduce || !window.requestAnimationFrame) {
          scoreEl.textContent = target;
          finish();
          return;
        }
        var t0 = null;
        var step = function (ts) {
          if (!t0) t0 = ts;
          var p = Math.min(1, (ts - t0) / 1100);
          var eased = 1 - Math.pow(1 - p, 3);
          scoreEl.textContent = Math.round(target * eased);
          if (p < 1) window.requestAnimationFrame(step);
          else finish();
        };
        window.requestAnimationFrame(step);
      };
      var obs = new IntersectionObserver(function (entries) {
        entries.forEach(function (en) {
          if (en.isIntersecting) { tween(); obs.disconnect(); }
        });
      }, { threshold: 0.4 });
      obs.observe(scoreEl);
    }
  } catch (err) { /* motion is decoration; the page stands without it */ }
})();
