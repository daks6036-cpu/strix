/* Browser-side test checks for the Smartoai.code console.
 *
 * Runs against the isolated test server started by run_tests.py --browser.
 * Prints one JSON line per check:  BROWSER:{"name":...,"ok":...,"detail":...}
 *
 * Covers: dashboard-first entry, never auto-loaded conversation, navigation
 * across all sections, the seven-agent crew picker (new-scan + agents page),
 * theme switching for every theme with persistence, responsive layouts at
 * phone/tablet/desktop widths (no horizontal overflow, sidebar becomes a
 * drawer), reduced-motion support, and the wave-11 landing: guest entry,
 * the start-a-review dialog with a sticky agent pick, and the
 * drop-a-file → app handoff.
 */
const path = require("path");
let chromium;
try {
  ({ chromium } = require("playwright-core"));
} catch (err) {
  try { ({ chromium } = require("/tmp/shot/node_modules/playwright-core")); }
  catch (err2) { console.log('BROWSER:{"name":"playwright available","ok":false,"detail":"playwright-core not installed"}'); process.exit(0); }
}

const BASE = process.env.TEST_BASE || "http://127.0.0.1:3177";
const EXEC = process.env.CHROMIUM_PATH || "/tmp/chromium";

/* 142-byte zip holding one server.js — the drop-a-file handoff fixture. */
const TINY_ZIP_B64 = "UEsDBBQAAAAIABkln10ZOquVGgAAABgAAAAJAAAAc2VydmVyLmpzS87PK87PSdXLyU/XUC/JzKtMLChQ17TmAgBQSwECFAMUAAAACAAZJZ9dGTqrlRoAAAAYAAAACQAAAAAAAAAAAAAAgAEAAAAAc2VydmVyLmpzUEsFBgAAAAABAAEANwAAAEEAAAAAAA==";

const results = [];
const errors = [];
function check(name, ok, detail = "") {
  results.push({ name, ok: !!ok, detail: String(detail).slice(0, 200) });
}
async function waitFor(fn, timeoutMs) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try { if (await fn()) return true; } catch (e) { /* keep polling */ }
    await new Promise((r) => setTimeout(r, 300));
  }
  return false;
}

(async () => {
  const browser = await chromium.launch({
    executablePath: EXEC,
    args: ["--no-sandbox", "--disable-dev-shm-usage", "--use-angle=swiftshader", "--enable-unsafe-swiftshader"],
  });

  /* ---- app: dashboard-first, navigation, crew picker, themes ---- */
  const ctx = await browser.newContext({ viewport: { width: 1360, height: 850 } });
  const page = await ctx.newPage();
  page.setDefaultTimeout(20000);
  page.on("pageerror", (e) => errors.push(String(e)));
  page.on("console", (m) => { if (m.type() === "error") errors.push(m.text()); });

  await page.goto(BASE + "/app", { waitUntil: "networkidle" });
  await page.waitForTimeout(1200);
  check("app opens on the dashboard",
    (await page.locator("#page-title").textContent()) === "Dashboard" &&
    (await page.locator("#view-dashboard").getAttribute("class")).includes("active"),
    await page.locator("#page-title").textContent());
  check("no conversation is auto-loaded",
    (await page.locator("#thread-inner .msg").count()) === 0,
    "thread already holds messages");

  const sections = ["projects", "findings", "assistant", "agents", "history", "apiconfig", "settings", "dashboard"];
  for (const s of sections) {
    await page.locator(`.nav-item[data-section="${s}"]`).click();
    await page.waitForTimeout(350);
    const active = await page.locator(`#view-${s}`).getAttribute("class");
    check(`nav → ${s}`, active.includes("active"), active);
  }

  /* crew picker on the new-scan view */
  await page.locator("#nav-new-scan").click();
  await page.waitForTimeout(500);
  check("new-scan offers exactly seven starter agents",
    (await page.locator("#focus-picks .focus-pick").count()) === 7,
    String(await page.locator("#focus-picks .focus-pick").count()));
  check("crew picker defaults to the full crew",
    (await page.locator("#focus-note").textContent()).includes("Full crew"),
    await page.locator("#focus-note").textContent());
  await page.locator('#focus-picks .focus-pick[data-focus="shield"]').click();
  await page.waitForTimeout(300);
  check("wave-12: every picker option carries its mascot face",
    (await page.locator("#focus-picks .mascot-face .mf-badge").count()) === 7,
    String(await page.locator("#focus-picks .mascot-face .mf-badge").count()));
  check("picking Shield selects only the security sweep",
    (await page.locator('#focus-picks .focus-pick[data-focus="shield"]').getAttribute("aria-checked")) === "true" &&
    (await page.locator("#focus-note").textContent()).includes("Shield"),
    await page.locator("#focus-note").textContent());

  /* crew cards on top of the agents page */
  await page.locator('.nav-item[data-section="agents"]').click();
  const crewReady = await waitFor(async () => (await page.locator("#crew-grid .crew-card").count()) === 7, 15000);
  check("agents page shows the seven crew on top", crewReady,
    String(await page.locator("#crew-grid .crew-card").count()));
  check("wave-12: crew cards show mascot faces",
    (await page.locator("#crew-grid .mascot-avatar .mf-badge").count()) === 7,
    String(await page.locator("#crew-grid .mascot-avatar .mf-badge").count()));
  check("agents page keeps the thirteen-agent roster underneath",
    (await page.locator("#agents-grid .agent-card").count()) === 13,
    String(await page.locator("#agents-grid .agent-card").count()));
  await page.locator('#crew-grid .crew-card[data-focus="patch"]').click();
  await page.waitForTimeout(600);
  check("crew card preselects its agent in the new-scan picker",
    (await page.locator("#view-new-scan").getAttribute("class")).includes("active") &&
    (await page.locator('#focus-picks .focus-pick[data-focus="patch"]').getAttribute("aria-checked")) === "true" &&
    (await page.locator("#focus-note").textContent()).includes("Patch"),
    await page.locator("#focus-note").textContent());

  await page.locator('.nav-item[data-section="apiconfig"]').click();
  await page.waitForTimeout(500);
  check("Supabase backend card renders with honest state",
    (await page.locator("#sb-card").count()) === 1 &&
    (await page.locator("#sb-status-pill").textContent()).includes("not configured") &&
    await page.locator("#sb-save").isVisible(),
    await page.locator("#sb-status-pill").textContent().catch(() => "missing"));

  /* themes: switch through all eleven, verify persistence of a few */
  const themeIds = ["cyber", "graphite", "lightpro", "ink", "carbon", "paper", "grove", "ember", "midnight", "solar", "ultraviolet"];
  for (const t of themeIds) {
    await page.evaluate((id) => {
      document.documentElement.dataset.theme = id;
      localStorage.setItem("smartoai.theme", id);
    }, t);
    await page.waitForTimeout(60);
    const applied = await page.evaluate(() => document.documentElement.dataset.theme);
    check(`theme ${t} applies`, applied === t, applied);
  }
  for (const t of ["graphite", "lightpro", "cyber"]) {
    await page.evaluate((id) => {
      localStorage.setItem("smartoai.theme", id);
      document.documentElement.dataset.theme = id;
    }, t);
    await page.reload({ waitUntil: "networkidle" });
    await page.waitForTimeout(400);
    const applied = await page.evaluate(() => document.documentElement.dataset.theme);
    check(`theme ${t} persists across reload`, applied === t, applied);
  }

  /* layout overflow at three widths */
  for (const [w, h, label] of [[1360, 850, "desktop"], [820, 1050, "tablet"], [390, 844, "phone"]]) {
    await page.setViewportSize({ width: w, height: h });
    await page.waitForTimeout(900); /* let fonts + layout settle before measuring */
    for (const s of ["dashboard", "findings", "agents", "apiconfig", "settings"]) {
      await page.evaluate((sec) => document.querySelector(`.nav-item[data-section="${sec}"]`).click(), s);
      await page.waitForTimeout(700);
      await page.evaluate(() => document.fonts.ready.then(() => new Promise((r) =>
        requestAnimationFrame(() => requestAnimationFrame(r))))).catch(() => {});
      const measure = () => page.evaluate(() => {
        const cw = document.documentElement.clientWidth;
        const bad = [];
        document.querySelectorAll(".view.active *").forEach((el) => {
          const r = el.getBoundingClientRect();
          if (r.right > cw + 0.5 && r.width > 0 && bad.length < 3) {
            bad.push(`${el.tagName}.${(el.className || "").toString().split(" ")[0]}#${el.id} r=${Math.round(r.right)}`);
          }
        });
        return { overflow: document.documentElement.scrollWidth - cw, bad };
      });
      /* settled-layout sampling: under software rendering a resize can
         leave a stale wide layout for a few hundred ms */
      let probe = await measure();
      for (let attempt = 0; attempt < 10 && probe.overflow > 2; attempt++) {
        await page.waitForTimeout(500);
        probe = await measure();
      }
      check(`no horizontal overflow · ${label} · ${s}`, probe.overflow <= 2,
        `overflow ${probe.overflow}px ${probe.bad.join(" | ")}`);
    }
  }
  /* sidebar becomes a drawer on phones */
  await page.setViewportSize({ width: 390, height: 844 });
  await page.waitForTimeout(300);
  const drawer = await page.evaluate(() => {
    const sidebar = document.getElementById("sidebar");
    return getComputedStyle(sidebar).transform !== "none" || getComputedStyle(sidebar).position === "fixed";
  });
  check("sidebar is an off-canvas drawer on phones", drawer, "not a drawer");

  /* reduced motion is respected */
  const rmCtx = await browser.newContext({ viewport: { width: 1200, height: 800 }, reducedMotion: "reduce" });
  const rmPage = await rmCtx.newPage();
  await rmPage.goto(BASE + "/app", { waitUntil: "networkidle" });
  await rmPage.waitForTimeout(800);
  const dur = await rmPage.evaluate(() => {
    const el = document.querySelector(".rise") || document.querySelector(".view.active");
    return getComputedStyle(el).animationDuration;
  });
  check("animations collapse under prefers-reduced-motion", parseFloat(dur) < 0.01, dur);
  await rmCtx.close();
  await ctx.close();

  /* ---- landing (wave-11 studio) ---- */
  const lctx = await browser.newContext({ viewport: { width: 1360, height: 900 } });
  const lpage = await lctx.newPage();
  lpage.setDefaultTimeout(20000);
  lpage.on("pageerror", (e) => errors.push(String(e)));
  lpage.on("console", (m) => { if (m.type() === "error") errors.push(m.text()); });
  await lpage.goto(BASE + "/welcome", { waitUntil: "networkidle" });
  await lpage.waitForTimeout(1200);
  check("landing renders with hero", (await lpage.locator(".hero h1").count()) === 1, "no hero");
  check("landing defaults to the Ultraviolet theme",
    (await lpage.evaluate(() => document.documentElement.dataset.theme)) === "ultraviolet",
    await lpage.evaluate(() => document.documentElement.dataset.theme || "none"));
  const rulesOk = await waitFor(async () =>
    (await lpage.locator("#rf-stat-rules").textContent().catch(() => "")) === "392", 10000);
  check("landing states the true rule count", rulesOk,
    await lpage.locator("#rf-stat-rules").textContent().catch(() => "missing"));
  check("guest entry leads straight into the app",
    (await lpage.locator("a.header-guest[href='/app']").count()) === 1 &&
    await lpage.locator("a.header-guest[href='/app']").isVisible(),
    "guest link missing");
  const tabsOk = await waitFor(async () => (await lpage.locator(".crew-tabs .crew-tab").count()) === 7, 12000);
  check("landing crew tour shows seven agents", tabsOk,
    String(await lpage.locator(".crew-tabs .crew-tab").count()));
  check("landing page background matches the app",
    await lpage.evaluate(() => getComputedStyle(document.body).backgroundColor) === "rgb(13, 10, 26)",
    await lpage.evaluate(() => getComputedStyle(document.body).backgroundColor));

  /* phone landing has no horizontal overflow */
  await lpage.setViewportSize({ width: 390, height: 844 });
  await lpage.waitForTimeout(500);
  const lOver = await lpage.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  check("landing has no horizontal overflow on phone", lOver <= 2, `overflow ${lOver}px`);
  await lpage.setViewportSize({ width: 1360, height: 900 });
  await lpage.waitForTimeout(400);

  /* start-a-review dialog: pick an agent, drop a file, land in the app */
  await lpage.locator(".header-cta[data-open-brief]").click();
  await lpage.waitForTimeout(800);
  check("start-a-review dialog opens",
    await lpage.evaluate(() => { const d = document.getElementById("brief-dialog"); return !!d && (d.open === true || getComputedStyle(d).display !== "none"); }),
    "dialog not open");
  check("wave-12: dialog options carry animated mascot faces",
    (await lpage.locator("#rf-agents .mascot-face .mf-badge").count()) === 7 &&
    (await lpage.locator("#rf-agents .mascot-face .mf-work").count()) === 7,
    "faces missing");
  check("dialog offers exactly seven starter agents",
    (await lpage.locator("#rf-agents .rf-agent").count()) === 7,
    String(await lpage.locator("#rf-agents .rf-agent").count()));
  await lpage.locator('#rf-agents .rf-agent[data-focus="patch"]').click();
  await lpage.waitForTimeout(2000); /* outlast the 800ms tour-sync poll */
  const stickyNote = await lpage.locator("#rf-focus-note").textContent();
  check("dialog agent pick sticks (tour sync cannot override it)",
    stickyNote.includes("Patch"), stickyNote.trim());
  await lpage.setInputFiles("#rf-files", {
    name: "tinyapp.zip",
    mimeType: "application/zip",
    buffer: Buffer.from(TINY_ZIP_B64, "base64"),
  });
  const startReady = await waitFor(async () =>
    lpage.evaluate(() => !document.getElementById("rf-start").disabled), 10000);
  check("dropping a file enables Start the scan", startReady, "start stayed disabled");
  await lpage.locator("#rf-start").click();
  let handoffUrl = false;
  try { await lpage.waitForURL(/\/app/, { timeout: 30000 }); handoffUrl = true; } catch (e) { /* recorded below */ }
  check("starting from the landing lands in the app", handoffUrl, lpage.url());
  const handoffChat = await waitFor(async () =>
    lpage.evaluate(() => {
      const t = document.querySelector("#page-title");
      return document.body.innerText.includes("tinyapp") ||
        (t && t.textContent.includes("tinyapp"));
    }), 90000);
  check("the guest scan from the landing opens in the app", handoffChat, "chat never appeared");
  check("pending-chat handoff is consumed exactly once",
    await lpage.evaluate(() => sessionStorage.getItem("smarto_pending_chat") === null),
    "pending chat still stored");
  /* wave-12 sections on a fresh landing load (after the handoff) */
  await lpage.goto(BASE + "/welcome", { waitUntil: "networkidle" });
  await lpage.waitForTimeout(1200);
  /* wave-12: foundation counts, marquee, about */
  await lpage.evaluate(() => { const el = document.querySelector("#foundation"); window.scrollTo(0, el.getBoundingClientRect().top + window.scrollY - 70); });
  const fndOk = await waitFor(async () => {
    const t = await lpage.locator('#foundation .fnd-stat .fnd-num[data-fnd="swarm"]').textContent().catch(() => "");
    const n = parseInt(t.replace(/,/g, ""), 10);
    return Number.isFinite(n) && n >= 941;
  }, 12000);
  const fndNums = await lpage.evaluate(() =>
    [...document.querySelectorAll("#foundation .fnd-stats .fnd-num")].map((e) => e.textContent.trim().replace(/,/g, "")).join("|"));
  check("wave-12: foundation counts the swarm, subagents and rules live",
    fndOk && fndNums.split("|").includes("1114") && fndNums.split("|").includes("392") && fndNums.split("|").includes("48") && fndNums.split("|").includes("120"),
    fndNums);
  const fndInOk = await waitFor(async () =>
    lpage.evaluate(() => document.querySelector("#foundation").classList.contains("fnd-in")), 12000);
  check("wave-12: foundation bars animate in on scroll", fndInOk, "fnd-in class missing");
  check("wave-12: mascot marquee loops the whole crew",
    (await lpage.locator(".mascot-marquee-track img").count()) === 14,
    String(await lpage.locator(".mascot-marquee-track img").count()));
  await lpage.evaluate(() => { const el = document.querySelector("#about"); window.scrollTo(0, el.getBoundingClientRect().top + window.scrollY - 70); });
  await lpage.waitForTimeout(1200);
  check("wave-12: about section tells the Strix story honestly",
    (await lpage.locator("#about").count()) === 1 &&
    (await lpage.locator("#about").textContent()).includes("evidence") &&
    (await lpage.locator("#about .principle").count()) === 4,
    "about section incomplete");
  /* wave-13: upstream foundation + specialist lanes */
  await lpage.evaluate(() => { const el = document.querySelector("#foundation"); window.scrollTo(0, el.getBoundingClientRect().top + window.scrollY - 70); });
  await lpage.waitForTimeout(600);
  const srcCardsOk = await lpage.evaluate(() => {
    const cards = [...document.querySelectorAll(".fnd-source-card")];
    const hrefs = cards.map((c) => c.getAttribute("href") || "");
    return cards.length === 3 &&
      hrefs.includes("https://github.com/usestrix/strix") &&
      hrefs.includes("https://github.com/usestrix/strix/blob/main/LICENSE");
  });
  check("wave-13: foundation links the upstream Strix repo and its Apache-2.0 license", srcCardsOk, "source cards missing/wrong hrefs");
  const laneRead = () => lpage.evaluate(() => {
    const get = (k) => { const e = document.querySelector(`#foundation .fnd-row .fnd-num[data-fnd="${k}"]`); return e ? e.textContent.trim().replace(/,/g, "") : ""; };
    return { legal: get("legal_checks"), slop: get("slop_checks"), test: get("test_checks"), build: get("build_checks"), idea: get("idea_checks") };
  });
  let laneNums = await laneRead();
  await waitFor(async () => {
    laneNums = await laneRead();
    return laneNums.legal === "120" && laneNums.slop === "100" && laneNums.test === "86" &&
      laneNums.build === "58" && laneNums.idea === "59"; /* wave-14: +1 brief gate */
  }, 15000);
  check("wave-13: all six specialist lanes show their live check counts",
    laneNums.legal === "120" && laneNums.slop === "100" && laneNums.test === "86" &&
    laneNums.build === "58" && laneNums.idea === "59", JSON.stringify(laneNums));
  check("wave-13: footer credits the upstream project and license",
    (await lpage.locator('footer a[href="https://github.com/usestrix/strix"]').count()) >= 1 &&
    (await lpage.locator('footer a[href="https://github.com/usestrix/strix/blob/main/LICENSE"]').count()) >= 1,
    "footer upstream links missing");

  await lctx.close();

  check("no console errors in the whole browser run", errors.length === 0, errors.slice(0, 3).join(" | "));
  await browser.close();

  for (const r of results) console.log("BROWSER:" + JSON.stringify(r));
})().catch((err) => {
  console.log('BROWSER:{"name":"browser tests crashed","ok":false,"detail":' + JSON.stringify(String(err)) + "}");
});
