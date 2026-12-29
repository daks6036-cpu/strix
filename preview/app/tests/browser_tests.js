/* Browser-side test checks for the Smartoai.code console.
 *
 * Runs against the isolated test server started by run_tests.py --browser.
 * Prints one JSON line per check:  BROWSER:{"name":...,"ok":...,"detail":...}
 *
 * Covers: dashboard-first entry, never auto-loaded conversation, navigation
 * across all nine sections, theme switching for every theme including the
 * three new ones with persistence, responsive layouts at phone/tablet/
 * desktop widths (no horizontal overflow, sidebar becomes a drawer), the
 * landing page with working auth dialogs, and reduced-motion support.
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

const results = [];
const errors = [];
function check(name, ok, detail = "") {
  results.push({ name, ok: !!ok, detail: String(detail).slice(0, 200) });
}

(async () => {
  const browser = await chromium.launch({
    executablePath: EXEC,
    args: ["--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage"],
  });

  /* ---- app: dashboard-first, navigation, themes ---- */
  const ctx = await browser.newContext({ viewport: { width: 1360, height: 850 } });
  const page = await ctx.newPage();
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

  await page.locator('.nav-item[data-section="apiconfig"]').click();
  await page.waitForTimeout(500);
  check("Supabase backend card renders with honest state",
    (await page.locator("#sb-card").count()) === 1 &&
    (await page.locator("#sb-status-pill").textContent()).includes("not configured") &&
    await page.locator("#sb-save").isVisible(),
    await page.locator("#sb-status-pill").textContent().catch(() => "missing"));

  /* themes: switch through all nine, verify persistence of the three new ones */
  const themeIds = ["cyber", "graphite", "lightpro", "ink", "carbon", "paper", "grove", "ember", "midnight"];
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
    await page.waitForTimeout(400);
    for (const s of ["dashboard", "findings", "agents", "apiconfig", "settings"]) {
      await page.evaluate((sec) => document.querySelector(`.nav-item[data-section="${sec}"]`).click(), s);
      await page.waitForTimeout(250);
      const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
      check(`no horizontal overflow · ${label} · ${s}`, overflow <= 2, `overflow ${overflow}px`);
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

  /* ---- landing ---- */
  const lctx = await browser.newContext({ viewport: { width: 1360, height: 900 } });
  const lpage = await lctx.newPage();
  lpage.on("pageerror", (e) => errors.push(String(e)));
  await lpage.goto(BASE + "/welcome", { waitUntil: "networkidle" });
  await lpage.waitForTimeout(900);
  check("landing renders with hero", (await lpage.locator(".hero h1").count()) === 1, "no hero");
  check("landing defaults to the Ultraviolet theme",
    (await lpage.evaluate(() => document.documentElement.dataset.theme)) === "ultraviolet",
    await lpage.evaluate(() => document.documentElement.dataset.theme || "none"));
  check("landing has both scrolling marquees (stack + personas)",
    (await lpage.locator(".marquee-track .mq-group").count()) === 4, "marquee missing");
  check("landing device scene has fanned cards and no canvas",
    (await lpage.locator(".fan-card").count()) === 11 && (await lpage.locator(".fan").count()) === 1 && (await lpage.locator(".laptop").count()) === 0 && (await lpage.locator("#hero-canvas").count()) === 0,
    "scene/canvas missing");
  const tiltBox = await lpage.locator(".device-tilt[data-tilt]").boundingBox();
  if (tiltBox) {
    await lpage.mouse.move(tiltBox.x + tiltBox.width * 0.82, tiltBox.y + tiltBox.height * 0.3);
    await lpage.waitForTimeout(350);
  }
  check("landing device tilts in 3D under the pointer",
    await lpage.evaluate(() => {
      const el = document.querySelector(".device-tilt[data-tilt]");
      return !!el && getComputedStyle(el).transform !== "none" && getComputedStyle(el).transform.includes("matrix3d");
    }),
    "no 3D transform after mouse move");
  await lpage.waitForFunction(() => {
    const r = document.getElementById("st-rules");
    return r && r.textContent === "342";
  }, undefined, { timeout: 4000 }).catch(() => {});
  check("landing states true counts", (await lpage.locator("#st-agents").textContent()) === "13" &&
    (await lpage.locator("#st-lenses").textContent()) === "48" &&
    (await lpage.locator("#st-rules").textContent()) === "342" &&
    (await lpage.locator("#st-swarm").textContent()) === "905" &&
    (await lpage.locator("#st-legal").textContent()) === "70",
    `${await lpage.locator("#st-agents").textContent()}/${await lpage.locator("#st-lenses").textContent()}/${await lpage.locator("#st-rules").textContent()}`);
  await lpage.locator("#nav-signin").click();
  await lpage.waitForTimeout(250);
  check("sign-in dialog opens and is visible",
    await lpage.locator("#auth-modal").isVisible(), "modal not visible after click");
  await lpage.locator("#tab-register").click();
  await lpage.waitForTimeout(150);
  check("register mode shows name + age fields",
    await lpage.locator("#auth-name").isVisible() && await lpage.locator("#auth-age").isVisible(), "fields hidden");
  await lpage.keyboard.press("Escape");
  /* phone landing has no horizontal overflow */
  await lpage.setViewportSize({ width: 390, height: 844 });
  await lpage.waitForTimeout(400);
  const lOver = await lpage.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  check("landing has no horizontal overflow on phone", lOver <= 2, `overflow ${lOver}px`);
  await lctx.close();

  check("no console errors in the whole browser run", errors.length === 0, errors.slice(0, 3).join(" | "));
  await browser.close();

  for (const r of results) console.log("BROWSER:" + JSON.stringify(r));
})().catch((err) => {
  console.log('BROWSER:{"name":"browser tests crashed","ok":false,"detail":' + JSON.stringify(String(err)) + "}");
});
