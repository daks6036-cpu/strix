/* Smartoai.code landing - real counters and real sign-in. No value is made up. */

const $ = (sel) => document.querySelector(sel);

function big(n) {
  const value = Number(n) || 0;
  if (value < 1000) return String(value);
  if (value < 1_000_000) return `${(value / 1000).toFixed(value < 10_000 ? 1 : 0)}k`;
  return `${(value / 1_000_000).toFixed(1)}M`;
}

async function json(path, opts = {}) {
  const res = await fetch(path, {
    headers: { "Content-Type": "application/json" },
    ...opts,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || res.statusText);
  return data;
}

/* The six counters come from the database through /api/stats. */
async function loadStats() {
  try {
    const data = await json("/api/stats");
    $("#st-visitors").textContent = big(data.visitors);
    $("#st-visits").textContent = big(data.visits_24h);
    $("#st-signins").textContent = big(data.sign_ins);
    $("#st-active").textContent = big(data.active_now);
    $("#st-agents").textContent = big(data.agents_live);
    $("#st-findings").textContent = big(data.findings);
    $("#counter-note").textContent =
      `${data.visits} page view(s) in total, ${data.accounts} account(s), ` +
      `${data.active_24h} active in 24 h, ${data.patches} patch(es) written, ` +
      `${data.tasks_done} agent task(s) done. Read from the app database just now.`;
  } catch (error) {
    $("#counter-note").textContent = "The counters did not load. Reload the page.";
  }
}

/* A vendor button works only when its key is set on the server. */
const authReady = { google: false, apple: false };

function showNote(text, isError = false) {
  const note = $("#signin-note");
  note.textContent = text;
  note.classList.toggle("err", isError);
}

async function loadAuth() {
  try {
    const ready = await json("/api/auth/providers");
    authReady.google = Boolean(ready.google);
    authReady.apple = Boolean(ready.apple);
    $("#si-google").title = authReady.google ? "Sign in with Google" : "Google sign-in needs server keys.";
    $("#si-apple").title = authReady.apple ? "Sign in with Apple" : "Apple sign-in needs server keys.";
    if (!authReady.google && !authReady.apple) {
      const note = $("#signin-note");
      if (!note.dataset.reason) {
        showNote("Google and Apple sign-in are not set up on this server yet. Use email below, or add the sign-in keys in the server settings.");
      }
    } else {
      const note = $("#signin-note");
      if (!note.dataset.reason) showNote("Pick a sign-in method. Keys and scans stay on this machine.");
    }
  } catch (error) {
    showNote("The sign-in check did not load. Try email below, or reload the page.", true);
  }
}

function wire() {
  const openVendor = (vendor) => {
    if (!authReady[vendor]) {
      const name = vendor === "google" ? "Google" : "Apple";
      showNote(`${name} sign-in is not set up on this server yet. Add the ${name} keys in the server settings, or use email below.`, true);
      return;
    }
    window.location.href = `/api/auth/${vendor}/start`;
  };
  $("#si-google").addEventListener("click", () => openVendor("google"));
  $("#si-apple").addEventListener("click", () => openVendor("apple"));

  /* Email account form: name, email, age and password are all required. */
  let emailMode = "register";
  const setMode = (mode) => {
    emailMode = mode;
    const reg = mode === "register";
    $("#etab-register").classList.toggle("active", reg);
    $("#etab-login").classList.toggle("active", !reg);
    $("#etab-register").setAttribute("aria-selected", String(reg));
    $("#etab-login").setAttribute("aria-selected", String(!reg));
    $("#email-name-wrap").hidden = !reg;
    $("#email-age-wrap").hidden = !reg;
    $("#email-2fa-wrap").hidden = reg;
    $("#email-password").autocomplete = reg ? "new-password" : "current-password";
    $("#email-password").placeholder = reg ? "8+ characters, a letter and a number" : "Your password";
    $("#email-submit").textContent = reg ? "Create account" : "Sign in";
    const note = $("#email-note");
    note.className = "email-note";
    note.textContent = reg
      ? "Name, email, age and password are required."
      : "Email and password are required. Add a 2FA code if 2FA is on for your account.";
  };
  $("#etab-register").addEventListener("click", () => setMode("register"));
  $("#etab-login").addEventListener("click", () => setMode("login"));
  setMode("register");
  $("#email-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const note = $("#email-note");
    const name = $("#email-name").value.trim();
    const email = $("#email-email").value.trim().toLowerCase();
    const password = $("#email-password").value;
    const age = $("#email-age").value.trim();
    const twofaCode = $("#email-2fa").value.trim();
    const fail = (text) => { note.className = "email-note err"; note.textContent = text; };
    if (emailMode === "register" && !name) return fail("Type your name. It cannot be empty.");
    if (emailMode === "register" && name.length < 2) return fail("Your name must be 2 to 60 characters.");
    if (!email) return fail("Type your email. It cannot be empty.");
    if (!/^[^\s@]+@[^\s@]+\.[A-Za-z]{2,}$/.test(email)) return fail("Type a real email address, for example name@example.com.");
    if (emailMode === "register" && !age) return fail("Type your age. It cannot be empty.");
    if (emailMode === "register") {
      const years = Number(age);
      if (!Number.isInteger(years) || years < 13 || years > 120) return fail("Type your age as a whole number from 13 to 120.");
    }
    if (!password) return fail("Type your password. It cannot be empty.");
    if (emailMode === "register" && (password.length < 8 || !/[A-Za-z]/.test(password) || !/[0-9]/.test(password))) {
      return fail("Your password needs 8 or more characters, with at least one letter and one number.");
    }
    const button = $("#email-submit");
    button.disabled = true;
    note.className = "email-note";
    note.textContent = emailMode === "register" ? "Creating your account…" : "Signing in…";
    try {
      const payload = emailMode === "register"
        ? { name, email, age: Number(age), password }
        : { email, password, two_factor_code: twofaCode || undefined };
      const data = await json(emailMode === "register" ? "/api/auth/register" : "/api/auth/login", {
        method: "POST",
        body: JSON.stringify(payload),
      });
      window.location.href = data.next || "/app?signin=1";
    } catch (error) {
      button.disabled = false;
      note.className = "email-note err";
      note.textContent = error.message || "That did not work. Try again.";
      if (emailMode === "login" && /2FA/i.test(error.message || "")) {
        $("#email-2fa-wrap").hidden = false;
        $("#email-2fa").focus();
      }
    }
  });

  const params = new URLSearchParams(window.location.search);
  const reason = params.get("auth");
  if (reason) {
    const text = {
      denied: "You closed the sign-in window, so nothing changed.",
      expired: "That sign-in link expired. Try again.",
      nocode: "The vendor sent no code. Try again.",
      failed: "The sign-in did not finish. Check the server keys and callback URL, then try again.",
    }[reason];
    if (text) {
      const note = $("#signin-note");
      note.dataset.reason = "1";
      showNote(text, true);
    }
  }
}

/* Tilt the 3D hero scene toward the pointer, a little. */
function wireScene() {
  const stage = $("#hero-stage");
  const scene = $("#stage-3d");
  if (!stage || !scene) return;
  const calm = window.matchMedia("(prefers-reduced-motion: reduce)");
  stage.addEventListener("pointermove", (event) => {
    if (calm.matches) return;
    const box = stage.getBoundingClientRect();
    const x = (event.clientX - box.left) / box.width - 0.5;
    const y = (event.clientY - box.top) / box.height - 0.5;
    scene.style.setProperty("--rx", (x * 14).toFixed(2));
    scene.style.setProperty("--ry", (-y * 10).toFixed(2));
  });
  stage.addEventListener("pointerleave", () => {
    scene.style.setProperty("--rx", "0");
    scene.style.setProperty("--ry", "0");
  });
}

wire();
wireScene();
loadAuth();
loadStats();
setInterval(loadStats, 15000);
