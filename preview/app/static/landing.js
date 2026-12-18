/* Smartoai.code landing - real counters and real sign-in. No value is made up. */

const $ = (sel) => document.querySelector(sel);

function esc(text) {
  return String(text ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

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
    const avg = Number(data.rating_avg) || 0;
    const count = Number(data.rating_count) || 0;
    $("#rate-avg").textContent = count ? avg.toFixed(1) : "–";
    $("#rate-fill").style.width = `${count ? (avg / 5) * 100 : 0}%`;
    $("#rate-count").textContent = count
      ? `from ${count} real ${count === 1 ? "rating" : "ratings"} inside the app`
      : "no ratings yet. Rate the app inside.";
    $("#counter-note").textContent =
      `${data.visits} page view(s) in total, ${data.accounts} account(s), ` +
      `${data.active_24h} active in 24 h, ${data.patches} patch(es) written, ` +
      `${data.tasks_done} agent task(s) done. ` +
      (count ? `${count} people rated Smartoai.code ${avg.toFixed(1)} out of 5. ` : "No one rated Smartoai.code yet. ") +
      "Read from the app database just now.";
  } catch (error) {
    $("#counter-note").textContent = "The counters did not load. Reload the page.";
  }
}

/* A vendor button works only when its key is set on the server. */
async function loadAuth() {
  try {
    const ready = await json("/api/auth/providers");
    const google = $("#si-google");
    const apple = $("#si-apple");
    google.disabled = !ready.google;
    apple.disabled = !ready.apple;
    google.title = ready.google ? "Sign in with Google" : "Google sign-in is not set up yet.";
    apple.title = ready.apple ? "Sign in with Apple" : "Apple sign-in is not set up yet.";
    if (!ready.google && !ready.apple) {
      $("#signin-note").textContent =
        "Sign-in is not set up on this server yet. Open the app as a guest, or add the keys. " +
        "Keys and scans stay on this machine.";
    }
  } catch (error) {
    /* the guest button still works */
  }
}

function wire() {
  $("#si-google").addEventListener("click", () => {
    window.location.href = "/api/auth/google/start";
  });
  $("#si-apple").addEventListener("click", () => {
    window.location.href = "/api/auth/apple/start";
  });
  $("#si-guest").addEventListener("click", async () => {
    const button = $("#si-guest");
    button.disabled = true;
    button.textContent = "Opening…";
    try {
      await json("/api/auth/guest", { method: "POST" });
      window.location.href = "/app?signin=1";
    } catch (error) {
      button.disabled = false;
      button.textContent = "Open the app";
      $("#signin-note").textContent = `The app did not open: ${error.message}`;
    }
  });

  /* Email account form: name, email and password are all required. */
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
    $("#email-password").placeholder = reg ? "At least 8 characters, letters and numbers" : "Your password";
    $("#email-submit").textContent = reg ? "Create account" : "Sign in";
    $("#email-note").textContent = reg
      ? "Name, email, age and password are required. No field may be left empty."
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
      failed: "The sign-in did not finish. Try again.",
    }[reason];
    if (text) $("#signin-note").textContent = text;
  }
}

wire();
loadAuth();
loadStats();
setInterval(loadStats, 15000);
