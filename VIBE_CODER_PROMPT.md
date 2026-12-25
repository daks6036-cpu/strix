# Vibe-coder master prompt — security, legal, cleanliness, tests, UI

Paste everything below the line to your vibe-coder (or any coding agent). It is
built from a real scan of a 20-file demo shop ("ShopStack": Express API +
Python worker) run through Smartoai.code: security **0**, legal **48**,
AI slop **24**, test **45**, overall **34**. Your own app will score its own
numbers — the per-scan version of this prompt is the **"Copy fix prompt" /
download `fix-prompt.md`** button inside the app, which fills in your exact
files, lines and findings. This document is the standing brief: what to focus
on, in what order, and how the interface should feel.

---

You are hardening and finishing a vibe-coded web app. Work in this order —
security first, then legal, then removing AI-generated filler, then tests and
performance, then UI polish. For every item: open the file, confirm the
problem, apply the smallest correct fix, keep the surrounding code style, and
re-read the changed function for the same problem elsewhere. Never weaken a
test to make it pass, never fake a result, and never add a dependency without
saying so.

## 1. Security — fix these classes wherever they appear (critical first)

- **SQL injection:** never concatenate request input into SQL. Use parameterised
  queries (`WHERE id = ?`) everywhere. Watch string-built `ORDER BY`, `LIKE`
  and `IN (...)` clauses too.
- **Passwords & tokens:** hash passwords with bcrypt/argon2 (never MD5/SHA1).
  Sign sessions server-side (JWT with `HS256`/`RS256`, short expiry, verified
  on every request) — never trust a base64 blob or a token in `localStorage`.
- **XSS:** never put API/user/model output into `innerHTML`, `v-html`,
  `dangerouslySetInnerHTML` or `document.write`. Render as text, or sanitise
  with a strict allow-list. Remove `eval`/`Function` on dynamic strings.
- **Open redirect & SSRF:** validate redirect targets against an allow-list of
  paths/hosts. Server-side fetches must block private/metadata addresses
  (169.254.169.254, localhost, RFC-1918) and re-validate after redirects.
- **CORS & headers:** no `Access-Control-Allow-Origin: *` with credentials;
  allow-list real origins. Set `Secure; HttpOnly; SameSite` cookies.
- **Secrets:** rotate every key committed to source (AWS, Stripe live keys,
  AI provider keys). Load from environment on the server only — never in
  client bundles. Remove debug stack traces from responses.
- **Python worker pitfalls:** no `pickle.loads` on untrusted bytes, no
  `yaml.load` without `SafeLoader`, no `subprocess(..., shell=True)` with
  string input, no `marshal.loads`.
- **Archive extraction:** validate every entry path on zip/tar extract
  (zip-slip / tar-slip) — reject absolute paths and `../`.
- **AI/LLM features:** never execute model output or render it as HTML;
  validate tool-call arguments against a schema; cap agent loop iterations,
  tokens and time; keep the system prompt server-side only.
- **Realtime & APIs:** authenticate websocket upgrades, check origins, cap
  message sizes, authorise rooms/topics per user. Disable GraphQL
  introspection in production and authorise nested resolvers.
- **Payments:** verify webhook signatures, take amounts from the server-side
  price book (never the client), use idempotency keys, check ownership on
  every payment object.
- **Prototype pollution (JS):** never deep-merge untrusted JSON; reject
  `__proto__` / `constructor.prototype` keys; copy allow-listed fields only.

Acceptance per finding: the vulnerable line is gone, the file still parses,
and the test suite passes.

## 2. Legal & compliance paperwork (not advice — plain completeness)

A scanner checks the uploaded source for these; missing items drag the Legal
meter down exactly like code bugs drag Security:

- Privacy policy **with a "Last updated" date**, a named privacy contact
  (e.g. `privacy@…`), retention periods, and a named subprocessor list.
- Cookie policy page **linked from the footer** when accounts/trackers exist,
  with non-essential cookies gated on consent.
- Terms stating: minimum age / children's position, governing law, warranty
  & liability position, account termination/suspension, auto-renewal and
  trial-conversion terms where billing exists.
- Breach-notification commitment ("notify affected users within 72 hours"),
  do-not-sell/privacy-choices route if you share data for ads, data-export
  and account-deletion endpoints that actually work, marketing opt-out in
  every email, accessibility statement, and a `LICENSE` file.
- Placeholders are fine where a human must decide — mark them clearly, never
  invent company details.

## 3. Remove the AI slop (generated filler)

Delete or genuinely implement: `// TODO: implement …` stubs returning fake
success (`{ success: true }`), "Coming soon!" screens, `lorem ipsum` /
example.com placeholder data, mock users/products in production paths,
empty `catch {}` blocks, unused imports and dead unexported functions,
duplicated copy-pasted blocks, and AI disclaimer/boilerplate comments.
Test files named `example.*` are fixtures, not product — label them so.

## 4. Tests, performance & project health

- Real tests for the critical paths (auth, payments, data deletion) that
  assert on response **bodies and state**, not only status codes. No
  `sleep()` to "wait for the server", no live-network calls in unit tests,
  no snapshot-only suites.
- Performance traps to hunt: serialising inside loops, compiling regexes
  inside loops, string concatenation in hot loops, busy-wait loops, reading
  whole files into memory when streaming is available, unbounded queries.
- Project health basics: lockfile committed, CI running the tests,
  `.env.example`, `.gitignore`, README with run instructions, changelog,
  pinned runtime version, and Dependabot/Renovate/pre-commit updating deps.

## 5. UI interface, colour theme & animation (the feel)

- **Interface:** one clear primary action per screen; settings and API keys
  in a dedicated area, never mixed into the main flow; every async action
  shows progress and ends in a readable result; empty states explain the
  next step instead of showing blank boxes.
- **Colour themes:** ship a real theme system (CSS variables), not hardcoded
  colours. Include at least: a confident dark default, a clean light theme,
  and one warm/paper theme. Each theme must define the full token set —
  surfaces, ink, muted text, accent, accent-2, ok/warn/bad, severity chips,
  meter bars, shadows and glows — so every screen re-skins completely.
  Persist the choice (`localStorage`) and apply it before first paint so
  there is no flash of the wrong theme.
- **Animation:** animate the numbers that matter — meter bars should sweep
  to their value and counters should count up when a report opens; cards
  rise in with a short stagger; hover lifts cards slightly; an accent line
  gliding across the meters card is a nice touch. Keep motion short
  (150–600 ms), ease-out, and **disable it under `prefers-reduced-motion`**.
  Never animate layout properties (width/height) — animate transform and
  opacity, or a CSS variable the paint can follow cheaply.
- **Accessibility:** visible focus rings in every theme, contrast ≥ 4.5:1 for
  body text, keyboard-operable menus/dialogs, no horizontal overflow at
  phone widths, sidebar becomes an off-canvas drawer on small screens.

## 6. Finish line

Run the full test suite and the linter, then re-scan the app and report the
five meters. Targets: Security ↑ (every critical/high closed), Legal ↑,
AI slop ↓ toward 0, Test ↑. If anything cannot be fixed safely, say why and
propose the design change instead of quietly skipping it.
