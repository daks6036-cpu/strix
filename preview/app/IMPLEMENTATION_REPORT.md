# Implementation report — Smartoai.code security platform overhaul

This report covers the full inspection-and-overhaul pass requested in the master
prompt. Everything described here was implemented and **actually executed** —
no unexecuted claim appears below. Where something could not be done, or was
deliberately changed, it is stated plainly in "Limitations and decisions".

---

## 1. What was inspected before anything was changed

- The existing application (`preview/app/`): a single-file Python server
  (~4,200 lines), a SQLite store, a local detection engine (108 rules, 30
  vulnerability lenses), a swarm engine, report/agent/cloud/connector modules,
  and a static front end.
- Verified working and kept: zip/folder upload with unpacking defences, the
  local scan engine, findings recording, the seeded operator workspace
  (`de7b49dce5e8`, 89 files, 6 findings — preserved untouched throughout).
- Real problems found during inspection (each later fixed and covered by a
  test):
  1. **No per-user isolation** — every visitor shared one workspace. Any
     browser could read, rename or delete any chat, report or setting.
  2. **Fake agent presentation** — the UI claimed "478 agents / 487
     subagents"; those numbers existed only in copy and comments.
  3. **Conversation-first entry** — the app opened inside a previously loaded
     conversation instead of a home.
  4. **AI keys stored without per-user ownership guarantees**, no honest
     provider status, and AI output accepted without validation.
  5. **Server reliability bugs**, incl. a keep-alive corruption bug found by
     the browser end-to-end run (a POST route that answered without consuming
     its request body made the *next* request on the same connection fail
     with "Bad request syntax"), a live-`FileList` upload bug, and a syntax
     highlighter that corrupted its own markup.

## 2. Critical security and user-data isolation (the stated top priority)

Implemented and proven by executed tests (section 8):

- **Identity model**: every browser gets its own private guest account
  (HttpOnly cookie); the installation's own browser is the operator; real
  email + password accounts (scrypt hashes) with optional 2FA; 30-day
  server-side sessions that are deleted on logout and rejected when expired.
- **Ownership on every record**: chats, uploads, findings, reports, agent
  runs, settings, API keys, tokens, connectors, alerts and activity all
  carry the owning account, and every route verifies ownership server-side.
  The frontend never supplies a user id. Cross-account reads, writes,
  deletes, agent starts, finding marks, report downloads, connector use and
  bearer-token scans are all refused (403/404) — tested with **two
  registered accounts and two guests** attempting each other's resources.
- **CSRF**: state-changing requests from another origin are refused.
- **Upload defences**: binaries/executables, nested archives, EICAR test
  virus blocked; active HTML/SVG kept as text only; path traversal
  neutralised; size and queue limits enforced.
- **SSRF defence**: provider base URLs are validated; link-local/metadata
  addresses (e.g. 169.254.169.254) are refused.
- **API keys**: stored server-side per account, never echoed to the browser
  (only `has_key`), never in URLs, error messages, logs, AI prompts or
  reports; removal is immediate; one account's key is never usable by
  another (a second account's AI call fails honestly instead of borrowing a
  key). A leaked key found inside an upload is revoked automatically and
  raises a security alert with file and line.

## 3. Agents — fake counts removed, real hierarchy built

- The "478 agents / 487 subagents" presentation was **removed everywhere**
  (UI, copy, comments). No agent count is shown that is not true.
- Built a ten-agent pipeline that genuinely executes over the existing
  engine: **Orchestrator, Application Reconnaissance, Static Analysis,
  Authentication Security, API Security, Dependency Analysis, Frontend
  Security, Backend Security, Verification, Report Generation.** Each agent
  has a defined responsibility, input, real tools in this codebase,
  execution conditions, error handling, execution logs, a task status and a
  completion criterion — visible per agent in the Agents section, with
  honest states (an agent that has nothing in scope reports *inactive*, not
  success).
- The public numbers are now true and verified from `/api/stats`: 10 agents,
  30 detection lenses, 108 static rules.

## 4. AI provider integration — real, tested, invention-proof

- Existing providers supported (16 in the catalogue) including local
  OpenAI-compatible servers; keys are user-supplied and per account.
- "Test connection" performs a real request to the provider's endpoint;
  invalid keys, rate limits and malformed output each produce an honest,
  specific error.
- AI report enhancement receives only the recorded findings, and any finding
  id the AI invents is **discarded** — verified against a mock provider that
  deliberately injected a fake finding (`vuln-9999`); it never appears in
  the stored report. Reports distinguish confirmed / potential / unverified
  / false-positive and always state methodology and limitations. The
  platform works fully without any key — the rule/lens/agent engines need
  none.

## 5. The interface — rebuilt, dashboard-first

- The app now opens on a **dashboard**, never a pre-loaded conversation.
  Sections: Dashboard, New Security Scan, Projects, Findings, AI Security
  Assistant, Agents, Scan History, API Configuration, Settings. The
  dashboard shows welcome + security score, platform statistics (animated
  from real values), severity and verification overviews, recent
  assessments, recent activity, agent activity, available tools and account
  status — all from the signed-in account's own records.
- Conversation containers redesigned: clear user/assistant hierarchy,
  syntax-highlighted evidence with copy buttons, expandable finding cards
  with verification states, tool-execution indicators, timestamps, and real
  loading, empty and error states.
- Premium landing page: strong hero typography over an animated grid
  backdrop, an animated terminal demo of a real assessment, true-count
  strip (10 / 30 / 108 / 0 keys required), how-it-works, the real ten-agent
  roster, platform and platform-security sections, an interactive live
  product preview (desktop / tablet / phone), the Apache-2.0 Strix
  foundation section, a complete footer, and working sign-in / create-
  account dialogs wired to the real auth API. Responsive and overflow-free
  at 390 px, 820 px and 1440 px (measured, not eyeballed).
- Privacy and terms pages rewritten to describe the real system accurately
  (the old versions contained false claims, e.g. "There is no guest
  account").
- Useful functionality preserved: stop a running scan, upload more source
  into an open assessment, run the deep combined swarm pass (start/stop),
  per-assessment auto re-scan toggle, false-positive marking, fix-prompt
  download, report export (modal + Markdown), star rating, API tokens, MCP
  connections, 2FA, key-leak alerts, account deletion, the seeded workspace.

## 6. Design system, themes, animation

- Token-based design system (spacing, type scale, radii, shadows, motion)
  shared by every component. Three new themes as required — **Midnight
  Cyber** (default: deep charcoal, electric cyan, subtle violet),
  **Graphite** (charcoal + violet), **Light Professional** — plus the six
  existing palettes retained (Ink, Carbon, Paper, Grove, Ember, Midnight).
  All nine are selectable from the app and remembered per device.
- Lightweight animation: entrance staggers, animated statistics and charts,
  scan/agent progress, skeleton and spinner states, toasts, modal and view
  transitions, subtle background movement — all disabled under
  `prefers-reduced-motion` (verified by computed style, not by claim).

## 7. Reliability fixes found by real testing

- POST routes now always consume their request bodies; previously a route
  that answered early corrupted the keep-alive connection and the following
  upload failed with 400 "Bad request syntax" (found by the browser E2E).
- Live `FileList` was emptied before the async upload read it — now
  snapshotted synchronously.
- Syntax highlighter rewrote as a single-pass tokenizer (it previously
  matched its own inserted markup).
- Chat-summary cache now notices agent-pipeline writes (a bump marker), so
  counts never go stale after background runs.
- Dependency agent counts manifest audits as real work instead of reporting
  itself inactive when a manifest exists.

## 8. Testing — everything listed was executed, not asserted

`python3 preview/app/tests/run_tests.py --browser` starts its **own isolated
server** (temporary data directory, spare port — live data and the seed are
never touched) and executes **167 checks. Result of the final run: 167
executed, 167 passed, 0 failed** (run twice consecutively, stable).
Coverage, per the mandate:

- Registration (incl. weak/duplicate refusals), login (incl. wrong-password
  generic error, fresh session tokens), logout, **session expiration** (a
  real session row was backdated 31 days and then rejected).
- Dashboard data and navigation; app entry lands on the dashboard and no
  conversation is auto-loaded.
- New assessments: chat creation with titles, zip upload, **auto-scan to
  completion with real findings**, blocked executable/EICAR uploads.
- Agent execution: ten agents run, per-agent history and database rows
  (`agent_runs`) verified directly in SQLite.
- Report generation: executive summary, scope, methodology, severity,
  evidence, remediation, verification results, limitations; Markdown
  download; false-positive marking round-trip.
- API-key configuration: save without echo, connection test against a real
  endpoint, invalid-key 401 and rate-limit 429 surfaced honestly, removal,
  no key material in bootstrap/security/report responses.
- AI report generation against a local OpenAI-compatible mock, including
  **rejection of an injected invented finding**.
- Database operations: per-user settings, password rules, change-password
  with current-password check, rate-limiter trip, per-user activity,
  account-deletion cascade, session create/drop.
- **User isolation**: two registered accounts and two guests; cross-account
  read/report/download/plan/fix-prompt/agents/activity/message/rename/
  delete/agent-run/finding-mark all refused; bootstraps, dashboards, token
  lists and connector lists never leak; one account's AI key is never used
  by another account.
- API authorization: bearer tokens — missing → 401, wrong owner → 404, own
  chat works, revoked → 401.
- Error handling: malformed JSON, unknown ids/routes/providers, oversized
  bodies, cross-origin POST refused (403), metadata-service URL refused.
- Browser (headless Chromium): nine-section navigation, all nine themes
  apply, the three new themes persist across reloads, **zero horizontal
  overflow at phone/tablet/desktop on every section and page**, off-canvas
  drawer on phones, reduced-motion honoured, landing auth dialogs open and
  switch modes, **zero console errors across the entire browser run**.

Additionally, a separate browser E2E against the live instance verified the
full human flow: landing → app → upload → scan → findings expansion → agent
pipeline → report modal → theme switch + persistence → password set → API
configuration → assistant message — 13/13 steps, no console errors.

## 9. Limitations and decisions (honest list)

- Static analysis cannot see runtime behaviour; reports say so in their
  limitations section and findings carry verification states rather than
  guarantees.
- The "ten agents" is a deliberately small, real hierarchy over one engine —
  not hundreds of independent AI workers. Larger counts would have been the
  fake presentation the master prompt forbids.
- Ratings and counters are stored per installation (no external service).
- OAuth sign-in providers are configured via the environment; without
  credentials configured, email + password and guest modes are the working
  paths, and the UI does not present unconfigured buttons as working.
- The AI-enhanced narrative requires a configured provider; without one the
  platform says so and still produces the full deterministic report.

## 10. How to run it

```bash
python3 preview/app/server.py --port 3000 --host 0.0.0.0
# app:     http://localhost:3000/app
# landing: http://localhost:3000/welcome
# tests:   python3 preview/app/tests/run_tests.py --browser
```

The seeded operator workspace (`de7b49dce5e8`) and the operator account
(`98e6eb4d90f04e61`) were preserved throughout; all test data created during
this work was removed afterwards.

---

## Addendum — Supabase backend, seeded workspace removed (later request)

**Supabase backend added as a real, per-account backend.** A connected
Supabase project (ref `pbiuenuubolgizqbnkpn`, eu-west-1, PostgreSQL 17) was
provisioned through the connector: four tables —
`smartoai_assessments`, `smartoai_findings`, `smartoai_reports`,
`smartoai_activity` — created by an executed migration, with **row level
security enabled, no policies, and anon/authenticated grants revoked**, so
only the project's secret (service role) key can read or write them. The app
gained a `supabase_backend` module and four routes
(`GET/POST /api/backend/supabase`, `/test`, `/sync`) plus a "Supabase
backend" card in API configuration: per-account project URL + secret key
(stored server-side, never echoed, scrubbed from every error), connection
test against the real PostgREST endpoint with per-table results, full or
automatic background sync (30 s debounce) of the account's own workspace,
an honest missing-tables report that offers the schema SQL, SSRF-safe URL
validation, disconnect that removes the URL and key, and a Supabase entry
in the connector catalogue. The operator account was pre-configured with the
real project URL and the project's retrievable service-role key. Note: this
preview sandbox has no outbound route to supabase.co (verified: DNS
resolves, the TLS connection is cut by the environment's egress allowlist),
so from inside the preview the connection test reports "could not be
reached from this server" — honestly and with the reason shown; anywhere
with normal internet access the same configuration connects directly.

**Seeded workspace removed by request** (reversing the earlier
keep-forever instruction): chat `de7b49dce5e8`, its 89 files, findings,
reports and related rows were deleted from the live data, the shipped
`seed/` payload was removed from the repository, and the seeding mechanism
was retired so a fresh install starts empty. The operator account remains
and now shows honest zero-state dashboards.

**Testing**: the suite grew to **185 executed checks — 185 passed, 0
failed** — including a real PostgREST-compatible endpoint that proves the
backend contract end to end: save without echo, connection test, sync
payloads where every row carries the owning account's id, a second account
that can neither see nor touch the first account's backend or remote rows,
auto-sync after a chat change, missing-table honesty with the schema SQL
offered, metadata-address refusal, and disconnect. The browser checks
additionally verify the new card renders with an honest state, still with
zero console errors.


---

# Addendum 2 — agents working together, deeper cyber rules, legal review (2026-12-24)

## Verified together, with defects found and fixed

The eleven-agent pipeline and the swarm deep pass (478 roster specialists,
each task worked with a named subagent) were exercised live on the same
chats and then encoded as integration tests. The engines themselves worked;
the *coordination* had five real defects, all fixed:

1. **Autopilot duplicated passes.** Upload arms 24/7 autopilot (due
   immediately) and starts the scan; the loop then launched a redundant swarm
   pass seconds after a manual one, overwriting its run record (requested
   size 4, recorded 16). The loop now defers while a scan is running and for
   one schedule interval after any just-finished pass.
2. **Swarm re-registration orphaned findings.** Each pass deleted and
   re-inserted the 478 swarm_agents rows, so findings from earlier passes
   pointed at agent ids that no longer existed. Registration now upserts by
   roster position and preserves ids.
3. **Dashboard double-counted across stores.** Chat findings were keyed by
   (title, "file:line") and swarm findings by (title, file), so the dedupe
   never matched. Both sides now key by (file, line); swarm agent ids also
   resolve to roster role names instead of raw numbers.
4. **DELETEs locked out by page traffic.** `do_DELETE` shared the
   `http:all:{ip}` rate bucket with GET (1800/min); after 120 total requests
   in a minute every deletion was refused. Deletes now have their own bucket.
5. **Supabase disconnect could resurrect itself.** Sync/test bookkeeping did
   read-modify-write on settings; a sync finishing after the user disconnected
   wrote the cleared URL+key back. Write-backs now verify the stored config
   is still the one the operation started with, and skip otherwise.

The structured report now merges swarm findings instead of ignoring them:
same-line duplicates of pipeline findings are counted once (with the numbers
stated in methodology and the executive summary), and any swarm-only finding
enters the report naming its specialist and subagent. The dashboard score
still measures security findings only; legal findings are counted separately
(`legal_open`).

## Cybersecurity detection: 108 → 136 rules

28 rules added, each verified firing on purpose-built fixtures: shipped
`.env`/private-key/git-credentials/cloud-key/SQL-dump files (new filename
rules — the scanner now also surfaces files whose *name* is the violation,
even with non-text extensions), secrets in browser-exposed env vars,
Supabase service-role in client code, tokens in localStorage/sessionStorage/
AsyncStorage, insecure cookies (Flask + Express), hard-coded express-session
secret, world-open Firebase rules, root static serving, FastAPI docs left
public, X-Forwarded-For trust, client-supplied prices, AI output executed as
code, `shell: true`, reflecting CORS, cleartext HTTP calls, WebView wildcard
origins and JS bridges, public-read S3 ACLs, card-number/CVV columns, secrets
in logs, and tracebacks built where they can reach callers. Firebase `.rules`
files are now in scope for scanning at all.

## Legal & compliance review (new 11th agent)

Criteria were derived from a pre-launch audit checklist supplied with the
request. The document itself is **not** shipped, named, or served anywhere in
the app (an automated test greps the whole app tree for it and asserts no PDF
exists); the checks are implemented in this codebase's own generic wording.

`legal_review.py` runs 16 deterministic checks over the uploaded source —
linked privacy policy and terms, consent before tracking, account deletion,
data export, age handling, marketing opt-out, billing clarity at checkout,
refund/tax-invoicing review, contact route, card/ID-document storage,
personal data in logs, retention writing, a security contact, session-replay
masking, and personal-data sharing with AI providers. Each check reports
pass / issue / not-applicable / needs-review with file evidence; issues become
findings attributed to the Legal & Compliance agent (marked "potential" for
human confirmation, since absence-based checks are not line re-matches), and
the report carries a dedicated legal section labelled "not legal advice".

## Honest counts

Every count is computed live: `/api/stats` reports 11 agents, 30 lenses,
136 rules. Static copy was corrected to match, the landing roster shows the
real 11 agents, and the landing's decorative terminal is now labelled
"example run" so it cannot be mistaken for a live one.

## Tests

185 → **213 executed, 213 passed, 0 failed** (three consecutive full runs,
browser tests included, no console errors). New checks cover: pipeline +
legal agent completion, the new rules firing through the pipeline, legal
findings' source/attribution/verification state, swarm completion with the
full roster, autopilot deferral, agent-id preservation across passes, report
legal section + swarm merge (including merging a swarm finding once its
pipeline twin is marked false positive), dashboard legal separation, direct
engine checks, and the no-exposed-document assertion.


---

# Addendum 3 — four computed quality meters + AI-slop detection (2026-12-25)

## The four meters (all computed per upload, nothing seeded)

Every scan now produces four meters from its own evidence (``meters.py`` —
pure functions over findings, reused by the report, the dashboard and the
tests):

- **Security** (0–100, higher is better): 100 minus weighted *open* security
  findings (critical 12, high 7, medium 3, low 1). Legal and AI-slop findings
  never touch this number. A scanned codebase with no security findings
  scores 100; nothing scanned measures ``None`` and is shown as such.
- **Legal** (0–100, higher is better): pass share of the applicable legal
  checks from the Legal & Compliance agent ("needs review" counts half).
  All-not-applicable measures ``None``.
- **AI slop** (0–100, higher is *worse*): from the new slop review (below).
- **Overall** (0–100, higher is better): security 50% + legal 30% +
  cleanliness (100 − slop) 20%; unmeasured meters drop out and the weights
  renormalise, so the blend is only as complete as the evidence.

Per-app meters land in the structured report (executive summary, methodology,
markdown summary, and a "Quality meters for this app" block in the report
modal) and are stored on the chat when the pipeline's report agent runs. The
dashboard shows the security dial/meter from finding weights and averages
legal/AI-slop across the account's pipeline-scanned apps; its overall is the
same blend of those three. The report's security meter and the dashboard's
agree by construction (both count open, non-legal, non-slop findings).

## AI-slop detection (new knowledge, two engines)

- ``slop_review.py`` — per-file analysis the line-regex engines cannot do:
  unused imports, comment-narration density, emoji in code, leftover debug
  logging, copy-pasted long lines, plus weighted text signals (lorem ipsum,
  assistant self-references, "rest of the code…" unwritten implementations,
  placeholder credentials, example identities, mock data, placeholder image
  services, empty catch blocks, TODO/FIXME markers). Score =
  ``round(100·points / (points + 0.35·lines + 25))`` — a large clean codebase
  tends to zero; a small placeholder-riddled one scores high. Signals become
  findings attributed to Static Analysis (category ``ai-slop``, source
  ``ai-slop``) with real line evidence the verification agent re-matches.
- New ``ai-slop`` lens category (31st lens, 8 checks) so plain scans and the
  swarm's specialist/subagent passes hunt the same tells; the lens reviewer
  no longer skips comment lines for this one category, since its markers
  live in comments. Static Analysis owns the category in the pipeline, and a
  keyword route lets swarm roster agents pick it up.

## New security rules (136 → 140)

Anti-patterns typical of unreviewed generated code: password compared against
a stored value in plain text, admin/role decisions trusted from browser
storage, redirect targets taken from URL parameters, and postMessage sent to
``*``. All counts are computed live (``/api/stats``: 11 agents · 31 lenses ·
140 rules) and every static claim was updated to match; the landing now
describes the four meters.

## Tests

213 → **238 executed, 238 passed, 0 failed** (three consecutive full runs
with browser tests, no console errors). New coverage: meter arithmetic and
renormalisation, clean-vs-sloppy slop scores with evidence, an end-to-end
sloppy app (legal 29 · slop 67 · overall 55 live) whose security meter is
recomputed independently from its findings, a clean app scoring low-slop /
high-legal / high-overall on the same flow, per-app distinctness (nothing
seeded), stored meters, markdown meters, and dashboard-meter consistency.

## Addendum 4: the Test meter, deeper checks, meter guide, animation & speed

### Fifth meter — Test (test_review.py, new)
The Verification agent is now **Verification & Testing**: before re-matching
findings it runs a deterministic test & performance review over the upload
(`test_review.review`) and records its signals as findings (category
`test-performance`, source `test-review` — excluded from the security meter
exactly like legal and AI-slop findings). Three evidence-based subscores
blend into the Test meter (higher = better tested and healthier):

- **tests (45%)** — test files vs code files, case density, assertion ratio,
  with penalties for skipped/xfail and always-true trivial assertions.
  Absent tests score 0 and say so. Tiny trees (≤2 code files and <80 lines)
  drop this subscore instead of inventing a penalty.
- **performance (35%)** — capped deductions per pattern: DB/network calls
  inside loops (N+1), unbounded `SELECT *`/fetch-all, blocking sync calls
  (`readFileSync`, `time.sleep`), fixed-interval polling, nested loops,
  catastrophic regexes, whole-log reads.
- **health (20%)** — lockfile, CI config, README, `.env.example`, `.gitignore`.

Uploaded code is analysed statically and never executed; the report says so.

### More rules and checks everywhere
- **4 source-to-sink flow rules** (144 static rules total): request data
  reaching a DB query (`sqli-flow`), a command runner (`command-flow`),
  `innerHTML` (`xss-flow`) or a file read (`file-read-flow`) — the exploit
  shapes single-line rules miss. Both argument orders are matched; a
  parameterised query stays clean.
- **Legal +2 checks (18 total):** cookie-policy-linked (tracker/accounts
  present but no cookie page or consent banner) and license-file.
- **AI slop +3 signals:** `debugger;` leftovers, `alert()` calls, and blocks
  of commented-out code; the same two leftovers joined the `ai-slop` lens
  checks (still 31 categories).

### Overall rebalance + visible directions
Overall now blends security 40% · legal 20% · test 20% · cleanliness 20%
(renormalised over measured meters) in `meters.py`, the report, the
dashboard and every explainer. The dashboard meters card, the report modal
and the generated report text now state the directions in plain language:
higher is better for Security, Legal, Test and Overall; AI slop is the
exception — lower is cleaner (0 = no slop signals). UI counts updated to
144 rules everywhere (landing stat defaults, app fallbacks, browser test).

### Animation
Dashboard meter bars animate 0 → value with counting numbers (700ms,
ease-out cubic), the security dial sweeps via a registered `@property --p`
transition, and cards keep their staggered rise. Everything still collapses
under `prefers-reduced-motion` (CSS media query plus a JS guard in the
count-up).

### Performance work
- `local_engine.read_text` gained a stat-keyed cache ((path, mtime_ns, size),
  capped at 6000 entries): rules, lenses, legal, slop and test reviews all
  read the same tree repeatedly, so repeat reads within a scan are now free,
  while a file the fixer rewrites changes mtime and is re-read exactly.
- `test_review` now walks the tree once, collecting source files and
  health-check file names together, instead of two separate `rglob` passes.

### Evidence (executed this run)
- Full suite: **243 executed, 243 passed** (browser tests included, zero
  console errors). New checks cover the Test meter on a well-tested vs an
  untested/slow fixture, all four flow rules firing, the two new legal
  verdicts, and the debugger/alert slop signals.
- Live run (real uploads through the running server, then cleaned up):
  a well-tested shop backend scored security 100 · legal 81 · AI slop 0 ·
  **test 91** (tests 79 / performance 100 / health 100, 5 cases) ·
  overall 94; a sloppy untested game app with flowing request-data vulns
  scored security 0 · legal 62 · AI slop 38 · **test 20** (tests 0 /
  performance 58 / health 0) · overall 29. Dashboard averages matched the
  hand-computed means. Screenshots: `.shots/live5-dashboard.png`,
  `.shots/live5-report.png` — meter bars visible at their animated widths,
  no console errors.

---

## Addendum 5 — Scale-up: 179 rules, 36 lenses, 591-agent swarm, offline local model, key-free downloads (2026-12-25)

### Coverage expansion (each addition fixture-proven to fire, clean fixtures stay silent)
- **Cybersecurity rules 144 → 179** (`local_engine.RULES`): DOM sinks,
  prototype pollution, cloud-metadata endpoints, `ws://`, GraphQL
  introspection, tokens in query strings, SQL f-string/printf/format +
  ORDER-BY input, XXE, unsafe `yaml.load`, `marshal.loads`, zip/tar slip,
  debug routes, Swagger exposure, stack traces in responses,
  X-Forwarded-Host trust, `postMessage` sinks, server-side open redirects,
  `SameSite=None`, timing-unsafe compares, auth-bypass flags, account
  enumeration, weak password policy, missing auth rate-limit, insecure gRPC,
  method override, CORS null-origin, DOM clobbering.
- **Legal checks 18 → 32** (`legal_review`): privacy last-updated date,
  named subprocessors, named privacy contact, DPA availability,
  do-not-sell route, children's privacy, accessibility statement,
  auto-renewal and trial disclosure, warranty/liability clause,
  governing law, UGC licence terms, termination terms, breach-notification
  commitment.
- **AI-slop signals +10** (`slop_review`): hardcoded-success stubs,
  example-endpoint URLs in product code, coming-soon pages, simulated-async
  placeholders, AI-disclaimer phrases, dead functions (export-aware,
  framework-handler-aware), duplicate function names, stub floods,
  generic-name floods, comment-only files. Clean fixture still scores 0.
- **Test review deepened** (`test_review`): loop-serialise, loop-regex-compile
  and loop-concat performance detectors, busy-wait detection, whole-file
  JS reads; sleep/network/snapshot-heavy/status-only-assertion test-quality
  signals; 100-point health rubric (lockfile, CI, README, `.env.example`,
  `.gitignore`, update automation, changelog, pinned runtime).
- **Vulnerability lenses 31 → 36 categories** (`vuln_lenses`): new `llm-ai`,
  `prototype-pollution`, `mobile`, `desktop-apps` and `game-engines`
  categories with line-pattern checks, plus lens-keyword mappings so the
  matching specialists are routed real work. All five new categories were
  fixture-fired (OpenAI/Anthropic keys, model-output exec, deep-merge
  pollution, Android WebView bridges, Electron `nodeIntegration`,
  Unity `Assembly.LoadFromFile`, Godot `OS.execute`, cheat flags).

### Offline local source model (`local_model.py`, NEW)
A statistical layer that needs no API key, no network and no weights:
taint spread (request source → assignment/destructure → dangerous sink
within 15 lines), high-entropy string literals (Shannon entropy over
character classes, UUID/hex/URL excluded), and duplicated 5-line normalised
blocks across files. Wired into the Static Analysis agent (findings are
recorded with `_source: local-model`; security-dimension signals count on
the Security meter, slop-dimension ones under AI slop) and exposed in the
report JSON (`local_model` section) and `/api/stats` (`local_model: true`).
Validated on fixtures: taint + entropy + duplication fire on seeded code
and stay silent on clean code.

### Swarm scale-up: 478 → 591 agents, 487 → 584 subagents
Two specialist waves added as real roster entries with keyword-rich lenses
(Android, iOS, Electron/Tauri, Unity, Unreal/Godot, WebSockets, GraphQL,
payments/fintech, cloud/IaC, supply-chain/CI, AI/LLM apps, frontend
frameworks, native/memory safety — 97 techniques × agent + matched
subagent), plus a 16-agent top-up for the thinnest categories (ai-slop,
nosql, template-injection, csrf, jwt). Every agent classifies into ≥1 lens
category and the planner rotates tasks per category, so specialists
genuinely share keyless deep-analysis work. Verified live: 591 agents
registered, 198 tasks done, 0 errors, 28 findings on the big fixture.

### Worker-launch path bug found and fixed (live test)
The big-project live run exposed a real defect: swarm workers are launched
with `cwd=ROOT` (repo root) while a *relative* `SMARTOAI_DATA_DIR=data`
resolved against that cwd, so the worker opened a fresh empty DB
(`no such table: swarm_runs`) and never found the source tree; autopilot
reported "worker stopped at once". Fixed in `_launch_swarm` by pinning an
absolute data dir and absolute `--source` path in the worker env/argv, and
in `swarm_engine.main()` by calling `store.init()` before any early-exit
state write. The stray wrong-cwd `data/` directory was removed.

### Key-free downloads, completed
With **no AI provider configured** on the account, all of these return
HTTP 200: `/api/swarm/report.md`, `/api/swarm/fix-prompt` (now a full
five-meter work order — meters, legal issues, AI-slop cleanup, test &
performance items, then security findings ordered critical-first, built
only from the real report), `/api/swarm/sarif` (28 results on the big
fixture), `/api/swarm/patches.diff`. `/api/chats/<id>/{report.md,FIXES.md,
fixes.diff}` remain run-artifact downloads and honestly 404 when no
connector run exists.

### UI: two new themes + motion
Solar (warm paper, burnt-orange primary, deep-teal secondary) and
Ultraviolet (violet-black, lavender primary) bring the theme count to 11,
each with the full token set. Cards lift 2px on hover via the independent
`translate` property (composes with the rise-in animation), and the quality
meters card gained an accent line that glides across on a 5s loop.
`VIBE_CODER_PROMPT.md` (repo root) is the user-facing master prompt:
security/legal/slop/test focus lists plus UI, colour-theme and animation
guidance for handing to a vibe-coder.

### Evidence (executed this run)
- Full suite: **243 executed, 243 passed, 0 failed** (browser tests
  included, zero console errors). Two fixtures were enriched — not
  assertions weakened — after verifying each new deduction was legitimate:
  the clean-app legal fixture now carries a dated privacy policy, named
  subprocessors/contact, children's & breach text, governing-law/warranty/
  termination clauses, cookie & accessibility pages and a LICENSE; the
  well-tested fixture gained Dependabot config, a changelog and `.nvmrc`,
  taking health 75 → 100 under the richer rubric.
- Live big-project run: a 20-file mixed Node/Python shopstack through the
  real pipeline scored security 0 · legal 48 · AI slop 24 · test 45 ·
  overall 34 (76 findings incl. 3 local-model, 8 ai-slop, 5 legal,
  10 test-performance; 6 critical / 24 high). The keyless swarm then
  completed 198 tasks with 0 errors, and all four swarm downloads returned
  200 with no AI key configured. Live data cleaned afterwards.
  Screenshots: `.shots/big-dashboard.png`, `.shots/big-report.png`,
  `.shots/big-solar.png`, `.shots/big-ultraviolet.png`.

---

## Addendum 6 — Wave 3: 254 rules, 46 legal checks, 39 lenses, 710-agent swarm, 3D interface (2026-12-25)

### Rules 179 → 254 (75 new, every one fixture-fired, clean code silent)
Domain waves aimed at what vibe-coded apps actually ship:
- **Transport/TLS:** Go `InsecureSkipVerify`, .NET dangerous cert validator,
  Java all-trusting `X509TrustManager` and always-true hostname verifiers,
  Python unverified SSL contexts, JDBC `useSSL=false`,
  `TrustServerCertificate=true`, MySQL `SslMode=None/Disabled`, MongoDB
  credential-less local URIs.
- **Websites:** Vue `v-html`, Svelte `{@html}`, Ember `htmlSafe()`,
  `window.open`/`location.replace` with variable URLs, JS-set session
  cookies, `http://` subresources in HTML, SQLAlchemy `text()` concat,
  Knex `raw()` interpolation, Sequelize `literal()`, Prisma
  `$queryRawUnsafe`, Django cursor `.format()` executes, FastAPI/Flask
  wildcard CORS, regex-reflected origins, gRPC reflection, tokens in
  websocket URLs and API keys in query strings, legacy CSS `expression()`.
- **Mobile apps:** Android `debuggable` / `allowBackup` /
  WebView SSL-error `proceed()`, iOS `NSAllowsArbitraryLoads`, Flutter
  `badCertificateCallback => true` — plus `.sol/.dart/.gd/.plist/.kts/.luau/
  .m/.mm/.groovy` added to the scanner's text extensions so those codebases
  are scanned at all.
- **Games:** Unity always-true `CertificateHandler`, economy values in
  `PlayerPrefs`, `Application.OpenURL` on variables, cleartext
  UnityWebRequests; Godot variable-path `load()` and cleartext downloads;
  Unreal console commands built from strings; Roblox `loadstring()`.
- **Smart contracts:** `tx.origin` auth, variable-target `delegatecall`,
  `selfdestruct`, block-value randomness, unlimited `approve`,
  `unchecked{}` blocks.
- **Browser extensions:** `<all_urls>` host permissions, content scripts on
  every page, `webRequestBlocking`, `externally_connectable`,
  `nativeMessaging`, CSP `unsafe-eval`.
- **CMS:** WordPress `wp_ajax_nopriv_` / `admin_post_nopriv_` handlers,
  `eval(base64_decode(...))`, `create_function`, `preg_replace` /e,
  `$_REQUEST` into include/eval/unserialize, `WP_DEBUG_DISPLAY`,
  Laravel `dd()`/`dump()`, PHP `display_errors`.
- **Serialisation & ML:** Ruby `Marshal.load`, `jsonpickle.decode`,
  `torch.load`, `joblib`/`cloudpickle` loads, `np.load(allow_pickle=True)`,
  `pandas.read_pickle`.
- **Infra/CI:** unpinned Docker base images, `wget | sudo bash`,
  `pull_request_target` workflows, `persist-credentials: true`, mounted
  `docker.sock`, Kubernetes `hostPath`, SQL `DISABLE ROW LEVEL SECURITY` /
  `USING(true)` policies and `GRANT ALL ... TO PUBLIC`, Cordova wildcard
  access origins, Rust `Command::new("sh")`, C# interpolated
  `Process.Start`, Go `text/template` imports, low-cost bcrypt factors.
Verified live on a 14-file game/contract/extension/CMS/mobile fixture:
**91 findings** through the real pipeline (the only apparent misses were
probe wording; one unserialize line correctly deduped into the existing
deserialiser finding).

### Legal 32 → 46 checks
Retention periods, data-rights/export routes, terms change-notice,
international-transfer safeguards (SCCs/adequacy), published legal-notice
address, complaint/grievance route, accessibility conformance level,
AI-involvement disclosure, cookie reject option, refund policy,
subscription cancellation route, price tax transparency, third-party embed
declaration, and terms-acceptance wording at signup. The enriched
clean-app fixture scores legal **100**; the bad fixture now lands at
1 pass / 7 issues / 25 needs-review.

### Lenses 36 → 39 categories
`smart-contracts`, `browser-extensions`, `cms-apps` with real checks and
lens-keyword routing (plus OAuth/SAML → auth-session and IoT/firmware →
secrets/supply-chain mappings).

### Swarm 591 → 710 agents, 584 → 703 subagents
Wave-3 specialists: OAuth/OIDC/SAML, databases in depth, message queues,
smart contracts/Web3, browser extensions, CMS platforms, IoT/firmware,
email infrastructure, DNS takeover, GitHub Actions deep dive, secrets
management, file parsers, editor extensions, privacy/logging and
realtime/upload hardening — each technique a real lens entry classified
into a category that receives real keyless tasks. Verified live two ways:
manual start and autopilot registration of all 710 agents with tasks
completing (103 tasks, 51 findings on the wave-3 fixture; data cleaned
afterwards). `/api/stats` asserts are now dynamic (compared against the
engines' own lengths in-process).

### 3D visual layer — landing page and app interface
- **Landing hero:** a rotating CSS-3D wireframe cube with two spinning
  dashed orbit rings, three glass chips floating at different `translateZ`
  depths over the terminal card, a perspective grid floor scrolling toward
  the viewer, and a canvas particle sphere (150 fibonacci-distributed
  points rotated in true 3D, depth-shaded, theme-colour aware via
  `--accent-rgb`, pausing off-screen/hidden). The terminal card, stat
  tiles, how-cards, agent chips and feature cards tilt in 3D under the
  pointer with a cursor-tracked glare; the hero scene parallaxes on scroll.
- **App:** dashboard meters card, the four stat cards and the security dial
  tilt with glare (dial number sits at `translateZ(16px)` inside a
  preserve-3d ring); view switches play a `rotateX` section entrance;
  modals open with a perspective tilt; buttons press physically
  (translate + shadow collapse). Entrance `rise` animations gained a 3D
  rotateX and now fill `backwards` so tilt can own the transform after
  entrance. Everything collapses under `prefers-reduced-motion` (CSS kill
  switch + JS guards + canvas draws one static frame) and tilt only binds
  for fine pointers. Landing theme dots gained Solar + Ultraviolet (the
  landing list had lagged the app's).
- Two new real browser checks prove it: hero scene/canvas present, and the
  terminal receives a `matrix3d` transform under a real mouse move.

### Evidence (executed this run)
- Full suite: **245 executed, 245 passed, 0 failed** (browser tests
  included, zero console errors; stats assertions dynamic).
- Live wave-3 run: 14-file domain fixture → 91 findings, meters
  security 0 · legal 39 · AI slop 10 · test 27 · overall 31; autopilot
  swarm registered all 710 agents and completed 103 tasks keyless.
  `/api/stats` reports the true 254 rules / 39 lenses / 710 / 703 counts.
  Screenshots: `.shots/wave3-landing.png` (cube, rings, floating chips,
  tilted terminal mid-hover), `.shots/wave3-dashboard.png` (meters card
  tilted with glare). Live data cleaned afterwards.

---

## Addendum 7 — Landing rebuild: Ultraviolet default, aurora colour, rebuilt 3D hero stage (2026-12-25)

The previous landing read flat: default Midnight Cyber (cyan on near-black),
the wireframe cube hidden behind the terminal card, floating chips clipping
at the section edges or covering terminal text, nav wrapping to two lines,
theme dots wrapping, and the headline breaking mid-phrase at the larger
type size. Rebuilt as follows:

### Colour theme
- **Default theme is now Ultraviolet** (deep indigo-violet paper, violet
  accent, cyan edge) for new visitors — changed consistently in
  `theme-boot.js`, `landing.js` and `app.js` so landing and app agree; a
  saved preference still wins. Meta theme-color and favicon recoloured to
  match.
- **Aurora colour fields** behind everything: two theme-tinted radial
  gradients on the body plus three stronger blurred orbs (added a third),
  so even Midnight Cyber renders rich violet/cyan depths instead of flat
  black. All colours derive from `--accent`/`--accent-2`, verified readable
  in all 11 themes (accent-2 values audited).
- **Gradient primary buttons** (accent → accent-2) with a shine sweep on
  hover and a physical press; the headline's gradient word now animates its
  position; stat numbers and the stat-strip border use accent gradients;
  eyebrows became pills; card hovers gained an accent glow shadow.

### 3D hero stage, rebuilt
The scene moved from behind the terminal into its own stage inside the
right column: a larger (190px) wireframe cube with gradient faces and a
soft halo floats *above* the terminal like a hologram, flanked by two
smaller independently-spinning mini-cubes, with the dashed orbit rings
around the main cube. The three glass chips were repositioned into
decorative space around the stage (top-left, mid-right, top-right) after
two rounds of screenshots showed them covering terminal text. The hero
parallax, canvas particle sphere, grid floor and pointer-tilt cards are
unchanged and still verified by the browser tests.

### More motion
- **Typewriter terminal**: lines reveal one-by-one (130ms stagger) on load.
- **Animated counters**: the stat strip counts 0 → 11 / 39 / 254 when it
  scrolls into view (server values still authoritative; the fetch guard
  prevents mid-count overwrites). The browser test now polls for the final
  value instead of racing the animation.
- **Stack marquee**: a masked, pause-on-hover infinite strip ("Python ✦
  TypeScript ✦ Go ✦ Rust ✦ Unity ✦ Solidity …") under the stats.
- **Scroll reveal**: below-fold `rise` elements are armed paused at load
  and play their entrance when they enter the viewport (with a 4s safety
  release); previously they animated unseen during page load.
- Nav links are now nowrap pills (no more two-line "How it works"), theme
  dots are single-row 16px, and the headline was restructured to three
  short lines so it never breaks mid-phrase at any width.
- All new motion collapses under `prefers-reduced-motion` (explicit
  `.rv`/`.tline`/marquee rules) and counters/typewriter are JS-guarded.

### Evidence (executed this run)
- Screenshots in three themes plus mobile: `.shots/landing2-hero.png`
  (Ultraviolet, cube hologram clear of the terminal, chips in decorative
  space), `.shots/landing2-marquee.png`, `.shots/landing2-how.png`,
  `.shots/landing2-cyber.png`, `.shots/landing2-graphite.png`,
  `.shots/landing2-mobile.png` (0px overflow).
- Full suite: **247 executed, 247 passed, 0 failed**, including two new
  real browser checks — a fresh context proves the landing defaults to
  Ultraviolet, and the marquee renders both groups — plus the existing
  3D-scene, tilt-matrix3d and true-counts checks. Zero console errors.

## Addendum 8 — wave 4: more agents, a bigger parallel swarm, upload privacy, 299 rules, five-meter landing

### A twelfth pipeline agent: UI & Accessibility Review
New `ui_review.py` (12 checks: img alt text, form labels, html lang, heading
structure, placeholder links, clickable non-interactives, icon-button names,
document titles, viewport meta, focus-visible styling, reduced-motion
support, landmark regions), wired into the roster as agent 12 of 12 with its
own runner, report section (`ui_review` summary) and meter treatment
(excluded from the security meter like legal/slop/test). Fixtures: clean UI
scores 12/12 pass; sloppy UI scores pass 2 / issue 5 / needs-review 3 /
not-applicable 2.

### 45 more security rules (254 → 299)
Client-shipped secrets, source-map URLs, real secrets in `.env.example`;
XSS sinks (document.writeln, EJS `<%-`, triple-stache, Twig `|raw`, Razor
`@Html.Raw`, jQuery HTML append, rehype-raw); weak CSP and missing security
headers; mobile cleartext traffic and ATS exceptions; Godot `OS.execute`;
C/C++ `system(variable)`; Electron risks; Docker/Kubernetes/GitHub Actions
risks; insecure package fetchers; PHP `extract($_REQUEST)`; node-serialize;
debug tooling in production; weak-random tokens; passwords in web storage;
secrets written to logs; KaTeX trust mode. Fixture proof: all 45 fire on the
attack fixture; the clean fixture takes zero hits from the new rules.
`TEXT_EXT` grew by `.css .scss .cshtml .razor .mustache .handlebars
.example .sample .cc .cxx .astro .erb` so stylesheets and templates are
scanned too.

### Legal 46 → 54, lenses 39 → 40
Eight new legal checks: cookie-preferences centre, consent-withdrawal ease,
breach-notification timeline, automated-decision rights, rights-request
response deadline, OSS license attribution, sensitive-data explicit consent,
suspension appeal route. Clean fixture passes all eight; the bare fixture
answers honestly (4 needs-review, 4 not-applicable). The lens engine gained
a `ui-quality` category (6 interface/accessibility checks per file) plus a
legal keyword route, so UI/legal personas classify to real categories.

### AI-slop now reviews the whole interface
Eight new gated signals in `slop_review.py`: placeholder links, images
without alt, clickable non-interactives, inline event handlers, duplicate
element ids, inline-style floods, generic link text, `!important` floods —
markup and stylesheets are scanned, not just scripts. Fixture proof: sloppy
UI scores 44 (29 points, all eight signal types fire); clean UI scores 0.

### Swarm: 710 → 821 agents, 703 → 814 subagents, still parallel
111 new specialists plus 111 subagents across twelve new persona domains:
HTTP headers and browser policy, mobile apps, desktop (Electron/Tauri),
game engines (Godot/Unity), interface quality and accessibility review,
privacy engineering, legal and compliance engineering, software testing and
regression hunting, API deep dive, threat modeling, secrets lifecycle, and
incident-response readiness. Verified invariants: zero unmapped agents,
zero zero-specialist lens categories, all new names unique. Live proof on
the running server: an 8-worker swarm over a 16-file upload ran with **85
agents active simultaneously** and finished in 4.6s; the same upload through
the 12-agent pipeline produced 95 findings with meters
{security 0, legal 30, ai_slop 24, test 38, overall 29}.

### Upload privacy: secrets never reach an AI prompt
Extraction already streamed member-by-member with a zip-slip guard, byte and
count limits, binary/EICAR blocking, and leakguard auto-revoking leaked
platform keys. Wave 4 closes the remaining egress: `leakguard.mask_secrets()`
(line-preserving, so line references stay accurate) masks provider-key
patterns, private-key blocks, Bearer/JWT tokens, assignment secrets
(`password = "…"`), credential-bearing database URIs and token query
parameters. It is applied to finding titles/evidence in the AI report
enhancer and to every swarm prompt builder (direct model, connector, MCP)
before anything leaves for a provider. The suite now captures the mock
provider's request bodies and asserts the fixture password
(`hunter2secret123`) never appears while its masked form (`hunt…23`) does —
structure kept, secret removed.

### Landing: all five meters, more 3D and motion
A new **Meters** section showcases Security, Legal, AI Slop, Test Quality
and Overall as animated SVG ring gauges (scroll-triggered fill + count-up,
0–100 with AI slop correctly inverted to 0 = clean), inside 3D-tilt cards
with layered translateZ depth, pointer glare and a featured Overall card
with a rotating conic halo. Gauges show the clean reference project; the
footnote cites the measured flawed-app run (Security 0 · Legal 39 · AI slop
10 · Test 27 · Overall 31). A second, reverse-scrolling persona marquee
(cybersecurists, testers, UI reviewers, legal, privacy, threat modelers…)
joins the stack marquee, the nav gains a Meters link, and every count on the
page — meta, hero copy, chips, terminal mock, stat strip, agents section,
footer — states the true 12 agents / 40 lenses / 299 rules / 821 swarm
agents. All motion still collapses under `prefers-reduced-motion`.

### Evidence (executed this run)
- Full suite: **251 executed, 251 passed, 0 failed**, including real-browser
  checks (Ultraviolet default, both marquees, 3D hero + tilt matrix3d, true
  counts 12/40/299, 390px overflow 0) with zero console errors, plus three
  new prompt-privacy checks against the captured mock-provider bodies.
- Engine fixtures: 45/45 new rules fire with 0 clean-fixture hits; new legal
  checks pass on the clean fixture; slop BAD UI 44 vs GOOD UI 0; ui_review
  GOOD 12/12 pass.
- Live server (restarted on the wave-4 code): `/api/stats` reports
  12 / 40 / 299 / 821 / 814; zip upload of the attack fixture completed the
  pipeline with ui-review findings present; swarm peaked at 85 concurrent
  agents across 8 workers. Proof chat and account deleted afterwards.
- Screenshots: `.shots/wave4-landing-hero.png` (3D cube stage, true-count
  chips), `.shots/wave4-landing-meters.png` (gauges at 100/100/0/100/100),
  `.shots/wave4-landing-mobile.png`, `.shots/wave4-dashboard.png` (signed-in
  dashboard showing the same five meters from the live scan).

## Addendum 9 — premium landing pass: real type, depth, light and motion

The landing was still reading as basic/template-generated: system-font
fallbacks (the CSS named Inter but never loaded it), plain section rhythm,
and a flat hero. This pass rebuilds the presentation layer without changing
any claim, count or behaviour:

- **Real typography, self-hosted.** Inter (400–800), Space Grotesk (500–700)
  and JetBrains Mono (400/600/700) latin woff2 subsets (207 KiB total) now
  ship in `static/fonts/` with `@font-face` + `font-display: swap`. A first
  attempt via Google Fonts was blocked by the app's own CSP
  (`style-src 'self'`) — self-hosting keeps the policy intact, loads with
  zero external requests and zero console errors. Headings render in Space
  Grotesk at a larger, tighter scale (`clamp(44px, 5.9vw, 68px)` hero,
  `clamp(30px, 4vw, 46px)` sections); stats use tabular numerals.
- **Film grain + themed chrome.** A fixed SVG-noise overlay at 5% opacity
  sits under the modal, removing the flat-vector look; text selection and
  scrollbars follow the active theme accent.
- **Editorial rhythm.** Sections get numbered eyebrow chips (01 How it
  works … 06 Provenance), 118px band padding and 16.5px/1.65 ledes. The hero
  lede was rewritten shorter and more specific (same true numbers).
- **Hero depth.** A glass "findings · live" panel floats up-left of the
  terminal behind the cube stage — severity dots, finding names and file
  locations — driven by a combined mouse/scroll parallax (panel + grid
  floor counter-move). It hides below 1280px so it can never crowd the copy.
  The terminal gained a slow scanline sweep; chips, tilt and the original
  scene scroll-parallax are unchanged.
- **Light and magnetism.** A cursor-following radial glow (screen blend,
  lerped follow, fine-pointer only) and magnetic hero/CTA buttons that lean
  toward the pointer and spring back. Both are gated off under
  `prefers-reduced-motion` and on touch devices, like all landing motion.
- **Card spotlights and meter ticks.** Feature/security cards light up under
  the pointer using the tilt handler's `--mx/--my` variables, and each meter
  gauge gained a slowly rotating tick ring.
- **Roster completeness.** The agents strip now shows all twelve agents —
  the UI & Accessibility chip was missing from the landing grid.

### Evidence (executed this run)
- Full suite: **251 executed, 251 passed, 0 failed**, including the browser
  section (Ultraviolet default, both marquees, 3D hero + tilt, true counts,
  phone overflow 0) and zero console errors with self-hosted fonts.
- Screenshots: `.shots/wave5-landing-hero.png` (Space Grotesk headline,
  depth panel layered behind the terminal),
  `.shots/wave5-landing-magnetic.png` (CTA pulled toward the cursor,
  terminal scanline mid-sweep), `.shots/wave5-landing-how.png` (numbered
  eyebrow, dual marquees over the grid floor),
  `.shots/wave5-landing-agents.png` (all twelve chips),
  `.shots/wave5-landing-meters.png` (tick rings at 100/100/0/100/100),
  `.shots/wave5-landing-mobile.png` (0px overflow, panel hidden).
- `document.fonts.check` confirms Inter and JetBrains Mono loaded; Space
  Grotesk loads at its used weights (500–700) for headings.

## Addendum 10 — pro 3D transformation: interactive scene, kinetic type, dossier detailing

The premium pass was not enough — the landing still read as a template. This
pass rebuilds it around an interactive 3D centrepiece and a global motion
system, keeping every count, claim and behaviour identical:

- **Interactive hero scene.** The cube now sits in a pointer-tilt wrapper:
  moving the mouse over the hero lerps the whole scene (±11° Y, ∓7° X) while
  the cube keeps its own 26s spin — two nested rotations, no conflicts, and
  no `filter` on the preserve-3d ancestors. Faces got richer glass (stronger
  gradient, top-edge highlight, deeper inner glow), both orbit rings carry a
  glowing satellite dot that rides the spin, and a new **core cube**
  counter-rotates inside the main cube (green = verified core).
- **Kinetic type.** Every section heading (`.band h2`, CTA) is split into
  per-word masks by JS and reveals word-by-word (118% rise, 55ms stagger,
  once-only IntersectionObserver). The splitter recurses through inline
  elements and `<br>`, preserves whitespace, removes the generic `rise`
  class it replaces, and leaves headings untouched when JS or IO is absent.
- **Scroll choreography.** A 2px gradient scroll-progress hairline, a
  vertical fixed SCROLL cue that fades away after 80px, a glass nav state
  once scrolled (`color-mix` over `--paper`, so it adapts to light themes),
  and marquees that **skew with scroll velocity** and settle back — the
  classic award-site juice, clamped to ±6°.
- **Marquees with mixed type.** Alternate words are now outlined
  (`-webkit-text-stroke`, transparent fill) in both the stack and persona
  strips — solid/outline alternation instead of flat rows.
- **Dossier detailing.** `+` registration ticks in the corners of every
  band, giant outlined ghost numerals (01/02/03) behind the how-cards,
  `A-01…A-12` counters on the roster chips, and a giant outlined
  `SMARTOAI.CODE` wordmark closing the footer (sized and clipped so mobile
  stays at 0px overflow).
- **Cursor system.** A lerped ring trails the pointer, expanding and
  shifting to accent-2 over interactive elements; it complements (never
  replaces) the native cursor. Glow, ring, magnetic CTAs, scene tilt,
  word reveals and marquee skew are all gated off under
  `prefers-reduced-motion` and on coarse pointers.

### Evidence (executed this run)
- Full suite: **251 executed, 251 passed, 0 failed**, including the browser
  section (Ultraviolet default, true counts 12/40/299, both marquees,
  terminal tilt, phone overflow 0) and zero console errors. A mobile
  overflow regression from the footer wordmark (63px) was caught by
  screenshot verification and fixed before this run.
- Screenshots: `.shots/wave6-hero-tilt.png` (scene tilted to the pointer,
  core cube counter-rotating inside the glass cube, ring satellites,
  cursor ring mid-frame, SCROLL cue), `.shots/wave6-how.png` (ghost
  numerals, outlined marquee words, corner ticks, progress hairline),
  `.shots/wave6-agents.png` (A-01…A-12), `.shots/wave6-footer.png` +
  `.shots/wave6-mobile-footer.png` (wordmark at desktop and phone widths),
  `.shots/wave6-meters.png`.
- Measured in-page: scene-tilt reached `rotateX(5.12deg) rotateY(6.96deg)`
  under the pointer and eases back to level on leave.




## Addendum 11 — wave 7: deeper engines, a beyond-rules agent, and full-app 3D depth

The ask: more agents and sub-agents that find issues **beyond** the rule set,
many more tools, genuinely working specialist agents, many rules added to all
five meters, and the whole app — not just the landing — rebuilt to a peak 3D
visual standard. Baseline → current: rules 299 → **323**, lenses 40 → **46**,
legal checks 54 → **62**, pipeline agents 12 → **13**, swarm 821/814 →
**845/838**. Every number below was executed against fixtures before it was
claimed, and the landing/API/tests were synced to the same truth.

- **24 new security rules** (`local_engine.py`): user-controlled regex
  (ReDoS), SSRF host string checks, GET-mutation GraphQL, session cookies
  without HttpOnly, HTTP response splitting, ECB/DES ciphers, password forms
  over HTTP, mixed-content scripts, unbounded archive extraction, NoSQL
  operator injection from input, unverified WebSocket servers, bind-all
  interfaces, `Math.random` tokens, unfiltered uploads, project-root static
  serving, stack traces to clients, assert-based auth checks, JS open
  redirects, OAuth without `state`, escaping iframe sandboxes, missing SRI,
  `SameSite=None` without `Secure`, `X-Powered-By` exposure, and password
  inputs without autocomplete suppression. Verified: 24/24 fire on the attack
  fixture, 0 on the clean fixture.
- **8 new legal checks** (`legal_review.py`, 62 total): dedicated cookie
  policy page, stated retention schedule, published subprocessor list,
  separate opt-in marketing consent, age gate / parental consent, published
  privacy contact channel, material-change notification, and the right to
  complain to a supervisory authority. Clean fixture passes all 8; the bare
  fixture honestly reports needs-review on all 8.
- **6 new slop interface signals** (`slop_review.py`, 14 total): multiple
  `<h1>`s, images without width/height, buttons without `type`, unlabelled
  inline SVG icons, 14+-deep wrapper nesting, and sub-13px text sizes.
- **4 new test/performance signals** (`test_review.py`): async functions
  called without await/catch (module-level entrypoints excluded),
  outbound requests with no timeout (`requests`/`urlopen`/`fetch`),
  repeated unguarded JSON parsing, and test/mock environment branches in
  shipped code. All four fire together on the bad fixture and stay silent
  on the good one.
- **6 new vulnerability lenses** (`vuln_lenses.py`, 46 total): timing
  attacks on secret comparison, ReDoS, clickjacking/framing, OAuth/OIDC
  flow flaws, postMessage origin validation, and tokens in web-accessible
  storage — each with keyword routing so `classify_lens` sends the right
  agents to the right checks, and each verified firing on attack lines.
- **Deep Review agent (13th pipeline agent)** — `deep_review.py`: reasoning
  the one-line rule engine cannot do. Intra-file **taint tracking** follows
  request input through assignments into SQL/shell/eval/HTML/file/redirect
  sinks (sanitisers, casts and bound-parameter calls recognised and excused),
  plus tainted logging, routes registered with no authentication anywhere in
  the file, login endpoints with no rate-limit vocabulary, and raw
  exceptions returned to clients. The dashboard's Verification agent then
  re-checks these findings against the source like every other finding.
  Verified: the vulnerable fixture trips all six checks; the hardened
  fixture (parameterised queries, auth middleware, rate limiter) is silent.
- **24 new swarm specialists + 24 sub-agents** (`swarm_engine.py`): four per
  new lens, each carrying a real `tools` list (its lens checks plus the
  specific scans it runs) now exposed through `roster_public`. Names are
  unique against the existing roster; each lens text classifies into its
  intended category, so category routing spreads their work correctly.
- **Full-app 3D depth** (`styles.css` wave-7 layer, `docs.css`): the
  dashboard gains an aurora backdrop on the theme tokens, graded card
  materials with inset top-light, a gradient sidebar with a lit active pill,
  a gradient hairline under the glass topbar, sheen-sweep primary buttons
  with physical presses, inset-groove meter tracks with glossy fills,
  drop-shadowed dials with recessed centres, lifted finding rows with
  glowing severity badges, and inset-shadow inputs with focus rings — all
  driven by the existing theme variables, so all nine themes inherit the
  dimensionality, and all motion collapses under `prefers-reduced-motion`.
  Guide/privacy/terms gain the same backdrop via a shared `docs.css`. The
  landing adds the Deep Review chip (A-11 of 13) and a taint finding to the
  hero panel. A pre-existing crash was also fixed: `landing.js` assumed the
  auth tabs exist, throwing on the guide page which loads the same script —
  the guide now runs with zero console errors.

### Evidence (executed this run)
- Fixtures: 24/24 new rules on attack input, 0 on clean; legal 8/8 pass on
  clean, 8/8 needs-review on bare; slop 6/6 new signals on bad HTML, silent
  on good; test-review 4/4 new signals bad, silent good; all 6 new lenses
  fire and route; deep review trips all 6 checks on the vulnerable fixture
  and none on the hardened one.
- Live API (`/api/stats`): agents 13, lenses 46, rules 323, swarm 845/838 —
  the same numbers the landing states and the suite asserts.
- Full suite: **251 executed, 251 passed, 0 failed**, including the browser
  section (true counts 13/46/323, phone/tablet overflow checks, reduced
  motion, zero console errors across the whole run).
- Screenshots: `.shots/wave7-hero.png` (hero with 13/46/323 and the panel's
  new taint finding), `.shots/wave7-agents.png` (13 chips, A-01…A-13),
  `.shots/wave7-dashboard.png` (aurora backdrop, lit sidebar, graded stat
  cards, grooved severity tracks), `.shots/wave7-guide.png`.

## Addendum 12 — wave 8: enterprise scale, pressure testing, authenticated-surface analysis, 881-agent swarm

The ask: more agents/sub-agents that find things beyond the rules, many more
tools, tester/reviewer/ranker/cybersecurist/legal agents that genuinely work,
many rules on all five meters, a peak-3D full-app redesign — and new scale:
codebases the size of Microsoft's or Meta's must be droppable, the tester must
reason about apps under pressure and load, and agents must be able to work
**past the sign-in wall**. Baseline → current: rules 323 → **334**, lenses
46 → **48**, legal 62 → **66**, slop interface signals 14 → **18**, swarm
845/838 → **881/874**, pipeline agents steady at **13** (Deep Review deepened).

- **Enterprise-scale input** (`local_engine.source_files`): uploads already
  allow 8 GiB files / 300k unpacked files / 16 GiB expanded with zip-bomb
  guards. Scope selection is now triaged: candidates are priority-ordered so
  auth, entry-point, API, route, handler and middleware files are examined
  first when the 100k-file cap bites, tests/data/docs fall to the tail.
  Generated files and minified/bundled assets (sampled by line density) are
  skipped and **counted**. Recon reports candidates vs examined, skips,
  cap state and a scale class (standard / large / enterprise-scale) — the
  examined scope is never silently truncated again.
- **Tester goes to the gym** (`test_review.py`, +5 signals): retry loops with
  no backoff/jitter, fresh DB connections per call site with no pool,
  mail sent inline in handlers, servers with no graceful-shutdown handling,
  and — across the whole upload — no /health or /ready endpoint when server
  code exists. These sit alongside the existing N+1, unbounded-read,
  sync-blocking and whole-buffer signals as the static pressure suite.
- **Pressure rules** (security meter, +6 of the +11): Go `ListenAndServe`
  with no timeouts (Slowloris), unbounded Java cached thread pools,
  unbounded Python queues, Node servers with no request/headers timeouts,
  plus `phpinfo()` exposure, Spring Actuator exposing everything, directory
  listings, JS session cookies without SameSite, unchecked
  `move_uploaded_file`, batchable GraphQL, and Express trusting all proxies.
  11/11 fire on the attack fixture, 0 on the clean one.
- **Legal +4** (66): data residency stated, customer breach-notice window,
  consent records kept, SOC 2 / ISO 27001 certifications stated — enterprise
  procurement questions, answered honestly (pass on the complete fixture,
  needs-review on the bare one).
- **Slop +4** (18 interface signals): inline-style floods, layout tables,
  emoji in headings, generic "click here / learn more" CTA text.
- **Lenses +2** (48): `load-resilience` (pools, queues, timeouts, backoff,
  health endpoints) and `idor-ownership` (object fetched by user-supplied id
  without an owner predicate) — keyword-routed so the right agents carry them.
- **Beyond the sign-in wall**: a per-account **target sign-in vault**
  (`target_creds` table; save/status/delete endpoints; step-up + rate-limited;
  the secret is write-only — status never returns it, and account deletion
  cascades). When a sign-in is on file, the pipeline runs in
  authenticated-surface mode and Deep Review adds three checks: objects
  fetched by request id in authenticated files with no owner scoping
  (IDOR-depth, CWE-639), credentials submitted via GET forms, and WebSocket
  upgrades with no authentication in the file. Settings UI card included.
- **Swarm +36/+36** (881/874): load-resilience, IDOR-ownership,
  enterprise-monorepo, static pressure-tester and behind-login specialists,
  each with real tool lists (60 agents now expose tools via the roster API).
  Names validated unique; every lens classifies into its intended category.
- **UI/UX**: landing states 13/48/334/881 everywhere it counts, gains
  "Enterprise-scale input" and "Behind the sign-in wall" platform cards and a
  `[deep]` terminal line; the dashboard's tools card now lists Deep Review,
  the pressure suite, the sign-in vault and scope triage (with corrected
  count fallbacks). The wave-7 3D depth system carries through unchanged.

### Evidence (executed this run)
- Fixtures: rules 11/11 attack, 0 clean; legal 4/4 pass + 4/4 needs-review;
  slop 4/4 bad, silent good; test-pressure 5/5 bad, silent good; both new
  lenses fire on their lines; Deep Review's 3 new checks trip on the
  vulnerable fixture and stay silent on the hardened one; scale triage skips
  a 90 KB minified bundle and orders the auth file first.
- Live pipeline smoke (real HTTP): register → save target sign-in (secret
  absent from every response) → upload vulnerable zip → auto-scan completed
  with 33 findings, including all three new Deep Review checks attributed to
  Deep Review and **confirmed** by Verification.
- Live API (`/api/stats`): agents 13, lenses 48, rules 334, swarm 881/874.
- Full suite: **251 executed, 251 passed, 0 failed**, browser section
  included, zero console errors.
- Screenshots: `.shots/wave8-hero.png`, `.shots/wave8-platform.png` (new
  enterprise + sign-in cards), `.shots/wave8-dash-tools.png`,
  `.shots/wave8-target-signin.png` (vault card with saved-status line).

## Addendum 13 — wave 9: landing rebuilt on a 12-column grid with a WebGL hero and per-card 3D visuals

The feedback was blunt: the landing looked flat and template-grade. This wave
rebuilds its presentation layer from the tokens up (no counts, engine or copy
changes; the pinned browser assertions — hero, both marquees, cube scene,
terminal tilt, 13/48/334 — all still pass).

- **12-column grid system** (`.wrap12` + `.s2`–`.s8` spans, fluid gaps via
  `clamp()`): the hero runs 7/5, section heads split title 8 / lede 4, the
  platform cards become an asymmetric bento (5/7, 4/4/4, 6/3/3), the five
  meters sit at 2/2/2/2 with the featured Overall at 4, the stat strip gains
  swarm (881) and legal (66) cells at span 2, and security/foundation use
  7/5 and 8/4 splits. A faint 12-column guide field is drawn behind the hero.
  Responsive rules collapse spans at 1020px and 620px; a gap-starvation bug
  found by probing (36px gaps × 11 > a 354px container) is fixed with fluid
  gaps.
- **Formal type scale**: display `clamp(38px, 6.2vw, 84px)` at 0.98 leading,
  h2 up to 54px, lead text to 20px, stat numerals to 44px, Space Grotesk
  display face throughout.
- **Three-accent system**: `--acc1/--acc2/--acc3` alias the theme's accent,
  accent-2 and warn, and drive the gradient headline text, stat numerals,
  scroll-progress hairline, a third body wash, the feature-icon colour cycle
  (1-2-3 rhythm), security heading colours, and the WebGL shader (below).
  All 11 themes restyle the page consistently.
- **WebGL hero**: the 2D canvas sphere is replaced by a fullscreen fragment
  shader — domain-warped fbm aurora in the theme's three accent colours with
  a twinkling starfield, pointer-reactive warp, radial mask. Colours are read
  live from `--accent-rgb`/`--accent-2-rgb`/`--warn-rgb` and re-read on theme
  change; rendering pauses off-screen or when the tab is hidden, renders one
  static frame under reduced motion, and falls back to the 2D sphere when
  WebGL is unavailable. First pass was too bright (washed-out cyan flood);
  re-tuned to a deep, subordinate glow after screenshot review.
- **A 3D visual in every card**: 21 CSS-3D scenes (animated bars, orbits with
  satellites, spinning cubes, floating stacks, scan planes, counter-rotating
  rings, helixes) across platform, how-it-works, security and the new Arsenal
  bento. The existing pointer-tilt handler now also writes unitless
  `--mxp/--myp`, and `.viz-inner` rotates in 3D from them while its card is
  hovered; card titles/icons/numbers lift on translateZ for layered depth.
  Agent chips gain a tiny orbiting satellite glyph.
- **New Arsenal section** (04): six large engine cards with count-up numerals
  (334 rules, 48 lenses, 66 legal, pressure suite, 881 swarm, Deep Review
  taint) in a 7/5 alternating bento; eyebrow numbering shifts downstream.
- **Hierarchy & motion**: every band gets a giant outlined ghost word
  (EXECUTE, ROSTER, CONSOLE, ARSENAL, METERS, HARDENED, SOURCE) that drifts
  horizontally with scroll progress (`--sp` per band, rAF-throttled);
  staggered reveals now write per-child `--sd` delays (85ms steps) inside
  `.stagger` groups on top of the existing scroll-arming; nav gains a
  scrollspy active state with underline sweeps, buttons gain arrow nudges,
  footer links slide, and the CTA sits inside counter-rotating orbital rings.
  Everything still collapses under `prefers-reduced-motion`.

### Evidence (executed this run)
- Probes: WebGL active (`__heroGL`), canvas sized; tilt verified live —
  card `tilt-live`, `--mxp 0.820`, viz-inner computed `matrix3d`; scrollspy
  sets `#meters` active; stat count-ups land on 13/881/66; 21 card visuals
  present; zero console errors.
- Mobile 390px: initial probe caught the copy column at 396px (grid gap
  starvation); after the fluid-gap fix the column measures exactly 354px
  and the full lede wraps inside the viewport.
- Full suite: **251 executed, 251 passed, 0 failed**, browser section
  included, zero console errors.
- Screenshots: `.shots/wave9-hero2.png`, `.shots/wave9-platform.png`,
  `.shots/wave9-arsenal.png`, `.shots/wave9-meters.png`,
  `.shots/wave9-cta.png`, `.shots/wave9-mobile3.png`.

## Addendum 14 — wave 10: device + fanned-card hero, deeper engines, specialist spawning, ephemeral guest mode

- **Hero rebuilt (no more cube/sphere/shader)**: the wave-9 WebGL aurora
  canvas, the CSS cube scene, mini-cubes and floating chips are removed
  outright. In their place: a CSS laptop whose screen shows the live
  terminal, with five readout cards (342 rules, 905 swarm agents, 48
  lenses, a confirmed-critical shield, the 94 security score) fanning out
  from behind the screen in 3D. `--fan` (0.45 → 1) is driven by scroll
  progress across the hero, so the hand of cards opens as the hero leaves
  while the stage parallaxes up; the device tilts under the pointer.
  Transform-only, static pose under reduced motion, no horizontal overflow
  on phones (390px: document width == viewport, copy column 354px).
- **Deeper cybersecurity**: 8 new static rules (Node vm user code, PHP
  include of user input, CORS origin reflection, debug-header auth bypass,
  forwarded-host poisoning, XPath injection, LDAP injection, log
  injection) — 334 → **342 rules**, each verified to fire on an attack
  fixture and stay silent on its clean twin.
- **Deeper legal**: 4 new checks (data controller/processor roles,
  encryption stated, sub-processor change notice, data return on
  termination) — 66 → **70 checks**, pass on a complete policy,
  `needs-review` on a policy that lacks the statements.
- **Deeper AI-slop**: 4 new interface signals (missing meta description,
  missing page title, generic alt text, `target="_blank"` without
  `rel="noopener"`) — interface signals 18 → **22**.
- **Deeper testing review**: 4 new signals (routes never exercised by any
  test, real servers booted inside test suites, whole-database flushes in
  tests, live-clock assertions that flip at midnight).
- **Specialist spawning with inherited knowledge**: `spawn_specialist()`
  creates a new named agent that inherits its parent's tool list plus the
  lens checks for its categories (the parent's trained knowledge books),
  joins the live roster immediately (counts, `roster_public()`, category
  routing all see it), and `ensure_specialists()` guarantees every lens
  category has at least two specialists at swarm start and before counts
  are reported. 24 new wave-10 specialists and 24 sub-agents join the
  roster: **905 agents / 898 sub-agents**.
- **Fully ephemeral guest mode**: guests now live only in memory — their
  identity row sits in a shared-cache in-memory SQLite database created
  (and held open) by `store.init()`, their chat JSON, uploads, engine run
  directories and reports live under a per-guest temp tree, visits and
  activity analytics are never recorded for them, cloud sync and swarm
  launches are refused (a separate worker process cannot honour the
  guarantee; the in-app scan, pipeline and report all still work), and
  deleting the last guest chat destroys the session tree. `store.conn()`
  routes by a request contextvar (`contexts.py`); the agents pipeline and
  the scan worker inherit it via `contextvars.copy_context`. Verified
  end-to-end live: guest chat + zip upload + completed scan + report all
  produced zero rows in the persistent database and zero files in the
  persistent chats/sources/reports trees.

### Evidence (executed this run)
- Full suite: **271 executed, 271 passed, 0 failed**, browser section
  included, zero console errors. New checks: 8 wave-10 rules fire/silent,
  4 legal checks pass/needs-review, 4 slop signals fire/silent, 4
  test-review signals fire/silent, spawned-specialist inheritance +
  unique names + roster growth, ≥2 specialists per lens category, and 9
  ephemeral-guest assertions (identity absent from the persistent DB,
  files absent from persistent trees, upload contained, swarm refused,
  delete destroys).
- Probes: fan `--fan` 0.45 → 0.82 while scrolling, device tilt
  `matrix3d` under the pointer, terminal inside the laptop screen, zero
  `#hero-canvas`/`.cube` elements; `/api/stats` reports 13 / 48 / 342 /
  905 / 898. A guest end-to-end run (chat → upload → sweep → pipeline →
  report → delete) left the persistent store untouched and destroyed the
  temp tree.
- Screenshots: `.shots/wave10-hero-rest.png`, `.shots/wave10-hero-fullfan.png`,
  `.shots/wave10-hero-tilt.png`, `.shots/wave10-mobile.png`.

## Addendum 15 — wave 10b: hero rebuilt to the reference photo's device-and-cards composition

The wave-10 hero (small dim cards floating above a sliver of a laptop)
missed the reference: a laptop seen front-and-above with its full keyboard
deck and trackpad, and inside the screen a fan of tall, vivid,
phone-shaped cards bursting rightward in an arc.

- **Laptop**: bezel screen plus a real deck (key grid + trackpad) at
  `rotateX(60deg)`, whole device tilted `rotateX(8deg) rotateY(-5deg)` so
  screen and deck read together like the photo.
- **Cards**: nine portrait cards (108×198px), each a different saturated
  gradient (violet, green, silver, cyan, amber, lime, rose, indigo,
  slate) with a mini readout (bars, dot swarm, rows, shield, score ring)
  and an honest label (342 rules, 905 swarm, 48 lenses, 13 agents,
  critical, 70 legal, verified, 94 score, scan done). They hinge from a
  pivot inside the screen (`transform-origin: 0% 100%`) and fan right:
  angle −2° → 70°, arc distance 0 → 168px, `translateZ` layering so the
  rightmost cards sit frontmost, exactly the photo's cascade. The screen
  also carries the photo's left-side headline + pill button. `--fan`
  rests at 0.8 (the photo's spread) and completes to 1.0 on scroll.
- The findings art-panel is removed from the hero (the photo composition
  is clean device + fan); the terminal leaves the screen.
- **Tilt handler bug found by the rebuilt-hero test**: the capture-phase
  `pointerleave` cleared any tilt on any child's leave event, and the
  tilt transform itself rotated the device out from under a stationary
  pointer — a fast flick killed the tilt until the next move. The handler
  now only clears when the pointer has genuinely left the element's
  layout box (offset-chain test, immune to the transform). Test unchanged.

### Evidence (executed this run)
- Screenshots: `.shots/wave10-hero-rest.png` (fan at rest, deck + keys +
  trackpad visible), `.shots/wave10-hero-fullfan.png` (fan fully spread),
  `.shots/wave10-mobile.png` (no overflow; copy 354px at 390px).
- Tilt probe: single-jump pointer move now holds `matrix3d` + `tilt-live`
  at 350ms and 1550ms (previously cleared by the synthetic leave chain).
- Full suite: **271 executed, 271 passed, 0 failed**, browser section
  included (9 fan cards, screen-ui present, device tilt), zero console
  errors.

---

## Addendum 16 — Wave 10c: cards-only hero (laptop removed)

The user rejected the wave-10b laptop outright: "remove it and replace
it with real many 3d cards that look same in photo". The hero's right
column is now just the card burst floating in the page — no device
chrome, no screen, no deck.

- **Eleven cards** (was nine inside a screen): tall portraits 118×212px
  on saturated gradients, hinging from one pivot (`transform-origin:
  0% 100%`) and fanning right as in the photo — angle −6° → 60°, arc
  0 → 182px along the rotated frame, `translateZ` 0 → 70px and a
  `rotateY` lean −16° → 10° so the front cards turn toward the viewer.
  Honest labels only: 342 rules · 905 swarm · 48 lenses · 13 agents ·
  critical · 70 legal · verified · 94 score · deep scan · hardened ·
  report ✓. A glossy diagonal sheen (`::after`) gives the photo's
  laminated-card highlight.
- `--fan` rests at 0.85 (near the photo's spread) and completes to 1.0
  on scroll; `initFan()` range updated, reduced-motion stays at 0.85.
- **Height-chain fix**: removing the laptop collapsed the fan to the
  top of the hero — `.device-par`/`.device-tilt` had no height, so the
  absolutely-positioned `.fan` (top %) resolved against 0. Both now
  carry `height: 100%`.
- **Pivot geometry tuned from measured bounding boxes** (the first
  wave-10c fan burst above the stage and was clipped by the nav; the
  front cards also dipped into the chips row). Because `translateX`
  runs in the rotated frame, the front card drops ~260px below the
  pivot at full fan. Final pivots: desktop `top: 50%` of the 564px
  stage (cards 51px below stage top, 16px inside the bottom, 30px
  above the chips at fan=1), tablet `top: 42%` of 460px, mobile
  `top: 52%` of 362px with the arc scaled ×0.62 so the burst fits the
  354px column. The stage glow (`bottom: 1%`) now sits under the
  cascade tip again instead of detaching below the fan.
- The wave-10b tilt-handler fix (layout-box leave guard) is retained
  and re-verified after the geometry change: stepped pointer moves
  hold `matrix3d` + `tilt-live` at 350ms and 1650ms.
- Browser hook updated: 11 fan cards, `.fan` ×1, `.laptop` ×0.
  Detection totals unchanged (342 rules · 70 legal · 905/898 swarm ·
  48 lenses · 13 agents).

### Evidence (executed this run)
- Screenshots: `.shots/wave10-hero-rest.png` (fan at rest — cards-only,
  nothing clipped, chips fully readable),
  `.shots/wave10-hero-fullfan.png` (fan=1, front card clears the chips
  row), `.shots/wave10-mobile-stage.png` (mobile burst fits with room
  to spare), `.shots/wave10-mobile.png`.
- Geometry probe at fan=0.85 and fan=1.0 on desktop/tablet/phone:
  card bounding boxes inside the stage (tablet top −7px → nudged to
  `top: 42%`), no document overflow at any width, zero console errors.
- Full suite: **271 executed, 271 passed, 0 failed**, browser section
  included.

---

## Addendum 17 — Wave 11: studio landing, guest entry, seven-agent crew

The user scrapped the wave-9/10 landing outright ("use this one
[reviewfloor.html]"), asked for a guest mode into the app, drag-and-drop
to start, and a selectable crew of exactly seven starter agents — tester,
build quality, idea, legal, cybersecurity, overall, looks/AI-slop — with
the landing matching the app's dark ultraviolet interface. Everything
else (engines, counts, guest privacy, reports) stays the same.

- **Landing replaced wholesale** with the uploaded Reviewfloor studio
  design (3D isometric studio, crew tour, workflow, sample report,
  playbook, FAQ), surgically rebranded to smartoai.code with honest
  copy and the true 342-rule stat. `landing.css` remaps the design's
  cream/green tokens onto the app's ultraviolet tokens and overrides
  the hard-coded cream/green panels (crew workbench, workflow visual,
  sample-report lab, playbook, FAQ) so the page reads as one product.
  The extracted JS/CSS/fonts ship as self-hosted files
  (`static/reviewfloor.js`, `static/reviewfloor.css`, `rf-*.woff2`) —
  CSP `script-src 'self'` unchanged, zero console errors. The 3D
  studio canvas keeps its baked colours by design.
- **Guest entry + drop-to-start**: "Continue as guest" and the
  start-a-review dialog both lead into the app with no account. The
  dialog carries the seven-agent picker, a drop zone (zip, tarball,
  folder or single files) and a Start button that creates the guest
  chat, uploads, starts the scan and redirects to `/app`, where the
  pending chat is consumed and opened. A tour-sync bug (the studio
  tour overwriting the dialog pick within 800ms) is fixed: a manual
  pick freezes sync until the dialog closes.
- **Seven crew agents** (picking one runs *only* that agent; Merge is
  the full crew underneath — the 13-agent pipeline and 905-agent swarm
  are untouched): **Clause** legal (70 checks), **Shield**
  cybersecurity (342 rules + 48 lenses, slop/local-model excluded —
  including ai-slop-category rule hits, which belong to Pixel),
  **Spark** idea (new `idea_review.py`, 8 checks), **Loop** testing,
  **Patch** build quality (new `build_review.py`, 8 checks), **Pixel**
  look & AI-slop (22 signals + UI review), **Merge** overall verdict.
  The picker appears in the landing dialog, the app's new-scan view
  and as crew cards on top of the Agents page roster. Focus is stored
  on the chat; pipeline stages are gated per focus and focused scans
  bypass the generic engine pass entirely (closing a leak where
  unattributed generic findings entered focused runs). Meters report
  only the picked lane; overall is null unless Merge ran.
- The legacy `GET /api/chats/<id>/report.md` download now falls back
  to the pipeline's `reports/<chat_id>/report.md`, so focused and
  Merge guest runs download correctly (the UI's `/api/report/<id>/md`
  route was unaffected).
- Detection totals unchanged: 342 rules · 70 legal · 22 slop signals ·
  48 lenses · 905/898 swarm · 13 core agents.

### Evidence (executed this run)
- Browser click-through: landing dialog pick sticks past the tour
  poll, dropping `build10-bad.zip` lands in `/app` with a Patch-focused
  run (7 build-quality findings, build meter 0, all other meters
  null); app picker and Agents-page crew cards preselect correctly.
- API probes: shield 19 security findings / 0 ai-slop; loop 5
  test-performance only; pixel ai-slop + ui-review only; merge full
  crew with overall meter set; invalid/`merge` focus normalizes to
  full crew; `report.md` downloads for focused and Merge runs.
- Screenshots: hero, crew tour, workflow, sample report, playbook,
  FAQ, start dialog, app picker, agents crew — all on-theme, zero
  console errors.
- Full suite: **301 executed, 301 passed, 0 failed**, browser section
  included (landing hooks rewritten for the studio page; guest-delete
  and overflow checks hardened against scan-write/layout-settle races).

---

## Addendum 18 — Wave 12: mascot faces in every picker, the Strix foundation, About

The user asked for the mascots' faces on the agent options with plenty
of animation, more landing content showing how many agents/subagents
the Strix foundation is made of, an about-ourselves section, and free
rein on extra ideas ("don't ask me").

- **Mascot faces everywhere an agent can be picked.** The seven badge
  portraits (plus work/greet/pose variants) were extracted from the
  studio bundle's embedded WebPs into `static/mascots/` and now appear
  in the landing start dialog, the app's new-scan picker and the
  Agents-page crew cards (replacing the initials avatars). Each face
  idles with a gentle bob (staggered per agent), pops on hover/focus
  while crossfading to the agent's at-work pose, and pulses a ring
  when selected. All motion collapses under `prefers-reduced-motion`.
- **"What Strix is made of" foundation section**: a live stat band
  (905 swarm specialists · 898 subagents · 342 security rules · 48
  detection lenses · 70 legal checks · 13 core agents) fed from
  `/api/stats`, count-up animated on scroll, above a five-layer stack
  (your crew · core pipeline · detection lenses · rulebook · swarm)
  with proportional animated bars. A mascot marquee (the whole crew
  looping, names captioned) divides the section from the workflow.
- **About Strix section**: an honest product story (local-first,
  ephemeral guests, evidence-backed findings, demo data labeled as
  fiction) with four principle cards — real checks only, evidence
  always, private by default, honest meters — and the four pose
  mascots floating beneath. Nav and footer gained Foundation + About
  links; section numbering renumbered 01-08.
- A phone-overflow bug in the new about-mascots row (fixed-width
  poses at 390px) is fixed with wrap + smaller poses under 560px.

### Evidence (executed this run)
- Screenshots: start dialog with all seven faces, foundation stat
  band + stack mid count-up, about section with floating mascots,
  app new-scan picker faces, Agents crew cards with faces — zero
  console errors; hover crossfade verified via computed styles
  (mascot-pop applied, work-pose opacity reaches 1).
- Phone (390px) landing overflow measured 0px after the fix.
- Full suite: **311 executed, 311 passed, 0 failed**, browser section
  included (wave-12 checks: faces in all three pickers, live
  foundation counts, fnd-in bars, marquee of 14, about principles;
  overflow checks now sample settled layout, and the handoff runs
  before the heavy scroll journey to avoid software-render stalls).

## Addendum 19 — Wave 13: open-source Strix foundation, +50 expert checks per lane, sandbox proofs

The landing no longer frames this app as "Strix itself". It now presents the
studio as built **on the foundation of the upstream open-source Strix project**
(github.com/usestrix/strix, Apache License 2.0), with source cards linking the
repo and its LICENSE, provenance copy in the About section, and footer credit.
Every lane gained exactly 50 genuinely new checks, each lane also gained an
"expert beyond the rules" layer, and the swarm grew by 36 agents / 216
subagents. All displayed counts are live from `/api/stats`.

### What changed
- **Shield (+50 rules → 392, + sandbox proof execution)**: 50 new static rules
  (command execution variants, weak crypto, token/session handling, injection
  variants, prototype pollution, SSRF/redirect/header issues,
  deserialization, archive extraction, regex DoS). New `poc_runner.py`
  actually executes 27 probeable sink patterns in isolated, timeout-bounded
  subprocesses (no network, temp dir) during the static-analysis agent and
  attaches `proof` verdicts (proved / not-reproduced / skipped) plus a proof
  sentence to findings. Verified live: os.system injection, tarball escape,
  MD5 speed demo, prototype pollution, vm escape and unsigned-JWT acceptance
  all reproduce (6/6 proved in 0.33s on the probe fixture).
- **Clause (+50 → 120 checks)**: 45 spec-driven legal checks (consent
  defaults, ad pixels, SMS/push consent, biometric & health data, financial
  and gambling disclaimers, crypto risk, affiliate disclosure, precise
  location, call-recording consent, targeted-ads opt-out, hosted card
  fields/PCI scope, DPO/EU representative, student data, arbitration/forum/
  indemnity/unilateral-change flags, confirmshaming, fake urgency...) plus 5
  lawyer-style **consistency cross-checks**: "we never sell your data" vs ad
  plumbing, deletion-rights promises vs a real deletion path, "we do not
  track you" vs trackers, E2E-encryption claims vs secrets in web storage,
  and "essential cookies only" vs analytics tags.
- **Spark (+50 → 58 checks)**: 48 product-clarity specs (README pitch,
  install paths, runtime versions, env docs, demo/screenshots, roadmap,
  support route, architecture, troubleshooting, community health files,
  manifest quality, API docs, Docker quickstart...) plus 2 cross-file
  consistency checks: declared project name actually used in the README, and
  README install commands matched against shipped manifests.
- **Loop (+50 → 86 signals)**: professional-QA audit — assertion strength
  (truthiness/length-only/assertion-free tests), commented-out tests, flaky
  markers, mock-heavier-than-assertions, live secrets and real personal data
  in fixtures, unseeded randomness, ambient-env and filesystem coupling,
  setup-without-teardown, skips without reasons, and suite-level coverage of
  error paths, auth paths, validation, 404s, boundary cases, coverage
  enforcement, mutation testing, contract tests, factories and sleep budget.
- **Patch (+50 → 58 checks)**: release engineering — non-root containers,
  HEALTHCHECK, digest-pinned bases, .dockerignore, multi-stage builds,
  layer-cache order, secrets-out-of-images, CI PR triggers, test/lint/
  security gates, no failure-swallowing, frozen lockfiles, migrations in
  deploy, health-gated rollouts, rollback, canary, SBOM, image signing,
  secret scanning, resource limits, graceful shutdown, Terraform remote state.
- **Pixel (+50 → 100 signals + design-token audit)**: designer-grade signals
  (gradient-clipped headlines, purple gradient panels, glassmorphism sprawl,
  pill-badge floods, stock avatars, buzzword hero copy, neon glows,
  low-contrast micro-type, negative-margin and absolute-position layout
  hacks, clickable divs, hover-only actions, removed focus outlines...) plus
  a painter's **design-token audit** tallied across UI files (palette tokens,
  hex colours, font families, radii) returned as `design_audit`.
- **Swarm +36 agents / +216 subagents** (941 specialists, 1,114 subagents):
  six new expert agents per lane (e.g. Pocweaver, Consistencycounsel,
  Assertionauditor, Containerhardener, Hierarchyhedgehog) with 36 subagents
  each.
- **Landing**: upstream source cards (repo + Apache-2.0 LICENSE + this-build
  summary), live lane rows for all six specialists (+50 deltas), refreshed
  foundation stats (941 / 1,114 / 392 / 48 / 120 / 13), About provenance
  rewrite, footer upstream/license links; dialog and app crew notes updated
  to the live counts. `/api/stats` now serves per-lane counts
  (`legal_checks`, `slop_checks`, `test_checks`, `build_checks`,
  `idea_checks`, `poc_rules`) computed from each engine.

### Evidence (executed this run)
- Engine probes: every new rule/check family fired on planted fixtures
  (legal consistency contradictions, Dockerfile issues, README/manifest
  mismatches, gradient-design signals, missing auth/error-path tests).
- Sandbox proofs: 6/6 sink patterns proved exploitable through the real
  `_run_static_rules` pipeline in 0.33s.
- Screenshots: `w13-foundation.png` (source cards + live band),
  `w13-lanes.png` (lane stack with +50 deltas) — zero console errors.
- Full suite: **324 executed, 324 passed, 0 failed**, browser section
  included (wave-13 checks: live lane counts in stats and landing, upstream
  repo/license links, proof verdicts, per-lane +50 catalogues).

## Addendum 20 — Wave 14: real-expert personas, live red team, chaos shelling, idea briefs, honest clocks

Wave 14 turned the six personas into working specialists and removed the
remaining structural gaps (Patch/Spark missing from Merge, guests losing
their place mid-scan, no measured Overall duration).

- **Shield, the hacker (`redteam.py`, new)**: boots a sealed sandbox copy of
  the uploaded app (Flask/FastAPI test clients, stdlib WSGI, or a node
  `listen()` server on loopback) and attacks the *running code* — 22 live
  probe types: security headers, cookie flags, CORS credential reflection,
  unauthenticated protected routes, error- and boolean-based SQLi, login
  bypass, login throttling, reflected XSS, path traversal, open redirects,
  mass assignment, verbose errors, HTTP TRACE. Every probe lands in an
  attack journal (payload, status, evidence) persisted in the run output;
  proved exploits become findings with request/response evidence. Unbootable
  apps produce an honest boot error, never invented results. On the
  deliberately vulnerable fixture app (`tests/fixtures/realapp/`): 14 proved
  exploits in ~0.1s.
- **Loop, the chaos tester**: shares Shield's booted sandbox and asks
  "what happens if we do THIS?" — 200k-char inputs, malformed JSON, missing
  fields, wrong-typed fields, boundary ids, duplicate parameters, NUL bytes,
  wrong HTTP methods. Breaks/leaks become `chaos` findings (excluded from the
  security meter by design; robustness is not attack surface).
- **Clause, the lawyer; Pixel, the artist; Patch, the engineer**: persona
  framing lines in their run logs; Clause already files only evidence-backed
  issues. **Merge gap fixed**: Patch and Spark now run inside Overall
  (Merge/full) runs, not only as focused stages (live-state seeding and
  `agent_run` output fixed accordingly — this initially crashed full runs
  with `KeyError: 'patch'`, found by the suite and fixed with seeded
  pseudo-agent entries plus defensive `setdefault` live entries).
- **Spark, the researcher**: Overall/Spark scans now ask for an **idea
  brief** (name, problem, audience, monetisation, competitors,
  differentiation) — on the landing start panel and in the app's new-scan
  view, stored on the chat. Spark cross-checks brief vs. repo (name match,
  problem/audience/money/competitor/edge completeness, traction evidence)
  and runs a transparent demand simulation (rubric: problem 25, audience
  20, monetisation 20, competitor research 15, differentiation 10, traction
  10). Without a brief it says so (`needs-review`) instead of faking a
  score. Idea lane: 58 → **59 checks** (live count).
- **Timing**: `agent_run` already stored per-agent seconds; the app now
  renders per-stage seconds on every pipeline node, the total, the slowest
  stage, and expert summary lines (Shield's journal counts, Loop's chaos
  hits, Spark's demand score).
- **Guest resume**: the app remembers the last opened assessment in
  `localStorage` and reopens it on return ("picked up where you left off")
  — a refresh or closed tab no longer loses the visitor's place, guests
  included.
- **Measured Overall duration**: full-crew run over the vulnerable fixture
  app completed in **2.0s wall clock** (0.41s pipeline) including the live
  hack and chaos shelling; the suite asserts the timing fields and a sane
  wall clock.
- **Landing**: new "Real experts. Not just checklists." section (six persona
  cards with live counts incl. `redteam_probes`, sandbox/clock/resume
  strip), idea-brief fields in the start panel (shown for Overall/Spark),
  FAQ entries for live-hack safety, Overall duration and mid-scan leaving,
  footer Privacy/Terms links, stale swarm count fixed (905 → 941), dialog
  made scroll-safe with the longer panel.
- **Legal pages rewritten**: `privacy.html` (collection incl. idea briefs
  and sandbox copies, configured-provider sharing only, retention, rights,
  cookies/local storage, security, 13+) and `terms.html` (authorised-testing
  responsibility, acceptable use, "findings are leads not verdicts" incl.
  legal-advice and demand-simulation disclaimers, warranties/liability).
  `/api/stats` gains `redteam_probes`. Security-meter exclusions aligned
  across `report.py`, dashboard stats and the suite mirror (chaos out,
  red-team proved exploits in).

### Evidence (executed this run)
- Red team on the fixture: 21 journal probes, 14 proved (SQLi ×3 classes,
  login bypass, XSS, traversal, mass assignment, unauthenticated `/admin`,
  open redirect, cookie flags, verbose errors); node fixture likewise
  proved live XSS. Chaos: 5 break/leak hits on the Python fixture.
- E2E Overall over the fixture app: all 15 stages done (Patch + Spark
  included), 12 red-team + 3 chaos findings, demand 90/100 with brief,
  2.0s wall clock.
- Screenshots: `w14-experts.png`, `w14-brief.png`, `w14-newscan.png`
  (visually verified; idea fields visible for Overall/Spark).
- Full suite: **262 executed, 262 passed, 0 failed** (11 new wave-14
  checks: surface mapping, proved exploits, chaos hits, journal evidence,
  brief demand scoring, brief absence honesty, brief storage, Merge
  Patch+Spark stages, live red-team/chaos categories, measured timing,
  persisted journal); browser checks 72/73 → expectation updated for the
  honest idea count (59).

## Addendum 21 — Wave 15: dashboard command centre

The dashboard was the quietest page in the app: the score dial and quality
meters stayed hidden until data existed, and the backend already computed
rich aggregates (`by_source`, `by_agent`, `top_files`, `fix_rate`, …) that
the UI never showed. Wave 15 turns it into a command centre driven entirely
by live data — no invented numbers, guests see honest zeros with clear
next steps instead of a dead page.

- **Backend (`server.py`, `_dashboard`)**: new honest aggregates —
  `by_category` (findings per category), `hot` (top-5 open critical/high
  findings, critical first, with chat id/title/file), `run_stats`
  (last/average completed-run seconds + run count from recorded
  `agent_run` timings), `scans_7d`, `scans_today`, `files_total` (files
  indexed across the workspace), `running` (scans in flight). The empty
  workspace returns the same keys with zeros/empties.
- **Hero**: live status pills under the actions (scans running now with a
  pulsing dot, last full run 0.41s, average over N runs, started today,
  files indexed) and a **Resume last assessment** button wired to the
  wave-14 `smarto_last_chat` memory (verified against `/api/bootstrap` so
  a deleted chat never resurrects a dead button).
- **Severity overview**: conic-gradient donut (theme `--bar-*` colours,
  total in the middle) beside the existing severity bars; verification
  bars unchanged.
- **Needs attention**: the `hot` list with severity badges and one-click
  **Open** into the owning chat; empty state explains what will appear.
- **Findings by category**: top-6 category bars (animated widths).
- **Crew on duty**: seven specialist tiles (Clause, Shield, Spark, Loop,
  Patch, Pixel, Merge) with mascot faces; clicking one lands on the
  new-scan picker with that expert preselected (idea card visibility
  follows the wave-14 focus rules).
- **Engine room**: twelve live catalogue tiles from `/api/stats` (rules
  392, lenses 48, legal 120, slop 100, test 86, build 58, idea 59,
  red-team probes 22, sandbox proofs 27, core agents 13, swarm 941,
  subagents 1,114).
- **Assessment activity**: 14-day cadence bars from chat timestamps with
  today/week counters.
- **Getting started**: five-step checklist computed from real state
  (first scan, Overall findings, live hack evidence, confirmed findings,
  provider configured) with deep links for the incomplete steps.
- **Stat cards** carry richer live feet: files indexed + scans this week,
  critical/high share of open findings, confirmed percentage, and
  core-vs-swarm agent counts. The tools card gained the sandbox red team
  and chaos tester rows; the agents stat default corrected 11 → 13.

### Evidence (executed this run)
- Live payload vs the wave-14 E2E workspace (97 findings): `hot` leads
  with the proved SQLi exploits, `by_category` peaks at idea-validation
  (41), `run_stats` = 0.41s last / 0.4s average over 1 run,
  `scans_today` 1, `files_total` 7.
- Screenshots (visually verified, guest + logged-in): `w15-dash-guest.png`,
  `w15-dash-user.png`, `w15-dash-donut.png`, `w15-dash-crew.png`,
  `w15-dash-cadence3.png`. Crew tile click preselects Shield on the
  picker; resume button returns to the last chat.
- Full suite: **266 executed, 266 passed, 0 failed** (4 new wave-15
  checks: aggregate keys present, hot list critical-first and well-formed,
  category/cadence counters reflect a real scan, brand-new workspace gets
  honest zeros); browser checks **73/73** (foundation count-up check made
  race-proof by polling the joined counters — it had sampled the 0
  placeholders once under load).

## Addendum 22 — Wave 16: real 3D depth + micro-interactions everywhere

The console already had a wave-7 pointer-tilt engine, but it only covered
the stat cards and meters; the landing was flat outside its WebGL studio,
and mascot "interaction" was a 2D crossfade. Wave 16 extends genuine CSS
3D (perspective transforms, preserve-3d layering, backface-hidden flips)
across both surfaces, all gated for reduced-motion and touch.

- **App console**: tilt + glare extended to the wave-15 widgets (dashboard
  hero at 3°, severity/verification cards at 4°, crew tiles at 8°, engine
  tiles at 7°). Mascot faces now **coin-flip in 3D** on hover/focus —
  badge rotates to its work portrait (backface-hidden pair, 0.55s) — in
  the new-scan picker and dashboard crew tiles, keeping the pop. The
  security dial pops in with a rotateX/scale spring when meters appear.
  Buttons press physically (translateY + scale .97, hover shadow), nav
  items slide 3px on hover, and running pipeline nodes breathe with a
  perspective pulse + accent glow.
- **Landing**: the same tilt engine (new `initFx3d` in `landing.js`,
  auto-tagging expert/handoff/source cards) with glare on the light
  palette. Expert portraits flip work→**pose** art on hover (second
  `<img>` per card, 0.6s flip). The hero copy sits on real Z planes
  (flag 18px, headline 46px, description 26px, actions 34px, index 14px)
  inside a preserve-3d stack that swings gently toward the pointer with
  lerped parallax; the copy-in animation fill was switched to
  `backwards` so it no longer permanently overrides the parallax
  transform. Section reveals fold in with perspective rotateX(10deg) —
  anchored at the **bottom edge** (`transform-origin: 50% 100%`): a top
  anchor made tall below-fold blocks project ~19px wider than the phone
  viewport (visual overflow), the bottom anchor never exceeds layout.
  Hero Z-layers are desktop-only (hover-capable, ≥821px, motion-ok) so
  phones keep the calm static stack. Start-panel picker mascots flip
  too, and buttons press with scale.
- **Gating (both surfaces)**: tilt/parallax/flips require fine pointer +
  no-preference motion; flips additionally require `hover: hover`.
  Reduced-motion users get fully static faces and no tilt (tested).

### Evidence (executed this run)
- Browser probes: crew tile tilt `perspective(950px) rotateX(1.6deg)
  rotateY(2.24deg)` with badge computed `matrix3d(-1, …)` after flip;
  expert card tilt + `ef-work` at -1 (pose front); hero h1 computed
  translateZ 46px inside preserve-3d, parallax inline transform live;
  reduced-motion context leaves stat-card transform empty.
- Screenshots (visually verified): `w16-dash-tilt.png` (Shield tile
  tilted, glare, work portrait showing), `w16-hero.png`,
  `w16-expert-final.png` (Shield card tilted, pose flipped in).
- Suites: API **266/266** (unchanged backend); browser **80/80** — 7 new
  wave-16 checks (tilt on/off incl. reduced-motion, both flips, hero
  depth + parallax). Two test-authoring bugs found and fixed along the
  way: the matrix parser counted the `3` in `matrix3d`, and the phone
  overflow regression from the reveal fold (fixed by the bottom anchor,
  not by relaxing the check). One concurrent-suite run crashed the
  browser harness on a networkidle timeout under CPU contention; rerun
  alone it is clean — the suites should not be run simultaneously.

## Addendum 23 — Wave 17: tested end-to-end on real, big codebases

The whole app was run, unmodified, against three real public repositories:
pallets/flask (236 files), tiangolo/full-stack-fastapi-template (252 files)
and django/django (7,135 files, 46.7MB unpacked). Upload, generic engine
pass, the 13-agent pipeline, sandbox red team / chaos shelling, report
generation and the dashboard were all exercised for real. Three honest
defects surfaced and were fixed; everything else behaved as designed.

- **Sandbox boot could not find nested apps (fixed).** The red-team harness
  imported entrypoints by bare file stem, which only works at a repo root.
  Flask's tutorial `flaskr` (an app-factory package) and the template's
  `backend/app/main.py` both failed with `ModuleNotFoundError`. Entrypoints
  now resolve to per-ancestor `(sys.path prefix, dotted module)` candidates
  (`redteam._entry_candidates`), `__init__.py` files defining `create_app()`
  count as entrypoints, and the harness tries each candidate until one
  yields an app object. Result: Flask's tutorial app now **boots in the
  sandbox** — 8 probes journalled, 3 exploits proved, 2 suspected, plus 3
  chaos hits, all recorded as live evidence findings. The FastAPI template
  still cannot boot in this sandbox: it uses Python 3.14's parenthese-less
  multi-exception `except A, B:` syntax and the sandbox interpreter is 3.11
  (`SyntaxError`, reported honestly in the stage log). Django is framework
  code with no bootable app entrypoint, also reported honestly.
- **Report generation re-scanned the whole tree (fixed).** `build_report`
  re-ran the legal, UI, AI-slop, local-model and test reviews that the
  pipeline stages had just computed. On Django that duplicate pass cost
  92.13s of the 254s run. The pipeline now hands its review outputs to the
  report stage (`reviews=`), with focus gating unchanged; standalone report
  builds still compute everything themselves. Django re-run: report stage
  **92.13s → 0.1s**, meters identical (security 0 · legal 60 · ai_slop 5 ·
  test 53 · overall 42).
- **Findings first recorded by the generic engine pass carried no
  provenance (fixed).** When a pipeline agent claimed such a finding,
  attribution set agent/category but left `source`, `confidence`,
  `code_locations`, `proof` and `run_at` missing (521 of Django's 826
  findings). `_merge_findings` now backfills those fields from the claiming
  agent's shaped copy, and `_engine_finding_to_chat` honours an engine's own
  `source` (`rule`, `lens`, …) instead of always flattening to `agent`.
  Django after re-run: 24 of 826 still source-less — generic findings no
  agent ever claimed, still verified like the rest.

### What the big-app scans actually found (first run, before fixes)
- **Flask** — 222 findings in 16.1s: 3 critical, 23 high. Dashboard must
  always read clean; secrets-in-upload and template-injection leads are
  real signals in example code.
- **FastAPI template** — 264 findings in 16.1s: 5 critical, 72 high,
  including a shipped `.env` with secrets and plaintext password comparison.
- **Django** — 826 findings in 254s (215s on re-run with the report fix):
  56 critical, 295 high — mostly framework/test-fixture patterns and CI
  script-injection warnings. That is the honest static-analysis answer for
  a 7k-file framework repo: useful leads, plenty of noise in test code.
- **Security meter = 0 and overall score = 0 on all three** is the formula
  working as specified (100 minus weighted open findings: critical 12,
  high 7, medium 3, low 1), not a bug: any codebase with ≥9 criticals or a
  few dozen highs floors at 0. The dashboard donut showed 1,317 findings,
  882 open, 454 critical/high — all live counts (screenshot
  `.shots/w17-dash-big.png`, `.shots/w17-dash-donut.png`).

### Evidence (executed this run)
- Suites: API **270/270** (266 + 4 new wave-17 checks for entrypoint
  candidates and factory-package detection); integrated run with the
  browser suite **350/350**. The browser section is load-sensitive (two
  earlier integrated attempts timed out at its 600s cap while autopilot
  passes from suite chats competed for CPU; a fresh-server run passed
  80/80 cleanly, and the final integrated run passed 350/350).
- Live verification on Django: report-generation 92.13s → 0.1s with
  identical meters; source-less findings 521 → 24; Flask sandbox boot
  `booted=True kind=flask probes=8 proved=3 suspected=2`, chaos_hits=3.

## Addendum 24 — Wave 18: 27 new animations across console and landing

A dedicated motion wave: 17 new keyframe animations in the app console and
8 on the landing (25 total), plus a JS launch-score tween and a
scroll-shadow transition — applied across 30 surfaces. Entrance effects use
backwards fill so they never fight the wave-16 tilt transforms, and every
loop collapses under the existing global reduced-motion rule (verified:
brand-mark bob computes to 1e-05s/1 iteration under reduced motion).

- **Console entrances**: severity/meter/verification/category rows slide
  in staggered; the needs-attention and recent-scan lists slide in from
  the right; finding cards unfold with a slight rotateX, staggered;
  activity rows and agent minis rise in; tool chips pop in with overshoot;
  cadence bars grow from the baseline left-to-right; completed checklist
  ticks bounce.
- **Console ambience**: a sheen keeps travelling across every filled bar;
  the severity donut sweeps its conic segments into place on each render
  (`@property --w18a`); critical badges breathe a soft red ring; the brand
  shield bobs gently; the upload progress bar carries moving barber
  stripes; stat values flash as fresh dashboard data lands.
- **Console feedback**: toasts now bounce in, and error toasts shake their
  way in; copy buttons pop when they copy; switching theme fades the whole
  console briefly.
- **Landing**: the hero flag, studio-mode and report-status dots beat;
  primary CTAs breathe a soft glow; jump arrows bob; the selected review
  agent's portrait pops; the dropzone pulses while a drag hovers it; desk
  index entries fade up in sequence; FAQs unfold when opened; the sticky
  header gains a shadow on scroll; and the sample launch score tweens
  0→84 the first time it scrolls into view, then pops.

### Evidence (executed this run)
- Targeted probe against the live big-app workspace: 31/31 computed-style
  checks (every animation above present with the right name/duration,
  donut conic gradient resolving, toast/copy/theme triggers firing,
  reduced-motion freezing loops on both surfaces).
- Suites: API **270/270**; browser **86/86** (80 existing + 6 new wave-18
  checks). The integrated `--browser` launcher timed out twice under
  sandbox CPU load (2 cores; `/api/stats` measured spiking to 17s under
  contention vs 0.45s idle, stalling page reloads) — the same script
  passes cleanly against a fresh test server; the three theme-reload
  checks now allow 60s for networkidle instead of 20s.
- Screenshots: `.shots/w18-dash.png` (mid-animation: stat flash, rows
  entering, probe toasts settled), `.shots/w18-findings.png`,
  `.shots/w18-landing.png`.

## Addendum 25 — Wave 19: 1,500 agents, 10,000 subagents, 48 new rules, pre-start MCQ, simple homepage

- **Catalogue**: the swarm roster is now exactly **1,500 agents** (941
  hand-written + 559 generated) and the subagent catalogue exactly
  **10,000** (1,114 + 8,886 generated), following the established wave-list
  pattern in `swarm_engine.py`. Generation is deterministic (stem × suffix
  name products with collision checks against the existing pool; lens
  sentences built from a 48-entry category-phrase table so every generated
  agent classifies into its intended `vuln_lenses` category, plus surface
  and angle axes). Subagents are data only — counted and assigned two per
  agent as before, but no database rows are created for them. The 7 starter
  agents and the 13-agent pipeline are untouched; `/api/stats` serves the
  new counts live and `ensure_specialists` spawns nothing (min category
  pool is 17).
- **Rules**: 48 new Shield rules in `local_engine.py` (392 → **440**):
  subprocess/urllib/debug-flag sinks, ORM and template SQL sinks, token
  handling (Math.random, random module, short session secrets), Go/Java/
  PHP/Ruby sinks, Dockerfile/Kubernetes/GitHub-Actions/Terraform
  misconfiguration, and more live-secret shapes (Slack, GitHub, SendGrid,
  DB connection strings). Every pattern was verified to fire on a
  representative snippet.
- **Pre-start MCQ**: for Overall (Merge) and Spark scans only, four tap-one
  questions (what the app does, who it's for, how it makes money, launch
  priority) now appear before Start — on the landing brief panel, the
  new-scan view, and the homepage workspace. Answers ride in the idea
  brief (`purpose`/`priority` are new stored keys; audience/monetisation
  fill the brief when left untyped), and Spark consumes `purpose` as the
  problem statement with its own priority check. Single-lane agents hide
  the questions entirely.
- **Homepage**: the dashboard now leads with one big, simple workspace —
  the landing page's agent picker upgraded (live catalogue chips: rules,
  swarm agents, subagents, lenses), a staging dropzone (files list with
  remove buttons; nothing uploads until Start), the MCQ step, and a single
  **Start test** button that creates the scan and loads the test interface
  (assistant view) with the run going. The two pickers (homepage +
  new-scan) stay in sync.
- **Overall re-test (timed)**: a deliberately flawed 8-file app (SQLi/XSS/
  eval/MD5/hardcoded secrets, missing privacy/terms/consent + tracking
  pixel, no tests worth the name, `python:latest` root Dockerfile +
  unpinned deps + branch-pinned CI, gradient/emoji/lorem design slop, and
  a brief with no competitors or differentiation) scanned in Overall mode
  with MCQ answers: **156 findings in 2.1s wall-clock** (0.63s pipeline)
  on this sandbox, with every lane firing — Shield: static + 10 red-team
  findings (several proved live against the booted app); Clause: 11 legal;
  Spark: 44 idea-validation; Loop: 3 chaos crashes + test-performance;
  Patch: 33 build-quality; Pixel: 11 AI-slop + 4 UI-review. (Timing scales
  with app size; the wave-17 Flask template app took ~16s.)

### Evidence (executed this run)
- Catalogue probe: 1,500/10,000 exact, generated names collision-free,
  every category phrase classifies to its intended category, all 48
  category pools non-empty, `roster_public()` serves 1,500.
- Suites: API **280/280** (10 new wave-19 checks); browser **98/98**
  (12 new: landing MCQ visibility per agent, homepage staging/remove/
  enable, MCQ show/hide by focus, Start test loads the interface, MCQ
  answers stored on the chat). Screenshots `.shots/w19-home.png`,
  `.shots/w19-landing-brief.png`.

## Addendum 26 — Wave 20: agents+subagents proven together (keyless), completion prompt, honest landing close, guest-leave wipe, server restart

The sandbox wiped `/tmp` between waves (venv + Chromium gone — the
"expired server"); the app was restarted on the system Python (the whole
app is stdlib-only) and is serving again on port 3000.

- **Agents + subagents working together during a task** — proven live on
  one chat with **no API key anywhere**: the 13-agent pipeline completed
  (49 findings across all lanes), then the swarm ran its keyless pass
  ("rules + deep analysis across the full roster", model=""): **42 tasks
  done, 0 errors, all 1,500 agents registered**, findings attributed to
  agents (rules-pass findings honestly carry agent 0), **34 distinct
  agents touched files**, 8 recorded findings. Category routing rotates
  across agents whose prompts carry their two catalogue subagents
  (`role_lens`), now asserted in the suite. Roster assertion updated
  478 → 1,500.
- **Completion prompt**: when a test finishes, the console now prompts —
  "Test complete", finding count, severity chips, scan seconds — with
  Open report / Download report / Keep reviewing. Fires once per finished
  run from both pollers (upload-triggered runs are now watched via
  `agent_run` in `startPolling`, not only the manual Run-agents path).
- **Honest landing close**: a final `#honest-final` section before the
  footer — "A clean scan is not a guarantee": even after the whole app is
  checked, something can still be wrong; read criticals yourself, keep
  your own tests/reviews, and the ship decision stays yours.
- **Guest leave = gone**: guests were already temp/memory-only, but
  leaving didn't clean up. Now `/api/guest/leave` wipes a guest's chats,
  uploads, run dirs and activity rows and expires the visitor cookie;
  the console sends it via `sendBeacon` on `pagehide` (guests only,
  accounts untouched) and clears the remembered-chat pointers. A 2-hour
  idle TTL sweep in `contexts.GUESTS` backstops missed beacons. Verified
  end-to-end over HTTP: guest chat 200 → leave `{guest_wiped: true}` →
  404 with a fresh identity.
- **No-API-key everything**: the keyless live run above (pipeline +
  swarm) plus a suite check (fresh account, no provider ever configured,
  full Overall completes with findings in ≥4 lanes). Also fixed a latent
  race found by the suite: Supabase config read-modify-write could be
  resurrected by a finishing auto-sync after disconnect — now serialized
  under an RLock in `supabase_backend` (the two disconnect checks are
  green again).

### Evidence (executed this run)
- Suites: API **288/288** (8 new wave-20 checks: guest sweep, guest-leave
  wipe, keyless Overall, swarm togetherness ×5). Browser checks added
  (completion prompt show/dismiss, guest pagehide wipe, honest section)
  but **not runnable in this sandbox**: the `/tmp` wipe removed Chromium
  and the browser download host is outside the egress allowlist
  (playwright-core installs from npm, the browser binary does not).
  Those checks will run wherever Chromium exists; everything they can
  reach server-side is covered by the API suite.
- Live keyless togetherness run (isolated server): pipeline completed
  0.37s/49 findings; swarm done, 42 tasks, 0 errors, 1,500 registered,
  `roster_count=1500`, `subagent_count=10000`.
- Restarted preview server verified over HTTP: landing honest section
  present, guest leave wipe 200→`guest_wiped:true`→404, `/api/stats`
  440 rules / 1,500 / 10,000 / 13.

---

## Addendum 27 — Wave 21: the app logo, 10 GB imports, 48 more rules, a bigger loophole test, production hardening

### What changed
- **The app logo is now everywhere.** The uploaded artwork (1254×1254)
  was resized to `static/logo.png` (512×512), `static/favicon.png`
  (192×192) and `static/apple-touch-icon.png` (180×180), and wired into
  the app shell sidebar brand mark, the landing header + footer brand
  marks, the guide, and the privacy/terms pages, plus `og:image` on the
  landing page. The old inline data-SVG favicons are gone.
- **File import is 10 GB.** `MAX_UPLOAD` 8 GiB → 10 GiB
  (`SMARTOAI_MAX_UPLOAD_BYTES` can override), UI copy updated, and
  `/api/stats` now reports `max_upload_bytes` (10,737,418,240). Because
  a 10 GB limit is only honest with the guards to match: a disk-space
  pre-check returns 507 before streaming starts instead of filling the
  disk mid-upload, and the handler socket timeout went 20s → 120s (20s
  aborted legitimate multi-GB uploads on slow links; 120s still stops a
  stalled/slowloris socket).
- **Production hardening from a self-scan of our own code.** Running
  `rule_scan` over our nine server modules produced 45 findings. Triage:
  the one real code fix was an unbounded connector stdout queue —
  now bounded (8,192 lines; the stderr buffer was already capped). The
  rest were false positives by design, verified by reading the code:
  our own SSRF denylist strings trip `metadata-endpoint-call`;
  placeholder-bound SQL and internal migration f-strings (code-controlled
  identifiers only) trip the SQL families; connector `install` strings
  are display hints (execution is argv-list `Popen`, no shell). Auth was
  verified sound: scrypt (N=16384, r=8, p=1, 16-byte salt,
  compare_digest), `secrets` tokens, HttpOnly/SameSite cookies,
  secret-masked error responses. Uploads already streamed to disk with
  zip-slip guards and unpack caps (300k files / 16 GiB).
- **48 more Shield rules: 440 → 488** (486 unique IDs; two pre-existing
  duplicate IDs from earlier waves were left untouched). Forty cover
  shapes no rule covered before: `os.exec`/`__import__`/`compile()` on
  caller input, `executescript` of caller SQL, `read_pickle`,
  requests without timeouts, JS `sendFile`/filesystem sinks, JWT
  `alg:none` signing, Handlebars `noEscape`, Go/Java/PHP/Ruby sinks,
  Kubernetes token automount, Docker `apk add` cache, GitHub Actions
  `write-all`/privileged triggers, unencrypted Terraform volumes, and
  more committed-secret shapes (npm/PyPI/Azure tokens, `sshpass -p`).
  Eight further rules came from the loophole run below (variable-form
  `urlopen`, literal `../` opens, `random.choice` token building,
  HMAC-SHA1, `==` on fetched secrets, `subprocess.getoutput`,
  SQL-text concatenation, credential dicts) — all eight verified to
  produce **zero** false positives on our own modules.
- **The other five fields got detectors too**, per the brief to focus
  beyond cybersecurity: Spark now flags unsourced billion-scale figures
  (`idea-unsourced-billion`) and bare superiority claims like "10x better
  than everyone" (`idea-superiority-claim`); the Tester lane flags
  vacuous tests — `assert True` and empty test bodies
  (`vacuous-test` signal). Both verified against planted fixtures and
  covered in the suite.

### The bigger deliberate-loophole test (executed)
A new fixture app (6 files, **52 planted mistakes** across all six
fields: 38 Shield, 4 Legal, 3 Idea, 3 Testing, 3 Look, 1 Build) was
scanned two ways, honestly:
- **Shield rule scan, line-exact: 36/38 Shield plants caught (95%).**
  The 2 misses: stdlib `ET.fromstring` on a request body (ElementTree
  does not resolve external entities — flagging it would be a false
  alarm) and a path join mediated by a variable assignment (needs
  dataflow analysis, not regex). Overall line-exact across all fields:
  37/52, because Legal/Idea/Testing/Look plants are lane-detector
  territory, not regex rules.
- **Full pipeline (keyless, isolated server): 151 findings**, every
  lane firing — static-analysis 72, build-quality 13, deep-review 10,
  test-performance 10 (incl. the planted `time.sleep`),
  idea-validation 9, legal 2, plus injection/secrets/crypto categories.
  Exact-line mapping through pipeline dedupe/attachment: 29/52 — the
  pipeline surfaces fewer exact lines than the raw scan but far more
  total coverage. Both numbers are reported because they measure
  different things.
- **Together-work (Tester pressure-test + Spark research):** the 1,500
  swarm agents worked the same tree concurrently, keyless
  (`model=""`): done, 38 agents touched files, 21 produced findings,
  45 swarm findings across 16 distinct agents; the 13 pipeline agents
  all ran on the same chat, Spark/idea-validation included.
- Remaining honest misses, deliberately not regexed: price plausibility
  (judgement, not pattern), markup-shaped plants written as strings
  inside Python files (the Look lane scans markup files), and
  legal absence-of-feature plants (flagged at app level, not line level).

### Evidence (executed this run)
- Suites: API **295/295** (7 new wave-21 checks: 10 GB stats, logo/
  favicon/touch-icon served as PNG, app shell logo + "up to 10 GB" with
  no 8 GB remnants, landing logo + og:image, Spark lane detectors,
  Tester vacuous-test detector, gap rules firing; the two older
  `rules == 440` assertions updated to 488). Browser checks from wave
  20 remain written-but-unrun: this sandbox has no Chromium and the
  browser download host is outside the egress allowlist.
- Live server (restarted on wave-21 code, port 3000): `/api/stats`
  488 rules / 1,500 swarm agents / 10,000 subagents /
  `max_upload_bytes=10737418240`; `/logo.png`, `/favicon.png`,
  `/apple-touch-icon.png` all 200 image/png; app shell references the
  logo and "up to 10 GB".

---

## Addendum 28 — Wave 22: faster scans, a 3D verdict with field marks, the standalone fix prompt, gap rules

### What changed
- **Faster scans, proven identical.** `rule_scan` used to run all 488
  regexes over every file and count newlines per match. Now: a
  conservative literal prefilter (AND-of-OR mandatory-literal groups
  extracted from each pattern — group-aware, so `(?:get|post)`-style
  patterns are covered too) skips any rule that provably cannot match,
  extension buckets skip irrelevant rules, and line numbers come from a
  bisect over precomputed line starts. Coverage 492/505 rules. Measured
  on this repo's own tree (49 files, an adversarial corpus full of
  rule-shaped strings): **11.13s → 6.20s (1.8×) with byte-identical
  findings**; equivalence is asserted in the suite (prefiltered vs
  unfiltered scan compared on a temp corpus) and was verified offline
  on the loophole app + own tree before shipping. On typical user code
  (literals absent) the skip rate is far higher than on our own
  rule-dense tree.
- **More powerful: 505 rules** (503 unique; the two pre-existing
  duplicate IDs untouched). 17 verified-absent shapes added: Django
  `ALLOWED_HOSTS=["*"]`, ElementTree `fromstring` on request bodies,
  `open()` on variable-joined paths, `.format()`-built SQL, secrets
  printed/logged, Terraform RDS `publicly_accessible`, IAM `Action:"*"`,
  plaintext DB passwords in compose files, major-version-only GitHub
  Action pins, PHP `include $_…`, ERB built from params, Slack webhook
  URLs, C `strcpy/sprintf/gets…`, `COPY .env` into images, k8s
  `:latest` images, client-side Supabase service-role keys, and
  `System.Random` tokens. (A `php-create-function` addition was dropped
  as a duplicate of an existing rule; `verify=False` was already
  covered generically.) Risky patterns were FP-checked against our own
  modules: zero hits on server code.
- **Field marks: does the app score good or bad in each field?** New
  `scorecard.py` + `GET /api/chats/<id>/scores`: every field starts at
  100 and deducts per finding (critical×8, high×4, medium×1.5, low×0.5);
  grades A–F and verdicts (Excellent/Good/Fair/Poor/Critical, or
  "No findings") per field; overall = 60% field-average + 40%
  weakest-field, so one burning field can't be averaged away. The
  Findings view now shows a scorecard (overall mark, six field cards
  with counts, the formula in plain text). On the wave-21 loophole app
  (151 findings): Shield 0/F, Legal 98/A, Spark 87/B, Testing 93/A,
  Build 85/B, Pixel 100 (no findings recorded), overall 46/F — the
  marks say plainly where that app is bad.
- **The standalone prompt.** `GET /api/chats/<id>/fix-prompt` returns one
  self-contained prompt: overall + field scores, fix-job rules (fix
  code not tests, preserve behaviour, test every fix, explain false
  positives instead of changing correct code), and every finding
  grouped by field with file:line, CWE, what it is and how to fix it
  (capped at 250 findings with a truncation note). The lib accounts
  for the loophole app: 42,675 chars covering all 151.
- **3D verdict on completion.** When a scan finishes, the wave-20
  completion modal now unhides *beneath* a verdict overlay: a real-time
  3D armillary of six coloured field rings (pure canvas projection, no
  assets — ring size/brightness encode each field's score) rotating
  around the overall percentage counting up, with grade, verdict and
  six field chips. Buttons: **Copy the full fix prompt**, **See field
  marks** (jumps to the scorecard), **Keep reviewing** (dismisses the
  verdict back onto the completion modal). Auto-dismisses after 10s;
  Esc dismisses; `prefers-reduced-motion` gets a single static frame
  and instant numbers. The scorecard header can replay it ("3D verdict").

### Evidence (executed this run)
- Suites: API **301/301** (6 new wave-22 checks: 505 rules, scoring
  arithmetic, prefilter≡unfiltered equivalence, new TF rule firing,
  scores endpoint shape on a real scanned chat, fix-prompt contents).
  Browser checks added (verdict overlay shows, % mark renders, six
  field chips, dismiss returns to the completion prompt, six score
  cards in Findings) — **not runnable here** (no Chromium in sandbox,
  as in waves 20–21); JS syntax-checked, and the wave-20 done-modal
  flow they wait on is preserved underneath the overlay.
- Benchmarks: own-tree `rule_scan` 11.13s → 6.20s, findings identical
  (217/217 excluding the edited file itself; loophole app identical).
- Live server restarted on wave-22 code: `/api/stats` 505 rules /
  10 GiB cap; scores endpoint 404s cleanly for unknown chats; verdict
  overlay + scorecard markup served.

---

## Addendum 29 — Wave 23: nothing faked anywhere + other-field gap filling

### The honesty audit (executed, findings fixed)
User directive: *nothing in the app — scans or anything else — may be
faked or seeded.* Full audit of the seeded/fake surface:
- **Seeding: already clean.** `store.ensure_seed` is a retired no-op
  (starter workspace removed in an earlier wave by request); visitors/
  visits/ratings/tasks counters are real DB aggregates; the stats
  endpoint computes rules/lenses/lane counts **live** from the engines
  (`check_count()` per lane, roster lengths, rule count) — comment in
  code says so and the code does it. The local source model is a real
  deterministic analysis (taint spread, duplicated-block shingles,
  entropy) computed from the upload. Sandbox proofs really execute
  throwaway programs in subprocesses and report `skipped` when a
  runtime is missing. Fixer statuses are `manual` (suggestions, never
  silently “verified”). No testimonials, ratings display, demo
  accounts, lorem ipsum or placeholder findings exist.
- **Found fake/stale and fixed:** the landing page still claimed
  “440 rules” (real: 505→506) in the meta description, hero fallback,
  three count-up stats and the principles paragraph — frozen numbers
  that drifted as rules were added. Most counters were already bound
  to `/api/stats` by JS; the meta/principle text was not. Now: no-JS
  fallbacks carry today's true values, the meta description is
  count-free, and the principle sentence uses new `data-live` spans
  the landing JS fills from `/api/stats` — so the numbers **cannot**
  silently go stale again. A suite check fetches the live landing and
  asserts the stale strings are gone.
- **Capability overclaims corrected:** landing/guide claimed Shield
  “boots a sealed copy of your app and attacks the running code …
  on loopback”. Reality: proofs reproduce the dangerous *pattern* in
  isolated temp subprocesses (no network, no access to the uploaded
  project), and probe requests only fire against a live URL the user
  provides. Copy now says exactly that (expert card, sandbox note,
  FAQ, “proven” → “reproduced”). “10,000 subagents that fan out” →
  truthful catalogue language (each specialist backed by the
  10,000-entry subagent catalogue supplying its working lenses — the
  wave-19 design). “TEST SIGNALS + LIVE CHAOS” → “TEST SIGNALS”
  (the lane is static signals, not live chaos execution). Timing copy
  softened to match measured runs (~a second or two on the test app;
  the run screen always shows the real clock).

### Other-field improvements + gap filling (all verified firing)
- **Legal (+3 → 123 checks):** `legal-processors-undisclosed`
  (tracking SDKs present but no processors/subprocessors disclosure),
  `legal-terms-undated` (terms/privacy text with no last-updated
  date), `legal-ai-undisclosed` (AI/chatbot usage with no user-facing
  AI disclosure — distinct from the existing data-minimisation check).
  Each emits exactly one verdict per review so `check_count()` stays
  truthful.
- **Spark/Idea (+2 → 60):** `idea-no-analytics` (no measurement
  instrumentation anywhere — the idea cannot be validated),
  `idea-monetisation-unbacked` (pricing/monetisation language with no
  payment integration).
- **Testing (+1 → 88):** `retry-masking` signal (jest/vitest/playwright
  retries, pytest-rerunfailures, flaky flags — failures retried into
  hiding). A planned snapshot-ratio signal was dropped as a duplicate
  of the existing `snapshot-heavy-tests`.
- **Build (+2, catalogue 58):** `build-floating-deps` (`latest`/`*`
  deps, ≥3 unpinned bare requirements), `build-docker-copy-order`
  (full-context COPY before dependency install busts layer caching).
- **Pixel (+2 → 14 UI checks):** `favicon-present`,
  `zoom-not-disabled` (viewport denies pinch zoom — WCAG failure).
- **Shield (+1 → 506 rules):** `go-http-dir-userroot` — Go's
  `http.Dir(variable)` was the one static-root shape without a rule
  (express/Django/Python analogues already covered).

### Evidence (executed this run)
- Suites: API **309/309** (8 new wave-23 checks: landing honesty ×3
  live-fetched, Legal/Testing/Build/Pixel gap checks on planted
  fixtures, Go rule firing; stale exact-count assertions updated to
  the measured-live values — rules 506, legal 123). The pre-existing
  wave-13 exact-count check was the only failure on first run and was
  updated to the new measured counts (legal 123).
- Live verification after restart: `/api/stats` rules=506,
  legal=123, idea=60, test=88, build=58, slop=100, lenses=48,
  swarm=1500/10000; fetched landing contains zero stale claims and
  the live-bound spans.

---

## Addendum 30 — Wave 24: production-ready publish pass

Final wave. Goal: make the app publishable — a real visitor counter on the
landing page that counts *every* visit, stronger scanners in every lane,
research-capable swarm agents, and a repository README that describes this
app instead of the upstream project it was built on.

### The landing counter is real, and now complete

The `visitors`/`visits` tables and `/api/stats` were already database-backed;
the gap was recording: guest page views were explicitly *not* recorded, `/app`
was excluded from the counting condition, and `/guide`/`/privacy`/`/terms`
bypassed counting routes entirely. Fixes:

- `_serve()` — the single funnel for every HTML page (landing, console,
  guide, privacy, terms) — now records one visit per page view, guests
  included, minting the visitor cookie when absent. Clearing
  `_pending_vid` (and pre-seeding the cookie list) prevents `_with_vid`
  from recording a second count for signed-in users.
- `_static()` counts HTML documents served directly (but not assets) and
  now returns `Cache-Control: public, max-age=3600` for non-HTML assets
  while pages keep `no-cache` revalidation. ETag/304 behaviour unchanged;
  a minted visitor cookie is still set on 304 responses.
- Landing footer shows `Page visits recorded: N · Browsers seen: M` from
  `/api/stats` (`data-live` spans + `landing.js` binding) — the same
  live-bound pattern wave 23 established for every other number.
- `APP_VERSION = "1.0.0"` surfaced on `/api/stats` and in the existing
  `/healthz` payload; `static/robots.txt` allows crawling but discloses
  no API surface (`Disallow: /api/`).

Live-verified against the running server: a fresh cookie jar viewing
`/`, `/`, `/app`, `/guide`, `/privacy` moved the counters by exactly
+5 visits / +1 visitor; a repeat view +1/+0; a CSS asset +0/+0.

### Every lane gained checks (each fixture-verified firing)

- **Legal (+2 → 125):** `legal-retention-period` (issue when personal
  data is collected but no retention/deletion period is stated),
  `legal-rights-channel` (needs-review when no access/deletion/export
  route for users is described). Exactly one verdict each per review.
- **Spark/Idea (+1 → 61):** `idea-no-feedback-channel` (issue; no
  support/feedback route anywhere), `idea-competitor-parity`
  (needs-review; competitors named but no differentiation evidenced).
  (Wave 23's `idea-no-analytics`/`idea-monetisation-unbacked` remain.)
- **Testing (+1 → 89):** `mega-test-file` (>800-line test file). A
  planned time-bomb-dates signal was dropped: it duplicated the existing
  `hardcoded-dates-without-freeze`.
- **Build (+2 catalogue, empty-tree count stays 58):**
  `build-no-typecheck` (TypeScript sources, no tsconfig) and
  `build-docker-no-healthcheck` (Dockerfile without HEALTHCHECK).
- **Pixel (+1 → 15 UI checks; slop → 101):** `touch-target-size`
  (interactive elements sized under 40px) and the slop lens's new
  `emoji-led-heading` signal. A planned placeholder-image signal was
  dropped as a duplicate of the existing `placeholder-images`.
- **Shield (+8 → 514 rules):** `py-wtf-csrf-off`,
  `py-django-cors-allow-all`, `py-aiohttp-ssl-off`,
  `generic-db-uri-password`, `java-jpa-native-concat`,
  `php-pdo-exec-var`, `rb-ar-interp-sql`, `cs-ef-fromsqlraw-interp`.
  Verified zero hits from the new rules on the app's own code.
- **Swarm lenses:** two new `supply-chain` checks — dependencies pinned
  to `"latest"` and git dependencies fetched from moving refs. (A
  curl|sh check turned out to duplicate the existing cloud-config lens
  and was removed; the original four supply-chain checks are intact —
  an early patch attempt overwrote them and was repaired before commit.)

### Swarm research tasks

`plan()` now queues one `research:<category>` task per lens category
present anywhere in the upload (keyless mode). Per-chunk tasks are
capped per file (`LENS_TASKS_PER_CHUNK`), so categories beyond the cap
previously never ran on some files; a research task makes the acting
specialist sweep *every* file the category covers, chunk by chunk, in
`run_task()`. `save_finding` dedupes by chat+path+line, so sweeps never
double-report; sweeps are capped at 5× the per-task finding cap and
report truncation honestly in the task note.

### Repository presentation

Root `README.md` rewritten: it previously was the upstream Strix
project's README (strix.ai branding, PyPI/Discord badges). The new
README documents this app — quick start (stdlib-only, nothing to
install), the six lanes with live counts, swarm + research tasks,
configuration env vars, production notes (HTTPS proxy, `/healthz`,
counter behaviour), tests, and layout — and notes the upstream codebase
the project was built on.

### Evidence (executed this run)

- Suites: API **323/323** (14 new wave-24 checks: exact visitor-count
  deltas for a fresh guest browser, `/healthz` version, landing counter
  markup + JS binding, all lane fixtures above, the eight Shield rules,
  supply-chain lens checks, and swarm research tasks completing —
  verified in the `swarm_tasks` table; stale exact-count assertions
  updated rules 506→514, legal 123→125). Browser tests remain
  written-but-unrun (no Chromium in this sandbox).
- Live verification after restart: `/healthz` returns
  `{"ok": true, "version": "1.0.0", ...}`; `/api/stats` rules=514,
  legal=125, idea=61, test=89, build=58, slop=101, lenses=48,
  swarm=1500/10000; visitor deltas exactly as described above.
