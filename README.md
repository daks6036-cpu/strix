# SmartoAI — Smartoai.code security review console

An AI-assisted code review platform: upload a codebase (zip or folder) and get a
real, executed scan across six lanes — **Shield** (security), **Legal**,
**Spark** (idea/product), **Testing**, **Build**, and **Pixel** (UI/AI-slop) —
with a per-field scorecard, a 3D verdict screen, concrete findings with fixes,
and a standalone fix prompt you can hand to any coding assistant.

Everything the app reports is computed live from the code you upload and the
database it runs on: rule counts, agent roster size, visitor totals and test
counts are bound to `/api/stats` at runtime, never typed into the page.

## Quick start

Requires **Python 3.10+**. The server uses only the standard library — there is
nothing to `pip install`.

```bash
python3 preview/app/server.py --port 3000
```

Then open <http://localhost:3000>. The landing page shows live totals
(including the real, database-backed page-visit counter in the footer);
`/app` opens the console.

Health check for deployments: `GET /healthz` → `{"ok": true, "version": "1.0.0"}`.

## What a scan does

| Lane | What it checks |
| --- | --- |
| **Shield** | 514 regex security rules (injection, secrets, crypto, SSRF, cloud config, supply-chain, …) plus 48 vulnerability lenses run by the swarm; sandbox subprocess proofs in temp directories where a runtime is available |
| **Legal** | 125 privacy/terms/compliance checks (processors, retention periods, user-rights channels, AI disclosure, …) |
| **Spark** | 61 product/idea checks (demand evidence, monetisation backing, feedback channels, differentiation, analytics, …) |
| **Testing** | 89 test-quality signals (coverage shape, flaky patterns, mega-files, clock dependence, snapshot abuse, …) |
| **Build** | 58 build/CI/Docker checks (lockfiles, floating deps, HEALTHCHECK, typechecking, …) |
| **Pixel** | 101 AI-slop signals plus 15 UI checks (placeholder copy/images, emoji-led headings, touch-target sizes, zoom blocking, …) |

Finishing a scan shows a **scorecard**: a percentage and A–F grade per field,
plus an overall score (60% mean of the fields + 40% weakest field). The app
also generates a complete standalone fix prompt covering every finding.

### The swarm

A 1,500-agent roster with a 10,000-subagent catalogue reviews your code in
parallel. Keyless mode (no API key) runs the deterministic lenses plus
subagent focus checks; with your own OpenAI-compatible API key, agents use the
model. Wave 24 added **cross-tree research tasks**: one specialist sweep per
lens category across every file it covers, so categories the per-chunk task
cap would otherwise skip still get fully reviewed.

## Configuration

All settings are environment variables. The `SMARTOAI_` prefix is preferred;
the legacy `VIGIL_` prefix is still accepted.

| Variable | Default | Purpose |
| --- | --- | --- |
| `SMARTOAI_DATA_DIR` | `./data` next to the app | SQLite database + uploads |
| `SMARTOAI_MAX_UPLOAD_BYTES` | 10 GiB | Upload size ceiling (also guarded by free-disk checks) |
| `SMARTOAI_PUBLIC_URL` | unset | Public base URL behind a proxy |
| `SMARTOAI_TRUST_PROXY` | unset | Honour `X-Forwarded-*` when behind a trusted proxy |
| `SMARTOAI_ALLOW_PRIVATE_UPSTREAM` | unset | Allow model endpoints on private addresses |
| `SMARTOAI_AUTOPILOT` | on | Set `0` to disable the background autopilot loop |
| `SMARTOAI_MAX_CHATS` / `SMARTOAI_MAX_SWARMS` / `SMARTOAI_SWARM_MAX` | built-in | Concurrency ceilings |
| `SMARTOAI_MAX_TASKS` | 200,000 | Swarm task ceiling per scan |

## Production notes

- Run behind HTTPS (the app sets HSTS and a strict CSP automatically when it
  sees HTTPS or `X-Forwarded-Proto: https` from a trusted proxy).
- Put it behind a reverse proxy and set `SMARTOAI_PUBLIC_URL` +
  `SMARTOAI_TRUST_PROXY=1` for correct absolute URLs.
- Point your load balancer / uptime monitor at `/healthz`.
- Every page view (landing, app, guide, legal pages — guests included) is
  counted once per browser in the `visitors`/`visits` tables; the landing
  footer counter displays those real totals.
- Static pages revalidate every load; other static assets cache for one hour.

## Tests

```bash
python3 preview/app/tests/run_tests.py
```

The suite (300+ executed checks) starts its own throwaway server on a spare
port with a temporary data directory, so it never touches live data. Exit code
is 0 only when every check passes. Browser tests
(`tests/browser_tests.js`) additionally need a Chromium/Playwright install.

## Layout

- `preview/app/` — the SmartoAI console (server, engines, swarm, store, UI)
  - `server.py` — HTTP server + all routes
  - `local_engine.py` — 514 Shield rules with a literal prefilter
  - `vuln_lenses.py` — 48 swarm review lenses
  - `legal_review.py`, `idea_review.py`, `test_review.py`, `build_review.py`,
    `ui_review.py`, `slop_review.py` — the per-lane scanners
  - `swarm_engine.py` — agent roster, planner, research tasks
  - `store.py` — SQLite store (users, chats, findings, visitors)
  - `static/` — landing page, console UI, guide/legal pages
  - `tests/` — executed test suite
  - `IMPLEMENTATION_REPORT.md` — wave-by-wave engineering log
- The rest of this repository is the upstream [Strix](https://github.com/usestrix/strix)
  open-source codebase this project was built on.

## License

Apache-2.0 — see [LICENSE](LICENSE).
