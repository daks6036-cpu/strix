# Strix web console

A browser chat interface over the local Strix scan engine.

```
strix web --port 3000
```

Open the printed URL. The first message starts a scan; messages after that go to
the running lead agent. Findings, agent activity, tool calls and the report
appear in the transcript as the engine records them.

This is the same engine the CLI and the TUI drive — `run_strix_scan`, the agent
graph, the sandbox, tool approvals, findings and the report writer. Nothing in
the console re-implements or simulates scan behaviour; it projects the engine's
own event stream.

## How it fits together

| Piece | What it does |
| --- | --- |
| `server.py` | stdlib `ThreadingHTTPServer` + SSE. One asyncio *engine loop* runs every scan; HTTP requests marshal onto it with `run_coroutine_threadsafe`. |
| `controller.py` | Chat sessions, the run history, and the command dispatcher (`chat.send`, `scan.stop`, `approval.decide`, …). |
| `runtime.py` | One scan's real runtime: `AgentCoordinator`, `ReportState`, `TuiLiveView`, and the `run_strix_scan` task. Mirrors the TUI's wiring. |
| `launch.py` | Turns a chat turn into the `argparse.Namespace` that `prepare_run`/`run_strix_scan` expect, so target inference, repo cloning, diff scope and `run.json` are identical to a CLI launch. |
| `local_backend.py` | A Docker-less sandbox backend (`unix_local`) registered through `strix.runtime.backends.register_backend`. |
| `modelcheck.py` | Model configuration and the real provider preflight the engine uses. |
| `frontend/` | The chat UI source (React + Vite). The built bundle in `static/` is what ships. |

### The chat model

- **First message = the scan request.** Targets are taken from the composer or,
  if absent, inferred from the message (`https://…`, `host.tld`, `10.0.0.5`,
  `./path`). They are passed to the engine explicitly and also named in the
  instruction so the typed scope and the tested scope agree.
- **Later messages = steering.** While agents run, a message is delivered to the
  root agent through `AgentCoordinator.send`, exactly like the TUI's steering
  path, and is recorded in the transcript.
- **After the scan finishes**, the next message starts a new scan.

## Sandbox backends

`STRIX_RUNTIME_BACKEND` picks the sandbox. Without it, the console uses Docker
when a daemon answers and falls back to `unix_local` otherwise; the active
choice is shown in the sidebar and in `strix web` output.

- **docker** — the full Kali image with the pentesting toolset and the Caido
  interception proxy. Use this for live web targets.
- **unix_local** — runs commands on the host inside an isolated temporary
  workspace, with local sources copied in. Intended for code review on a machine
  without Docker; it runs as your user with your user's tools, so do not point it
  at untrusted targets.

## Model configuration

The console reads the same settings as the CLI: `STRIX_LLM`, `LLM_API_KEY`,
`LLM_API_BASE`, `STRIX_API_TYPE`. You can also set them from the UI, which sends
one real request through the engine's preflight to verify the route. A key
entered in the UI is held in the server process only and is never written to
disk or sent back to the browser.

```bash
export STRIX_LLM="openrouter/z-ai/glm-5.3"
export LLM_API_KEY="…"
strix web --port 3000
```

## Access control

By default the console trusts whoever reaches the port — it is meant for a
local, single-operator session. To require a token:

```bash
strix web --auth            # generates a token and prints an authorised link
```

Presenting that link mints an HttpOnly, SameSite=Strict cookie; without it the
API answers `403`. `--token`/`STRIX_CONSOLE_TOKEN` supplies your own.

## Development

```bash
cd strix/interface/webconsole/frontend
npm ci
npm run dev        # proxies /api and /events to a console on :3000
npm run typecheck
make web-build     # rebuild static/ (commit the output)
```

## Python 3.11 compatibility shim

Strix targets Python 3.12. Where the console is served on an environment that
only provides 3.11 and cannot download a newer interpreter, three Strix tool
modules and two installed dependencies use 3.12-only syntax and cannot be
imported. `_py311_compat.py` rewrites exactly those files in place and reports
what it changed:

```bash
python -m strix.interface.webconsole._py311_compat --check
python -m strix.interface.webconsole._py311_compat --apply
```

It is a development aid, not part of the product; on 3.12+ it does nothing.
