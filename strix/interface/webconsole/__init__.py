"""Strix web console: a chat interface over the Strix agent engine.

This package adds a browser client to the same engine the CLI and the Go TUI
drive. It is not a mock and not a demo: every scan launched here runs the real
``run_strix_scan`` pipeline (agents, tools, sandbox, findings, reports), and the
chat transcript is the engine's own event stream.

Entry point::

    strix web --port 3000

Modules:
    server       - stdlib HTTP + SSE server, static bundle, API routes
    controller   - scan lifecycle, per-browser sessions, engine commands
    launch       - builds a real ``argparse.Namespace`` scan request
    runtime      - the async scan runtime (local or Docker sandbox backend)
    modelcheck   - provider preflight and the model-catalog endpoint

The prebuilt HTML/JS bundle lives under ``static/`` and is served by ``server``;
its source lives under ``frontend/``.
"""

from __future__ import annotations


__all__ = ["controller", "launch", "modelcheck", "runtime", "server"]
