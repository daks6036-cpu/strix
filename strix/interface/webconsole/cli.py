"""``strix web``: serve the chat console over HTTP."""

from __future__ import annotations

import argparse
import contextlib
import logging
import os
import signal
import threading
from pathlib import Path


logger = logging.getLogger(__name__)


def run_web(argv: list[str]) -> None:
    parser = argparse.ArgumentParser(
        prog="strix web",
        description=(
            "Serve the Strix web console: a chat interface over the local scan engine. "
            "Scans run on this machine with the model configured for Strix."
        ),
    )
    parser.add_argument("--host", default="0.0.0.0", help="Interface to bind (default: 0.0.0.0).")
    parser.add_argument(
        "--port",
        type=int,
        default=int(os.environ.get("PORT", "3000")),
        help="Port to serve on (default: $PORT or 3000; 0 picks a free port).",
    )
    parser.add_argument(
        "--token",
        default=os.environ.get("STRIX_CONSOLE_TOKEN") or None,
        help="Require this access token (env: STRIX_CONSOLE_TOKEN). Generated if "
        "--auth is passed without one.",
    )
    parser.add_argument(
        "--auth",
        action="store_true",
        help="Require a generated access token: only a link carrying it can drive scans.",
    )
    parser.add_argument(
        "--open",
        action="store_true",
        help="Open the console in the default browser after it starts.",
    )
    parser.add_argument(
        "--workdir",
        default=None,
        help="Directory holding strix_runs/ (default: the current directory).",
    )
    args = parser.parse_args(argv)

    # The console writes run records and reads the runs directory relative to the
    # process working directory, exactly like the CLI does.
    if args.workdir:
        target = Path(args.workdir).expanduser().resolve()
        if not target.is_dir():
            parser.error(f"--workdir is not a directory: {args.workdir}")
        os.chdir(target)

    token = args.token
    if args.auth and not token:
        import secrets

        token = secrets.token_urlsafe(24)

    from rich.console import Console as RichConsole

    from strix.interface.webconsole import modelcheck
    from strix.interface.webconsole.server import (
        authorized_url,
        bundle_dir,
        bundle_is_built,
        open_console_browser,
        serve,
    )

    console = RichConsole()
    if not bundle_is_built():
        console.print(
            "[bold red]The web console bundle is not built.[/]\n"
            f"Expected [cyan]{bundle_dir() / 'index.html'}[/].\n"
            "Build it with: [cyan]cd strix/interface/webconsole/frontend[/] "
            "then [cyan]npm ci && npm run build[/]"
        )
        raise SystemExit(1)

    status = modelcheck.model_status()
    if not status["model"]:
        console.print(
            "[bold yellow]No model is configured yet.[/] The console will start and let you "
            "pick one, but scans need [cyan]STRIX_LLM[/] and [cyan]LLM_API_KEY[/]."
        )

    httpd, url, token = serve(host=args.host, port=args.port, token=token)
    state = httpd.strix_state  # type: ignore[attr-defined]

    shown = url.replace("0.0.0.0", _display_host())
    link = authorized_url(shown, token)
    console.print()
    console.print("[bold]Strix web console[/]")
    console.print(f"  Serving on [#60a5fa]{link}[/]", soft_wrap=True)
    if token:
        console.print("[dim]The token in that link authorizes a browser to launch scans.[/]")
    console.print(
        f"[dim]Sandbox backend: {state.console.backend} · runs: {Path.cwd() / 'strix_runs'}[/]"
    )
    console.print("[dim]Press Ctrl-C to stop the console.[/]")
    console.print()

    if args.open:
        open_console_browser(shown, token)

    stop_event = threading.Event()

    def _handle_signal(signum: int, _frame: object) -> None:
        logger.info("Received signal %s; shutting down", signum)
        stop_event.set()

    for signum in (signal.SIGINT, signal.SIGTERM):
        # Not on the main thread (embedded use) raises here; shutdown then falls
        # back to the server's own stop.
        with contextlib.suppress(ValueError, OSError):
            signal.signal(signum, _handle_signal)

    worker = threading.Thread(target=httpd.serve_forever, name="strix-console-http", daemon=True)
    worker.start()
    try:
        while not stop_event.wait(timeout=0.5):
            pass
    except KeyboardInterrupt:
        pass
    finally:
        httpd.shutdown()
        httpd.server_close()
        state.stop()
        console.print("[dim]Console stopped.[/]")


def _display_host() -> str:
    """A host a person can actually open: loopback in a container, else localhost."""
    import socket

    hostname = socket.gethostname()
    if hostname.endswith(".local") or hostname in {"localhost"}:
        return "localhost"
    try:
        socket.getaddrinfo(hostname, None)
    except OSError:
        return "localhost"
    return "localhost"


__all__ = ["run_web"]
