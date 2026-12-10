"""HTTP + SSE server for the Strix web console.

Design notes:

- The engine is asyncio. Scans, agent mailboxes and the coordinator only make
  sense on one event loop, so this server owns a dedicated loop on a background
  thread and runs every engine call through it with
  ``asyncio.run_coroutine_threadsafe``. The HTTP layer is a stdlib
  ``ThreadingHTTPServer`` (no new runtime dependency), which keeps request
  handling simple and lets a slow client block only its own thread.
- Live updates use Server-Sent Events. The console marks itself dirty from the
  engine loop; one watcher thread turns that into a small coalesced ``tick``
  event, and the browser re-fetches the transcript. That survives refreshes and
  network blips without server-side per-connection state beyond one queue.
- The browser never receives a secret. The model API key stays in the server
  process; only a masked hint is sent. The optional access token is exchanged
  once for an HttpOnly cookie, so a shared link does not leak it in history.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import mimetypes
import queue
import re
import secrets
import threading
import time
import webbrowser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlencode, urlsplit


logger = logging.getLogger(__name__)

BUNDLE_DIRNAME = "static"
COOKIE_NAME = "strix_console_edge"
# Requests a browser may send per second before the server starts refusing. The
# console has one operator; this only guards against a runaway client.
_RATE_LIMIT = 40
_RATE_WINDOW = 1.0
_MAX_BODY_BYTES = 512 * 1024
# Uploads are the one request that is not a small JSON document. The limit lives
# in sources.MAX_UPLOAD_BYTES; this is the multipart envelope around it.
_MAX_UPLOAD_BODY_BYTES = 96 * 1024 * 1024
_POST_ROUTES = {
    "/api/command",
    "/api/model/check",
    "/api/session",
    "/api/upload",
}


def bundle_dir() -> Path:
    return Path(__file__).resolve().parent / BUNDLE_DIRNAME


def bundle_is_built() -> bool:
    return (bundle_dir() / "index.html").is_file()


class EngineLoop:
    """Owns the asyncio loop every engine call runs on."""

    def __init__(self) -> None:
        self.loop = asyncio.new_event_loop()
        self.thread = threading.Thread(target=self._run, name="strix-console-engine", daemon=True)
        self._ready = threading.Event()

    def _run(self) -> None:
        asyncio.set_event_loop(self.loop)
        self.loop.call_soon(self._ready.set)
        self.loop.run_forever()

    def start(self) -> None:
        self.thread.start()
        self._ready.wait(timeout=5)

    def call(self, coro: Any, *, timeout: float = 600) -> Any:
        """Run a coroutine on the engine loop and wait for its result."""
        if threading.current_thread() is self.thread:
            raise RuntimeError("Engine calls must not block the engine loop")
        future = asyncio.run_coroutine_threadsafe(coro, self.loop)
        return future.result(timeout)

    def submit(self, coro: Any) -> Any:
        return asyncio.run_coroutine_threadsafe(coro, self.loop)

    def stop(self) -> None:
        self.loop.call_soon_threadsafe(self.loop.stop)
        self.thread.join(timeout=10)


class _EventBus:
    """Coalesced change notifications for SSE subscribers."""

    def __init__(self) -> None:
        self._subscribers: set[queue.Queue[dict[str, Any]]] = set()
        self._lock = threading.Lock()
        self._pending = threading.Event()
        self._thread = threading.Thread(target=self._pump, name="strix-console-events", daemon=True)
        self._running = True

    def start(self) -> None:
        self._thread.start()

    def subscribe(self) -> queue.Queue[dict[str, Any]]:
        q: queue.Queue[dict[str, Any]] = queue.Queue(maxsize=8)
        with self._lock:
            self._subscribers.add(q)
        return q

    def unsubscribe(self, q: queue.Queue[dict[str, Any]]) -> None:
        with self._lock:
            self._subscribers.discard(q)

    def mark(self) -> None:
        self._pending.set()

    def _pump(self) -> None:
        # One tick per 250 ms at most, however many engine updates arrive.
        while self._running:
            if not self._pending.wait(timeout=0.5):
                continue
            self._pending.clear()
            time.sleep(0.2)
            payload = {"type": "tick", "at": time.time()}
            with self._lock:
                subscribers = list(self._subscribers)
            for q in subscribers:
                with contextlib.suppress(queue.Full):
                    q.put_nowait(payload)

    def stop(self) -> None:
        self._running = False


class ConsoleState:
    """Everything a request handler needs, built once at startup."""

    def __init__(self, *, access_token: str | None = None, open_browser: bool = True) -> None:
        from strix.interface.webconsole.controller import Console

        self.console = Console()
        self.engine = EngineLoop()
        self.bus = _EventBus()
        self.access_token = access_token
        self.open_browser = open_browser
        self.cookie_name = COOKIE_NAME
        self._rate: dict[str, list[float]] = {}
        self._rate_lock = threading.Lock()

    def start(self) -> None:
        self.engine.start()
        self.bus.start()
        # Engine-side changes mark the console dirty; the bus turns that into
        # SSE ticks. The console's own notify path is the single seam.
        self.console.subscribe(self.bus.mark)

    def allow(self, client: str) -> bool:
        now = time.monotonic()
        with self._rate_lock:
            window = [t for t in self._rate.get(client, []) if now - t < _RATE_WINDOW]
            if len(window) >= _RATE_LIMIT:
                self._rate[client] = window
                return False
            window.append(now)
            self._rate[client] = window
        return True

    def stop(self) -> None:
        with contextlib.suppress(Exception):
            self.engine.call(self.console.shutdown(), timeout=30)
        self.bus.stop()
        self.engine.stop()


_BOUNDARY_RE = re.compile(r'boundary="?([^";]+)"?', re.IGNORECASE)
_NAME_RE = re.compile(r'name="([^"]*)"')


def _parse_multipart(
    raw: bytes, content_type: str
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Split a ``multipart/form-data`` body into file uploads and pasted text.

    ``cgi`` was removed in Python 3.13, so the boundary walk is done here: split
    on the delimiter, read each part's headers, and keep parts with a
    ``filename=`` as files and plain fields as text. A pasted snippet arrives as
    ``pasted_<n>`` with its filename in ``pasted_<n>_name`` so one form can carry
    both files and pastes. Only what the console expects is returned; unknown
    fields are ignored rather than rejected.
    """
    match = _BOUNDARY_RE.search(content_type)
    if not match:
        raise ValueError("multipart/form-data without a boundary")
    delimiter = b"--" + match.group(1).encode("latin-1")

    files: list[dict[str, Any]] = []
    fields: dict[str, str] = {}
    for chunk in raw.split(delimiter):
        if not chunk.strip(b"-\r\n"):
            continue
        head, sep, body = chunk.partition(b"\r\n\r\n")
        if not sep:
            continue
        headers = head.decode("latin-1", "replace")
        payload = body[:-2] if body.endswith(b"\r\n") else body
        dispositions = [
            line for line in headers.splitlines() if line.lower().startswith("content-disposition")
        ]
        if not dispositions:
            continue
        disposition = dispositions[0]
        filename = _filename_of(disposition)
        name_match = _NAME_RE.search(disposition)
        field = name_match.group(1) if name_match else ""
        if filename is not None:
            files.append({"filename": filename, "data": payload, "field": field})
        elif field:
            fields[field] = payload.decode("utf-8", "replace")

    pasted: list[dict[str, Any]] = []
    for field, text in fields.items():
        if field.startswith("pasted_") and not field.endswith("_name"):
            index = field[len("pasted_") :]
            name = fields.get(f"pasted_{index}_name") or f"pasted-{index}.txt"
            pasted.append({"filename": name, "text": text})
        elif field in {"text", "pasted", "pasted_text"}:
            pasted.append({"filename": "pasted.txt", "text": text})
    return files, pasted


def _filename_of(disposition: str) -> str | None:
    """The ``filename`` of a disposition, or None when the part is a plain field."""
    marker = "filename="
    lowered = disposition.lower()
    index = lowered.find(marker)
    if index == -1:
        return None
    rest = disposition[index + len(marker) :].strip()
    if rest.startswith('"'):
        end = rest.find('"', 1)
        return rest[1:end] if end != -1 else rest[1:]
    return rest.split(";", 1)[0].strip()


def _authorized(state: ConsoleState, cookies: dict[str, str], query: dict[str, list[str]]) -> bool:
    """Whether a request may drive the console.

    With no token configured the console trusts whoever reaches the port (that is
    the default for a local single-operator server). With a token, the caller
    must hold the cookie minted when they first presented it.
    """
    if not state.access_token:
        return True
    supplied = cookies.get(state.cookie_name, "")
    if supplied and secrets.compare_digest(supplied, state.access_token):
        return True
    presented = (query.get("token") or [""])[0]
    return bool(presented) and secrets.compare_digest(presented, state.access_token)


def _make_handler(state: ConsoleState) -> type[BaseHTTPRequestHandler]:
    class ConsoleHandler(BaseHTTPRequestHandler):
        server_version = "StrixConsole/1.0"
        protocol_version = "HTTP/1.1"

        # -- plumbing --------------------------------------------------

        def log_message(self, fmt: str, *args: Any) -> None:
            logger.debug("console %s - %s", self.address_string(), fmt % args)

        def end_headers(self) -> None:
            # This console is a trusted operator surface on a private port, and it
            # is meant to be embedded by a workspace preview iframe, so framing is
            # allowed (unlike the read-only viewer, which denies it).
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            super().end_headers()

        def _cookies(self) -> dict[str, str]:
            jar: dict[str, str] = {}
            for chunk in (self.headers.get("Cookie") or "").split(";"):
                name, sep, value = chunk.strip().partition("=")
                if sep:
                    jar[name] = value
            return jar

        def _send_json(self, status: HTTPStatus, payload: Any) -> None:
            body = json.dumps(payload, default=str).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _read_body(self, limit: int = _MAX_BODY_BYTES) -> dict[str, Any]:
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                return {}
            if length <= 0 or length > limit:
                return {}
            raw = self.rfile.read(length)
            try:
                body = json.loads(raw or b"{}")
            except json.JSONDecodeError:
                return {}
            return body if isinstance(body, dict) else {}

        # -- GET -------------------------------------------------------

        def do_GET(self) -> None:
            parts = urlsplit(self.path)
            path = parts.path
            query = parse_qs(parts.query)
            try:
                if not state.allow(self.address_string()):
                    self._send_json(HTTPStatus.TOO_MANY_REQUESTS, {"error": "rate_limited"})
                    return
                if path.startswith("/api/"):
                    self._handle_api(path, query)
                elif path == "/events":
                    self._handle_events(query)
                else:
                    self._handle_static(path, query)
            except BrokenPipeError:
                logger.debug("console client disconnected during %s", path)
            except Exception:
                logger.exception("console request failed: %s", path)
                with contextlib.suppress(Exception):
                    self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "internal_error"})

        def _handle_api(self, path: str, query: dict[str, list[str]]) -> None:
            from strix.interface.webconsole.controller import ConsoleError

            if not _authorized(state, self._cookies(), query):
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "forbidden"})
                return
            try:
                if path == "/api/bootstrap":
                    self._send_json(HTTPStatus.OK, self._bootstrap())
                elif path == "/api/transcript":
                    session_id = (query.get("session") or [""])[0]
                    payload = state.console.transcript(session_id)
                    self._send_json(HTTPStatus.OK, payload)
                elif path == "/api/history":
                    self._send_json(HTTPStatus.OK, {"runs": state.console.history()})
                elif path.startswith("/api/runs/"):
                    name = unquote(path[len("/api/runs/") :])
                    self._send_json(HTTPStatus.OK, state.console.run_detail(name))
                elif path == "/api/model":
                    from strix.interface.webconsole.modelcheck import model_status

                    self._send_json(HTTPStatus.OK, model_status())
                else:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "unknown_endpoint"})
            except ConsoleError as exc:
                self._send_json(HTTPStatus(exc.status), {"error": exc.code, "message": exc.message})
            except Exception as exc:
                logger.exception("console API failed: %s", path)
                self._send_json(
                    HTTPStatus.INTERNAL_SERVER_ERROR,
                    {"error": "internal_error", "message": " ".join(str(exc).split())[:400]},
                )

        def _bootstrap(self) -> dict[str, Any]:
            session = state.console.new_session_payload()
            from strix.interface.webconsole.modelcheck import model_status

            return {
                "session": session,
                "model": model_status(),
                "backend": state.console.backend,
                "history_count": len(state.console.history()),
                "version": _version(),
            }

        # -- POST ------------------------------------------------------

        def do_POST(self) -> None:
            path = urlsplit(self.path).path
            query = parse_qs(urlsplit(self.path).query)
            try:
                if not state.allow(self.address_string()):
                    self._send_json(HTTPStatus.TOO_MANY_REQUESTS, {"error": "rate_limited"})
                    return
                if path not in _POST_ROUTES:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "unknown_endpoint"})
                    return
                if not _authorized(state, self._cookies(), query):
                    self._send_json(HTTPStatus.FORBIDDEN, {"error": "forbidden"})
                    return
                if path == "/api/upload":
                    self._handle_upload(query)
                    return
                body = self._read_body()
                if path == "/api/command":
                    self._handle_command(body)
                elif path == "/api/model/check":
                    self._handle_model_check(body)
                elif path == "/api/session":
                    self._send_json(HTTPStatus.OK, state.console.new_session_payload())
            except BrokenPipeError:
                logger.debug("console client disconnected during POST %s", path)
            except Exception:
                logger.exception("console POST failed: %s", path)
                with contextlib.suppress(Exception):
                    self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "internal_error"})

        def _handle_command(self, body: dict[str, Any]) -> None:
            from strix.interface.webconsole.controller import ConsoleError

            command = body.get("command")
            payload = body.get("payload") or {}
            if not isinstance(command, str) or not isinstance(payload, dict):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_request"})
                return
            try:
                result = state.engine.call(state.console.handle(command, payload), timeout=900)
            except ConsoleError as exc:
                self._send_json(HTTPStatus(exc.status), {"error": exc.code, "message": exc.message})
                return
            self._send_json(HTTPStatus.OK, {"ok": True, "result": result})

        def _handle_model_check(self, body: dict[str, Any]) -> None:
            from strix.interface.webconsole.modelcheck import check_connection

            result = state.engine.call(
                check_connection(
                    model=_optional_str(body.get("model")),
                    api_key=_optional_str(body.get("api_key")),
                    api_base=_optional_str(body.get("api_base")),
                ),
                timeout=180,
            )
            self._send_json(HTTPStatus.OK, result)

        def _handle_upload(self, query: dict[str, list[str]]) -> None:
            """Accept a source upload for a session: files, or pasted text."""
            from strix.interface.webconsole import sources
            from strix.interface.webconsole.controller import ConsoleError

            content_type = self.headers.get("Content-Type") or ""
            session_id = (query.get("session") or [""])[0]
            length = self._content_length(_MAX_UPLOAD_BODY_BYTES)
            if length is None:
                return
            raw = self.rfile.read(length)

            try:
                if content_type.startswith("multipart/form-data"):
                    files, pasted = _parse_multipart(raw, content_type)
                else:
                    body = json.loads(raw or b"{}")
                    files = []
                    pasted = [
                        {"filename": item.get("filename"), "text": item.get("text")}
                        for item in (body.get("pasted") or [])
                        if isinstance(item, dict)
                    ]
                result = state.console.attach_upload(
                    session_id=session_id, files=files, pasted=pasted
                )
            except sources.UploadError as exc:
                self._send_json(
                    HTTPStatus.BAD_REQUEST, {"error": "upload_rejected", "message": str(exc)}
                )
                return
            except ConsoleError as exc:
                self._send_json(HTTPStatus(exc.status), {"error": exc.code, "message": exc.message})
                return
            except (json.JSONDecodeError, ValueError) as exc:
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {"error": "invalid_request", "message": " ".join(str(exc).split())[:300]},
                )
                return
            except Exception as exc:
                logger.exception("console upload failed")
                self._send_json(
                    HTTPStatus.INTERNAL_SERVER_ERROR,
                    {"error": "internal_error", "message": " ".join(str(exc).split())[:400]},
                )
                return
            self._send_json(HTTPStatus.OK, {"ok": True, "result": result})

        def _content_length(self, limit: int) -> int | None:
            """The declared body length, or None once a rejection has been sent."""
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_request"})
                return None
            if length <= 0:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "empty_upload"})
                return None
            if length > limit:
                self._send_json(
                    HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                    {
                        "error": "too_large",
                        "message": f"The request is larger than {limit // (1024 * 1024)} MB.",
                    },
                )
                return None
            return length

        # -- SSE -------------------------------------------------------

        def _handle_events(self, query: dict[str, list[str]]) -> None:
            if not _authorized(state, self._cookies(), query):
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "forbidden"})
                return
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-cache, no-transform")
            self.send_header("Connection", "keep-alive")
            self.send_header("X-Accel-Buffering", "no")
            self.end_headers()
            subscriber = state.bus.subscribe()
            try:
                self.wfile.write(b": connected\n\n")
                self.wfile.flush()
                last_ping = time.monotonic()
                while True:
                    try:
                        event = subscriber.get(timeout=1.0)
                    except queue.Empty:
                        if time.monotonic() - last_ping >= 15:
                            self.wfile.write(b": ping\n\n")
                            self.wfile.flush()
                            last_ping = time.monotonic()
                        continue
                    frame = f"data: {json.dumps(event)}\n\n".encode()
                    self.wfile.write(frame)
                    self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError, TimeoutError):
                pass
            finally:
                state.bus.unsubscribe(subscriber)

        # -- static ----------------------------------------------------

        def _handle_static(self, path: str, query: dict[str, list[str]]) -> None:
            target = _resolve_asset(path)
            if target is None:
                target = bundle_dir() / "index.html"
            if not target.is_file():
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})
                return
            is_index = target.name == "index.html"
            content = target.read_bytes()
            content_type, _ = mimetypes.guess_type(str(target))
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", _with_charset(content_type))
            self.send_header("Content-Length", str(len(content)))
            # The bundle is hashed by filename; index.html must always be fresh.
            self.send_header(
                "Cache-Control", "no-cache" if is_index else "public, max-age=31536000, immutable"
            )
            if is_index and state.access_token:
                presented = (query.get("token") or [""])[0]
                if secrets.compare_digest(presented, state.access_token):
                    cookie = (
                        f"{state.cookie_name}={state.access_token}; "
                        "Path=/; HttpOnly; SameSite=Strict"
                    )
                    self.send_header("Set-Cookie", cookie)
            self.end_headers()
            self.wfile.write(content)

    return ConsoleHandler


def _optional_str(value: Any) -> str | None:
    return value.strip() if isinstance(value, str) and value.strip() else None


def _with_charset(content_type: str | None) -> str:
    if not content_type:
        return "application/octet-stream"
    if content_type.startswith(("text/", "application/javascript", "application/json")):
        return f"{content_type}; charset=utf-8"
    return content_type


def _resolve_asset(path: str) -> Path | None:
    rel = unquote(path).lstrip("/")
    if not rel or rel.endswith("/"):
        return None
    root = bundle_dir().resolve()
    candidate = (root / rel).resolve()
    if root != candidate and root not in candidate.parents:
        logger.warning("console rejected traversal attempt: %s", path)
        return None
    if not candidate.is_file():
        return None
    return candidate


def _version() -> str:
    try:
        from importlib.metadata import version

        return version("strix-agent")
    except Exception:  # noqa: BLE001
        return "dev"


def authorized_url(base_url: str, token: str | None) -> str:
    return f"{base_url}/?{urlencode({'token': token})}" if token else base_url


def serve(
    *,
    host: str = "0.0.0.0",
    port: int = 3000,
    token: str | None = None,
    open_browser: bool = False,
) -> tuple[ThreadingHTTPServer, str, str | None]:
    """Start the console; return ``(server, url, token)``.

    The HTTP server is created here, but requests are served by the caller (via
    ``serve_forever``) so a CLI can print the URL first and keep the process in
    the foreground.
    """
    if not bundle_is_built():
        raise RuntimeError(
            "The web console bundle is missing. Build it with "
            "`cd strix/interface/webconsole/frontend && npm ci && npm run build`."
        )
    state = ConsoleState(access_token=token, open_browser=open_browser)
    state.start()
    handler = _make_handler(state)
    try:
        httpd = ThreadingHTTPServer((host, port), handler)
    except OSError:
        if port == 0:
            raise
        logger.warning("Port %s is taken; falling back to an ephemeral port", port)
        httpd = ThreadingHTTPServer((host, 0), handler)
    httpd.daemon_threads = True
    httpd.strix_state = state  # type: ignore[attr-defined]
    bound = int(httpd.server_address[1])
    url = f"http://{host}:{bound}"
    return httpd, url, token


def open_console_browser(url: str, token: str | None) -> None:
    with contextlib.suppress(Exception):
        webbrowser.open(authorized_url(url, token))


__all__ = [
    "ConsoleState",
    "authorized_url",
    "bundle_dir",
    "bundle_is_built",
    "serve",
]
