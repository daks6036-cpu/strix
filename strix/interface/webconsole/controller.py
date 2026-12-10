"""Web console state: chat sessions, scan commands, and the run history.

One process serves the console for one operator. A *session* is one browser
chat: it owns the scan it launched (or none, before the first message) and the
transcript the browser renders. The engine state itself is not duplicated here:
transcripts are projected from :class:`strix.interface.tui.live_view.TuiLiveView`,
the same projection the Go TUI and the viewer use, so a browser sees exactly what
the engine recorded.

Everything that changes engine state goes through :meth:`Console.handle`, which
performs the same checks the TUI controller does and rejects the same invalid
requests, so the HTTP layer cannot drive the engine into a state the TUI cannot.
"""

from __future__ import annotations

import asyncio
import contextlib
import html
import logging
import re
import secrets
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

from strix.core.paths import RUNS_DIR_NAME, runs_base_dir
from strix.interface.tui.backend.projection import (
    SCAN_MODES,
    SCOPE_MODES,
    collection_item_projection,
    sanitize_terminal_text,
    terminal_projection,
)
from strix.interface.webconsole.launch import LaunchRequestError, build_scan_args
from strix.interface.webconsole.runtime import WebScanRuntime, resolve_backend


if TYPE_CHECKING:
    from collections.abc import Callable


logger = logging.getLogger(__name__)

MAX_MESSAGE_CHARS = 20_000
MAX_TARGETS = 16
MAX_SESSIONS = 24
MAX_SESSIONS_PER_BROWSER = 8
SESSION_IDLE_SECONDS = 12 * 60 * 60

_TERMINAL_STATES = {"completed", "stopped", "failed", "interrupted"}
_SESSION_ID_RE = re.compile(r"^[A-Za-z0-9_\-]{8,64}$")


class ConsoleError(ValueError):
    """A request the console refuses; ``code`` is stable for the client."""

    def __init__(self, code: str, message: str, *, status: int = 400) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status = status


@dataclass
class ChatSession:
    """One browser conversation and the scan it drives."""

    id: str
    created_at: float = field(default_factory=time.time)
    last_used: float = field(default_factory=time.time)
    targets: list[str] = field(default_factory=list)
    scan_mode: str = "deep"
    scope_mode: str = "auto"
    max_budget_usd: float | None = None
    max_turns: int = 500
    skills: list[str] = field(default_factory=list)
    # Paths of source the operator uploaded instead of typing a host path.
    uploads: list[dict[str, Any]] = field(default_factory=list)
    runtime: WebScanRuntime | None = None
    # A chat whose first message names no target is still a valid request: the
    # agent gets the instruction with no scope, which the engine supports.
    messages: list[dict[str, Any]] = field(default_factory=list)
    _message_seq: int = 0

    def chat_message(self, role: str, text: str, *, kind: str = "text", **extra: Any) -> None:
        """Append to the console-side log (user turns, notices, links)."""
        self._message_seq += 1
        self.messages.append(
            {
                "id": f"m{self._message_seq}",
                "role": role,
                "text": sanitize_terminal_text(text)[:MAX_MESSAGE_CHARS],
                "kind": kind,
                "at": time.time(),
                **extra,
            }
        )
        self.messages = self.messages[-400:]

    @property
    def run_name(self) -> str | None:
        runtime = self.runtime
        if runtime is None:
            return None
        name = getattr(runtime.args, "run_name", None)
        return str(name) if name else None


class Console:
    """The process-wide console: model config, sessions, and run history."""

    def __init__(self, *, base_dir: Path | None = None) -> None:
        self.sessions: dict[str, ChatSession] = {}
        self.base_dir = base_dir
        self.started_at = time.time()
        self._listeners: set[Callable[[], None]] = set()
        self._dirty = False
        self._lock = asyncio.Lock()
        self.backend = resolve_backend()

    # -- change fan-out (drives SSE) ---------------------------------------

    def subscribe(self, listener: Callable[[], None]) -> Callable[[], None]:
        self._listeners.add(listener)
        return lambda: self._listeners.discard(listener)

    def notify(self) -> None:
        for listener in list(self._listeners):
            with contextlib.suppress(Exception):
                listener()

    def mark_dirty(self) -> None:
        """Called from engine threads; the SSE loop coalesces the repaint."""
        self._dirty = True

    def take_dirty(self) -> bool:
        was_dirty, self._dirty = self._dirty, False
        return was_dirty

    # -- sessions ----------------------------------------------------------

    def get_session(self, session_id: str | None) -> ChatSession | None:
        if not session_id or not _SESSION_ID_RE.match(session_id):
            return None
        session = self.sessions.get(session_id)
        if session is not None:
            session.last_used = time.time()
        return session

    def _new_session(self) -> ChatSession:
        self._evict_sessions()
        session = ChatSession(id=secrets.token_urlsafe(16))
        self.sessions[session.id] = session
        return session

    def _evict_sessions(self) -> None:
        if len(self.sessions) < MAX_SESSIONS:
            return
        # Drop the least recently used session that is not running a scan.
        idle = sorted(
            (
                s
                for s in self.sessions.values()
                if (s.runtime is None or s.runtime.scan_state in _TERMINAL_STATES | {"idle"})
            ),
            key=lambda s: s.last_used,
        )
        for session in idle[: max(1, len(self.sessions) - MAX_SESSIONS + 1)]:
            self.sessions.pop(session.id, None)

    def new_session_payload(self) -> dict[str, Any]:
        session = self._new_session()
        return self.session_payload(session)

    def session_payload(self, session: ChatSession) -> dict[str, Any]:
        runtime = session.runtime
        run = None
        if runtime is not None:
            run = {
                "name": session.run_name,
                "state": runtime.scan_state,
                "phase": runtime.phase,
                "error": _clean_error(runtime.scan_error),
                "backend": runtime.backend,
            }
        return {
            "id": session.id,
            "created_at": session.created_at,
            "run": run,
            "targets": session.targets,
            "uploads": list(session.uploads),
            "scan_mode": session.scan_mode,
            "scope_mode": session.scope_mode,
            "max_budget_usd": session.max_budget_usd,
            "max_turns": session.max_turns,
            "messages": list(session.messages),
            "composer": self.composer_state(session),
        }

    def composer_state(self, _session: ChatSession) -> dict[str, Any]:
        from strix.interface.webconsole.modelcheck import model_status

        status = model_status()
        return {
            "model": status["model"],
            "has_key": bool(status["key_hint"]),
            "key_hint": status["key_hint"],
            "api_base": status["api_base"],
            "scan_modes": list(SCAN_MODES),
            "scope_modes": list(SCOPE_MODES),
            "backend": self.backend,
        }

    # -- transcript projection --------------------------------------------

    def transcript(self, session_id: str, *, event_limit: int = 800) -> dict[str, Any]:
        session = self.get_session(session_id)
        if session is None:
            raise ConsoleError("unknown_session", "This chat session does not exist.", status=404)
        return self._transcript_for(session, event_limit=event_limit)

    def _transcript_for(self, session: ChatSession, *, event_limit: int = 800) -> dict[str, Any]:
        runtime = session.runtime
        payload: dict[str, Any] = {
            "session_id": session.id,
            "messages": list(session.messages),
            "run": None,
            "agents": [],
            "events": [],
            "vulnerabilities": [],
            "approvals": [],
            "usage": {},
            "report_ready": False,
        }
        if runtime is None:
            return payload
        live = runtime.live_view
        events = live.events[-event_limit:]
        payload["events"] = [collection_item_projection(event) for event in events]
        payload["agents"] = [
            {
                "id": agent.get("id"),
                "name": agent.get("name"),
                "status": agent.get("status"),
                "parent_id": agent.get("parent_id"),
                "model": agent.get("model"),
            }
            for agent in live.agents.values()
        ]
        vulnerabilities: list[dict[str, Any]] = []
        usage: dict[str, Any] = {}
        report_ready = False
        if runtime.report_state is not None:
            vulnerabilities = [
                collection_item_projection(report)
                for report in runtime.report_state.vulnerability_reports[-200:]
            ]
            with contextlib.suppress(Exception):
                usage = terminal_projection(
                    runtime.report_state.get_total_llm_usage(), max_items=20
                )
            report_ready = (
                runtime.report_state.get_run_dir() / "penetration_test_report.md"
            ).is_file()
        payload["vulnerabilities"] = vulnerabilities
        payload["usage"] = usage if isinstance(usage, dict) else {}
        payload["report_ready"] = report_ready
        payload["approvals"] = runtime.pending_approvals()
        payload["run"] = {
            "name": session.run_name,
            "state": runtime.scan_state,
            "phase": runtime.phase,
            "backend": runtime.backend,
            "error": _clean_error(runtime.scan_error),
            "targets": session.targets,
            "finished": runtime.scan_state in _TERMINAL_STATES,
        }
        return payload

    # -- commands ----------------------------------------------------------

    async def handle(self, command: str, payload: dict[str, Any]) -> dict[str, Any]:
        """Dispatch one console command. Raises :class:`ConsoleError` on refusal."""
        handlers = {
            "session.create": self._session_create,
            "chat.send": self._chat_send,
            "scan.start": self._scan_start,
            "scan.stop": self._scan_stop,
            "agent.send_message": self._agent_send,
            "agent.stop": self._agent_stop,
            "approval.decide": self._approval_decide,
            "composer.update": self._composer_update,
        }
        handler = handlers.get(command)
        if handler is None:
            raise ConsoleError("unknown_command", f"Unknown command: {command}", status=404)
        result = await handler(payload)
        self.notify()
        return result

    async def _session_create(self, _payload: dict[str, Any]) -> dict[str, Any]:
        return self.new_session_payload()

    def _require(self, payload: dict[str, Any]) -> ChatSession:
        session = self.get_session(str(payload.get("session_id") or ""))
        if session is None:
            raise ConsoleError("unknown_session", "This chat session does not exist.", status=404)
        return session

    @staticmethod
    def _string(payload: dict[str, Any], name: str, *, maximum: int = MAX_MESSAGE_CHARS) -> str:
        value = payload.get(name)
        if not isinstance(value, str) or not value.strip():
            raise ConsoleError("invalid_request", f"{name} is required.")
        if len(value) > maximum:
            raise ConsoleError("invalid_request", f"{name} is longer than {maximum} characters.")
        return value

    def attach_upload(
        self,
        *,
        session_id: str,
        files: list[dict[str, Any]],
        pasted: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Store uploaded source and add it to this chat's scan targets.

        A browser cannot hand over a directory, so an archive is extracted into
        ``strix_runs/uploads/…`` and the *extracted tree* becomes the target —
        the engine treats it as white-box source exactly like ``--target ./dir``.
        A single file becomes a target in its own right.
        """
        session = self.get_session(session_id)
        if session is None:
            raise ConsoleError("unknown_session", "That chat session has expired.", status=404)
        if session.runtime is not None and session.runtime.scan_state not in _TERMINAL_STATES:
            raise ConsoleError("scan_running", "Files cannot be added while a scan is running.")
        from strix.interface.webconsole import sources

        base = self.base_dir or Path.cwd() / "strix_runs"
        result = sources.ingest_uploads(base_dir=base, files=files, pasted=pasted)
        path = str(result["path"])
        entry = {
            "path": path,
            "display": result["display"],
            "files": result["files"],
            "kind": "source",
        }
        session.uploads.append(entry)
        if path not in session.targets:
            session.targets.append(path)
        session.chat_message(
            "system",
            f"Added {result['display']} as source. It will be mounted read-only for the agent "
            "to review.",
            kind="notice",
            upload=path,
        )
        return self.session_payload(session)

    def _drop_upload(self, session: ChatSession, path: str) -> dict[str, Any]:
        session.uploads = [item for item in session.uploads if item["path"] != path]
        session.targets = [target for target in session.targets if target != path]
        return self.session_payload(session)

    async def _composer_update(self, payload: dict[str, Any]) -> dict[str, Any]:
        session = self._require(payload)
        if session.runtime is not None and session.runtime.scan_state not in _TERMINAL_STATES:
            raise ConsoleError("scan_running", "Settings cannot change while a scan is running.")
        if "scan_mode" in payload:
            mode = str(payload["scan_mode"])
            if mode not in SCAN_MODES:
                raise ConsoleError("invalid_request", f"Unknown scan mode: {mode}")
            session.scan_mode = mode
        if "scope_mode" in payload:
            scope = str(payload["scope_mode"])
            if scope not in SCOPE_MODES:
                raise ConsoleError("invalid_request", f"Unknown scope mode: {scope}")
            session.scope_mode = scope
        if "max_budget_usd" in payload:
            raw = payload["max_budget_usd"]
            if raw in (None, "", 0):
                session.max_budget_usd = None
            else:
                try:
                    session.max_budget_usd = float(raw)
                except (TypeError, ValueError) as exc:
                    raise ConsoleError("invalid_request", "Budget must be a number.") from exc
                if session.max_budget_usd <= 0:
                    raise ConsoleError("invalid_request", "Budget must be greater than zero.")
        if "max_turns" in payload:
            try:
                turns = int(payload["max_turns"])
            except (TypeError, ValueError) as exc:
                raise ConsoleError("invalid_request", "Turn limit must be a number.") from exc
            if turns <= 0:
                raise ConsoleError("invalid_request", "Turn limit must be greater than zero.")
            session.max_turns = turns
        if "targets" in payload:
            session.targets = _clean_targets(payload.get("targets"))
            known = {item["path"] for item in session.uploads}
            session.uploads = [item for item in session.uploads if item["path"] in session.targets]
            if known - {item["path"] for item in session.uploads}:
                logger.debug("upload target removed from session %s", session.id)
        return self.session_payload(session)

    async def _chat_send(self, payload: dict[str, Any]) -> dict[str, Any]:
        """A chat turn: launch the scan, or steer the running one.

        This is the console's core behaviour. Before a scan exists, the message
        is the scan request. While agents are running, it is an instruction to
        the root agent, delivered through the engine's coordinator and recorded
        in the transcript like the TUI does.
        """
        session = self._require(payload)
        text = self._string(payload, "text")
        targets = _clean_targets(payload.get("targets", session.targets))
        if targets:
            session.targets = targets
        session.chat_message("user", text)

        runtime = session.runtime
        if runtime is not None and runtime.scan_state not in _TERMINAL_STATES | {"idle"}:
            delivered = await runtime.send_to_agent(None, text)
            if not delivered:
                session.chat_message(
                    "system",
                    "The scan has no reachable agent to receive that message right now.",
                    kind="error",
                )
            return {
                "mode": "steered",
                "delivered": delivered,
                "session": self.session_payload(session),
            }

        # No scan, or the previous one finished: this message starts a new scan.
        if runtime is not None and runtime.scan_state in _TERMINAL_STATES:
            await runtime.close()
        async with self._lock:
            try:
                await self._start_scan_for(session, text, targets)
            except (LaunchRequestError, ConsoleError) as exc:
                message = exc.message if isinstance(exc, ConsoleError) else str(exc)
                session.chat_message("system", message, kind="error")
                return {"mode": "error", "error": message, "session": self.session_payload(session)}
            except Exception as exc:
                logger.exception("Could not prepare the scan")
                session.chat_message(
                    "system", _clean_error(exc) or "Could not start the scan.", kind="error"
                )
                return {
                    "mode": "error",
                    "error": _clean_error(exc) or "Could not start the scan.",
                    "session": self.session_payload(session),
                }
        return {"mode": "scan", "session": self.session_payload(session)}

    async def _scan_start(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Launch a scan with no opening chat turn (the setup form's button)."""
        session = self._require(payload)
        instruction = str(payload.get("instruction") or "").strip()
        targets = _clean_targets(payload.get("targets", session.targets))
        if targets:
            session.targets = targets
        if not instruction and not targets:
            raise ConsoleError("invalid_request", "Add a target or describe what to test.")
        if session.runtime is not None and session.runtime.scan_state not in _TERMINAL_STATES:
            raise ConsoleError("scan_running", "A scan is already running in this chat.")
        async with self._lock:
            await self._start_scan_for(
                session, instruction or f"Assess {', '.join(targets)}.", targets
            )
        return self.session_payload(session)

    async def _start_scan_for(
        self, session: ChatSession, instruction: str, targets: list[str]
    ) -> WebScanRuntime:
        runtime = session.runtime
        if runtime is not None:
            await runtime.close()
        args = build_scan_args(
            instruction=instruction,
            targets=targets,
            scan_mode=session.scan_mode,
            max_budget_usd=session.max_budget_usd,
            max_turns=session.max_turns,
            scope_mode=session.scope_mode,
            skills=session.skills,
        )
        runtime = WebScanRuntime(args, on_change=self.mark_dirty, backend=self.backend)
        session.runtime = runtime
        await runtime.start()
        run_name = session.run_name
        where = f" of {html.escape(run_name)}" if run_name else ""
        session.chat_message(
            "system",
            f"Started a {session.scan_mode} scan{where} "
            f"on the {_backend_label(runtime.backend)} sandbox.",
            kind="notice",
            run=run_name,
        )
        return runtime

    async def _scan_stop(self, payload: dict[str, Any]) -> dict[str, Any]:
        session = self._require(payload)
        runtime = session.runtime
        if runtime is None or runtime.scan_state in _TERMINAL_STATES:
            raise ConsoleError("no_scan", "There is no running scan to stop.")
        await runtime.stop()
        session.chat_message("system", "Scan stopped.", kind="notice")
        return self.session_payload(session)

    async def _agent_send(self, payload: dict[str, Any]) -> dict[str, Any]:
        session = self._require(payload)
        runtime = session.runtime
        if runtime is None:
            raise ConsoleError("no_scan", "There is no scan to message.")
        agent_id = str(payload.get("agent_id") or "").strip() or None
        message = self._string(payload, "message")
        delivered = await runtime.send_to_agent(agent_id, message)
        if not delivered:
            raise ConsoleError("not_delivered", "The message could not be delivered to that agent.")
        session.chat_message("user", message, kind="steer", agent_id=agent_id)
        return {"delivered": True}

    async def _agent_stop(self, payload: dict[str, Any]) -> dict[str, Any]:
        session = self._require(payload)
        runtime = session.runtime
        if runtime is None:
            raise ConsoleError("no_scan", "There is no scan to stop.")
        agent_id = self._string(payload, "agent_id", maximum=128)
        accepted = await runtime.coordinator.cancel_descendants_graceful(agent_id)
        if not accepted:
            raise ConsoleError("not_active", "That agent is no longer active.")
        return {"stopped": True}

    async def _approval_decide(self, payload: dict[str, Any]) -> dict[str, Any]:
        session = self._require(payload)
        runtime = session.runtime
        if runtime is None:
            raise ConsoleError("no_scan", "There is no scan awaiting approvals.")
        approval_id = self._string(payload, "approval_id", maximum=256)
        approved = payload.get("approved")
        if not isinstance(approved, bool):
            raise ConsoleError("invalid_request", "approved must be true or false.")
        if not await runtime.decide_approval(approval_id, approved):
            raise ConsoleError(
                "unknown_approval", "That approval is unknown or has expired.", status=409
            )
        return {"ok": True}

    # -- history -----------------------------------------------------------

    def history(self) -> list[dict[str, Any]]:
        """Runs on disk, newest first (read-only; no verification gate)."""
        from strix.interface.viewer.server import run_list_entry

        base = self.base_dir or runs_base_dir()
        if not base.is_dir():
            return []
        from strix.core.paths import run_record_path

        runs = [child for child in base.iterdir() if run_record_path(child).is_file()]
        runs.sort(key=lambda child: run_record_path(child).stat().st_mtime, reverse=True)
        entries: list[dict[str, Any]] = []
        for run_dir in runs[:200]:
            with contextlib.suppress(Exception):
                entries.append({**run_list_entry(run_dir), "dir": str(run_dir)})
        return entries

    def run_detail(self, name: str) -> dict[str, Any]:
        """A finished run's summary, findings, and report, straight from disk."""
        from strix.core.paths import run_record_path
        from strix.interface.viewer.transcript import (
            read_report_markdown,
            read_run_summary,
            read_vulnerabilities,
        )

        base = (self.base_dir or runs_base_dir()).resolve()
        candidate = (base / name).resolve()
        if candidate.parent != base or not run_record_path(candidate).is_file():
            raise ConsoleError("unknown_run", "No run by that name.", status=404)
        record = read_run_summary(candidate)
        return {
            "name": candidate.name,
            "summary": terminal_projection(record, max_string=8 * 1024),
            "vulnerabilities": [
                collection_item_projection(item) for item in read_vulnerabilities(candidate)
            ],
            "report_markdown": read_report_markdown(candidate)[:400_000],
            "files": sorted(
                str(path.relative_to(candidate))
                for path in candidate.rglob("*")
                if path.is_file() and not path.name.startswith(".")
            )[:500],
        }

    async def shutdown(self) -> None:
        for session in list(self.sessions.values()):
            if session.runtime is not None:
                with contextlib.suppress(Exception):
                    await session.runtime.close()
        self.sessions.clear()


def _clean_targets(raw: Any) -> list[str]:
    if raw is None:
        return []
    if isinstance(raw, str):
        items = list(re.split(r"[\n,]+", raw))
    elif isinstance(raw, list):
        items = [str(item) for item in raw]
    else:
        raise ConsoleError("invalid_request", "targets must be a list of strings.")
    cleaned: list[str] = []
    for item in items:
        value = sanitize_terminal_text(item).strip()
        if value and value not in cleaned:
            cleaned.append(value[:2048])
    if len(cleaned) > MAX_TARGETS:
        raise ConsoleError("invalid_request", f"At most {MAX_TARGETS} targets per scan.")
    return cleaned


def _clean_error(exc: BaseException | None) -> str | None:
    if exc is None:
        return None
    return sanitize_terminal_text(" ".join(str(exc).split()))[:1200] or exc.__class__.__name__


def _backend_label(backend: str) -> str:
    return "Docker" if backend == "docker" else "local"


__all__ = [
    "MAX_MESSAGE_CHARS",
    "RUNS_DIR_NAME",
    "ChatSession",
    "Console",
    "ConsoleError",
    "_clean_targets",
]
