"""Run one real Strix scan for a web-console chat session.

The class here mirrors :class:`strix.interface.tui.runtime.GoTuiRuntime` for the
parts a browser client needs: it owns the ``AgentCoordinator``, the
``ReportState``, the live-view projection, and the ``run_strix_scan`` task. What
it adds is a *local* sandbox backend for hosts without Docker, and a chat
counterpart to the TUI's steering path.

The scan itself is the engine's: ``prepare_run`` resolves targets and writes
``run.json``, ``run_strix_scan`` brings up the sandbox, runs the agents, records
findings and writes the report. This module never fabricates scan state.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import shutil
from argparse import Namespace
from typing import TYPE_CHECKING, Any

from strix.config import load_settings
from strix.config.settings import DEFAULT_MAX_TURNS
from strix.core.agents import AgentCoordinator
from strix.core.hooks import BudgetExceededError
from strix.core.runner import run_strix_scan
from strix.interface.scan_setup import build_targets_info, prepare_run
from strix.interface.tui.backend.live_view import TuiLiveView
from strix.interface.tui.backend.projection import sanitize_terminal_text
from strix.report.state import ReportState, get_global_report_state, set_global_report_state


if TYPE_CHECKING:
    from argparse import Namespace
    from collections.abc import Callable


logger = logging.getLogger(__name__)

# Events kept in memory per scan. The engine's live view already bounds what it
# keeps; this is the browser-side replay window.
_TERMINAL_STATES = {"completed", "stopped", "failed", "interrupted"}
LOCAL_BACKEND = "unix_local"


def resolve_backend(preferred: str | None = None) -> str:
    """Pick a sandbox backend that can run on this host.

    ``docker`` is the engine default and gives the full Kali toolset. When the
    host has no reachable Docker daemon, the SDK's ``unix_local`` sandbox runs
    the same agent loop against the host filesystem, which keeps the web console
    usable for code review on machines without Docker. An explicit
    ``STRIX_RUNTIME_BACKEND`` always wins; we never silently override it.
    """
    configured = (preferred or load_settings().runtime.backend or "docker").strip()
    if os.environ.get("STRIX_RUNTIME_BACKEND") or configured != "docker":
        chosen = configured
    elif shutil.which("docker") is None:
        chosen = LOCAL_BACKEND
    else:
        try:
            import docker

            client = docker.from_env()
            client.ping()
            client.close()
            chosen = "docker"
        except Exception:  # noqa: BLE001 - any failure means "no Docker here"
            logger.info("Docker is unavailable; running scans in the local sandbox")
            chosen = LOCAL_BACKEND
    if chosen == LOCAL_BACKEND:
        ensure_local_backend()
        # The engine reads its backend from settings, which read the
        # environment. Publish the choice so session_manager builds the same
        # backend this console reports (only when the operator hasn't pinned it).
        if not os.environ.get("STRIX_RUNTIME_BACKEND"):
            os.environ["STRIX_RUNTIME_BACKEND"] = LOCAL_BACKEND
            _refresh_settings_cache()
    return chosen


def _refresh_settings_cache() -> None:
    """Re-read settings after the backend choice, if nothing else has yet.

    Settings are memoised on first load. When the console is the first thing to
    ask, the cache may already hold a ``docker`` default; dropping it here makes
    the engine see the backend this console actually selected. An operator's own
    ``STRIX_RUNTIME_BACKEND`` never reaches this path.
    """
    from strix.config import loader

    with contextlib.suppress(Exception):
        loader._cached = None


def ensure_local_backend() -> None:
    """Register the Docker-less backend before the first sandbox is created."""
    from strix.interface.webconsole.local_backend import ensure_registered

    ensure_registered()


class WebScanRuntime:
    """One chat session's scan: launch, project events, steer, stop."""

    def __init__(
        self,
        args: Namespace,
        *,
        on_change: Callable[[], None] | None = None,
        backend: str | None = None,
    ) -> None:
        self.args = args
        self.backend = resolve_backend(backend)
        self.live_view = TuiLiveView()
        self.coordinator = AgentCoordinator()
        self.report_state: ReportState | None = None
        self.scan_config: dict[str, Any] = {}
        self.scan_task: asyncio.Task[None] | None = None
        self.scan_error: BaseException | None = None
        self.scan_state = "idle"
        self.phase = "waiting"
        self.model_verified = False
        self.root_id: str | None = None
        self._on_change = on_change
        self._last_fingerprint = ""
        self._sync_task: asyncio.Task[None] | None = None
        self._error_noted_agents: set[str] = set()
        self._approval_events: list[dict[str, Any]] = []

    # -- lifecycle ---------------------------------------------------------

    def notify_changed(self) -> None:
        if self._on_change is not None:
            with contextlib.suppress(Exception):
                self._on_change()

    def _status_sink(self, phase: str) -> None:
        """The engine's startup phase callback (sandbox, proxy, preflight)."""
        self.phase = sanitize_terminal_text(str(phase))[:120]
        self.notify_changed()

    def _workspace_root(self) -> str | None:
        """Where this run's sources landed, when it is not the container path."""
        if self.backend != "unix_local":
            return None
        from strix.interface.webconsole.local_backend import agent_workspace_root

        return agent_workspace_root()

    def init_run_state(self) -> None:
        """Mirror the TUI's report-state wiring for this run."""
        self.scan_config = {
            "scan_id": self.args.run_name,
            "targets": self.args.targets_info,
            "user_instructions": self.args.instruction or "",
            "run_name": self.args.run_name,
            "diff_scope": self.args.diff_scope,
            "scan_mode": self.args.scan_mode,
            "non_interactive": False,
            "local_sources": self.args.local_sources or [],
            "workspace_files": getattr(self.args, "workspace_files", None) or [],
            "scope_mode": self.args.scope_mode,
            "skills": list(getattr(self.args, "skills", None) or []),
            "diff_base": self.args.diff_base,
            "resume_instruction": getattr(self.args, "user_explicit_instruction", "") or "",
            "workspace_mount": getattr(self.args, "workspace_mount", None) or "",
            "workspace_subdir": getattr(self.args, "workspace_subdir", None) or "",
            # A local (Docker-less) sandbox has no /workspace; telling the agent
            # where its sources actually are keeps white-box scans pointed at the
            # uploaded code instead of a directory that does not exist.
            "workspace_root": self._workspace_root(),
        }
        self.report_state = ReportState(self.scan_config["run_name"])
        self.report_state.hydrate_from_run_dir()
        self.report_state.set_scan_config(self.scan_config)
        self.report_state.save_run_data()
        set_global_report_state(self.report_state)
        self.live_view.hydrate_from_run_dir(self.report_state.get_run_dir())
        self.report_state.vulnerability_found_callback = lambda _report: self.notify_changed()
        self.report_state.vulnerability_updated_callback = lambda _report: self.notify_changed()
        self.report_state.vulnerability_deleted_callback = lambda _report: self.notify_changed()

    def prepare(self) -> None:
        """Resolve targets and persist the run record. Raises on bad input.

        ``prepare_run`` assumes the target list was already inferred, which the
        CLI does during argument parsing. A browser launch skips that parser, so
        an extra ``build_targets_info`` pass names each target's workspace
        subdirectory before ``prepare_run`` collects local sources. For a bare
        prompt (no targets) that pass is empty and harmless.
        """
        build_targets_info(self.args)
        prepare_run(self.args)
        self.init_run_state()

    async def start(self) -> None:
        """Prepare (idempotently) and launch the engine scan task."""
        if self.scan_task is not None:
            raise RuntimeError("This scan has already been started")
        self.scan_state = "preparing"
        self.phase = "preparing"
        self.notify_changed()
        # ``prepare`` is not idempotent, so it runs once: a caller may prepare
        # up front to fail fast before the scan task is created.
        if self.args.run_name is None:
            self.prepare()
        self.live_view.set_user_instruction(getattr(self.args, "user_instruction", None))
        self.scan_state = "running"
        self.phase = "starting sandbox"
        self.notify_changed()
        self.scan_task = asyncio.create_task(
            self._run_scan(), name=f"web-scan-{self.args.run_name}"
        )
        self._sync_task = asyncio.create_task(self._sync_loop(), name="web-scan-sync")

    async def _run_scan(self) -> None:
        image = str(load_settings().runtime.image or "strix-sandbox:latest")
        try:
            await run_strix_scan(
                scan_config=self.scan_config,
                scan_id=self.scan_config["run_name"],
                image=image,
                local_sources=self.args.local_sources or [],
                extra_files=self._extra_files(),
                coordinator=self.coordinator,
                interactive=True,
                max_turns=int(self.args.max_turns or DEFAULT_MAX_TURNS),
                max_budget_usd=self.args.max_budget_usd,
                event_sink=self.capture_event,
                status_sink=self._status_sink,
                mcp_status_sink=self.capture_mcp_status,
                approval_event_sink=self.capture_approval,
                # The Caido interception proxy is an in-container sidecar. The
                # local sandbox has no container to expose its port from, so it
                # runs without the proxy rather than failing every request.
                proxy=self.backend == "docker",
            )
            if self.scan_state == "running":
                self.scan_state = "stopped"
        except (asyncio.CancelledError, BudgetExceededError):
            report_status = (
                self.report_state.run_record.get("status") if self.report_state else None
            )
            self.scan_state = "completed" if report_status == "completed" else "stopped"
        except Exception as exc:
            logger.exception("Web console scan failed")
            self.scan_error = exc
            self.scan_state = "failed"
            self.phase = "failed"
        finally:
            with contextlib.suppress(Exception):
                await self.sync_agent_state()
            self.notify_changed()

    def _extra_files(self) -> list[dict[str, Any]]:
        from strix.interface.utils import read_workspace_files

        with contextlib.suppress(Exception):
            return read_workspace_files(getattr(self.args, "workspace_files", None))
        return []

    async def stop(self) -> None:
        """Cancel the scan and settle the agents, like the TUI's quit path."""
        self.coordinator.mark_shutting_down()
        task = self.scan_task
        if task is not None and not task.done():
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await task
        if self.scan_state not in _TERMINAL_STATES:
            self.scan_state = "stopped"
        self.notify_changed()

    async def close(self) -> None:
        with contextlib.suppress(Exception):
            await self.stop()
        sync = self._sync_task
        if sync is not None and not sync.done():
            sync.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await sync
        self._sync_task = None

    # -- engine callbacks --------------------------------------------------

    def capture_event(self, agent_id: str, event: Any) -> None:
        self.live_view.ingest_sdk_event(agent_id, event)
        self.notify_changed()

    def capture_mcp_status(self, _roster: list[dict[str, Any]]) -> None:
        self.notify_changed()

    def capture_approval(self, event: dict[str, Any]) -> None:
        """Record an action-approval lifecycle event for the browser."""
        entry = {
            key: sanitize_terminal_text(str(value))
            for key, value in event.items()
            if value is not None
        }
        self._approval_events.append(entry)
        self._approval_events = self._approval_events[-100:]
        if event.get("type") == "requested":
            summary = sanitize_terminal_text(str(event.get("summary") or ""))
            with contextlib.suppress(Exception):
                self.live_view.record_approval(
                    str(event.get("agent_id") or ""), f"Waiting for approval: {summary}"
                )
        self.notify_changed()

    # -- state projection --------------------------------------------------

    async def _sync_loop(self) -> None:
        while True:
            try:
                changed = await self.sync_agent_state()
                fingerprint = self._fingerprint()
                if fingerprint != self._last_fingerprint:
                    self._last_fingerprint = fingerprint
                    changed = True
                if changed:
                    self.notify_changed()
            except asyncio.CancelledError:
                raise
            except Exception:
                logger.exception("Web console agent-state sync failed")
            await asyncio.sleep(0.5)

    def _fingerprint(self) -> str:
        import json

        usage: dict[str, Any] = {}
        vulnerabilities: list[Any] = []
        if self.report_state is not None:
            with contextlib.suppress(Exception):
                usage = dict(self.report_state.get_total_llm_usage())
            vulnerabilities = [
                (report.get("id"), report.get("timestamp")) if isinstance(report, dict) else index
                for index, report in enumerate(self.report_state.vulnerability_reports)
            ]
        return json.dumps(
            {
                "scan_state": self.scan_state,
                "phase": self.phase,
                "usage": usage,
                "vulnerabilities": vulnerabilities,
            },
            default=str,
            sort_keys=True,
        )

    async def sync_agent_state(self) -> bool:
        """Pull the coordinator's graph into the live view; True when it changed."""
        parent_of, statuses, names, errors = await self.coordinator.graph_snapshot()
        changed = False
        for agent_id, status in statuses.items():
            runtime = self.coordinator.runtimes.get(agent_id)
            model = runtime.model if runtime else None
            changed = (
                self.live_view.upsert_agent(
                    agent_id,
                    name=names.get(agent_id, agent_id),
                    model=model,
                    parent_id=parent_of.get(agent_id),
                    status=str(status),
                    error_message=errors.get(agent_id),
                )
                or changed
            )
            if parent_of.get(agent_id) is None and self.root_id != agent_id:
                self.root_id = agent_id
                changed = True
            if status in {"failed", "crashed"} and errors.get(agent_id):
                if agent_id not in self._error_noted_agents:
                    self._error_noted_agents.add(agent_id)
                    self.notify_changed()
            else:
                self._error_noted_agents.discard(agent_id)
        if self.live_view.flush_user_instruction():
            changed = True
        # Derive the session state from the graph + the run record.
        roots = [agent_id for agent_id, parent in parent_of.items() if parent is None]
        root_status = statuses.get(roots[0]) if roots else None
        report_status = self.report_state.run_record.get("status") if self.report_state else None
        if root_status in {"failed", "crashed"}:
            new_state = "failed"
        elif report_status == "completed":
            new_state = "completed"
        elif root_status == "stopped" or (
            self.scan_task is not None and self.scan_task.done() and self.scan_state == "running"
        ):
            new_state = "stopped"
        else:
            new_state = self.scan_state
        if new_state in _TERMINAL_STATES and self.phase not in {"done", "failed", "stopped"}:
            self.phase = "failed" if new_state == "failed" else "done"
        if new_state != self.scan_state:
            self.scan_state = new_state
            changed = True
        return changed

    # -- commands ----------------------------------------------------------

    async def send_to_agent(self, agent_id: str | None, message: str) -> bool:
        """Deliver a chat turn to an agent (the root unless one is named)."""
        target = agent_id or self.root_id
        if not target:
            return False
        delivered = await self.coordinator.send(
            target,
            {"from": "user", "content": message, "type": "instruction"},
        )
        if delivered:
            self.live_view.record_user_message(target, message)
            self.notify_changed()
        return delivered

    def pending_approvals(self) -> list[dict[str, Any]]:
        guard = getattr(self.coordinator, "action_approvals", None)
        if guard is None:
            return []
        return [
            {
                "approval_id": item.get("approval_id"),
                "agent_id": item.get("agent_id"),
                "agent_name": item.get("agent_name"),
                "tool": item.get("tool"),
                "summary": sanitize_terminal_text(str(item.get("summary") or ""))[:8000],
                "risky": item.get("risky"),
                "category": item.get("category"),
                "expires_at": item.get("expires_at"),
            }
            for item in guard.pending()
        ]

    async def decide_approval(self, approval_id: str, approved: bool) -> bool:
        guard = getattr(self.coordinator, "action_approvals", None)
        if guard is None:
            return False
        return bool(guard.resolve(approval_id, approved, decided_by="web"))


__all__ = ["WebScanRuntime", "get_global_report_state", "resolve_backend"]
